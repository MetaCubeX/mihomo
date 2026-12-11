package sudoku

import (
	"bufio"
	"bytes"
	crand "crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/metacubex/mihomo/common/pool"
	"github.com/metacubex/mihomo/transport/sudoku/crypto"
	"github.com/metacubex/mihomo/transport/sudoku/obfs/sudoku"
)

type clientTableChoice struct {
	Table   *sudoku.Table
	Hint    uint32
	HasHint bool
}

func pickClientTable(cfg *ProtocolConfig) (clientTableChoice, error) {
	candidates := cfg.tableCandidates()
	if len(candidates) == 0 {
		return clientTableChoice{}, fmt.Errorf("no table configured")
	}
	if len(candidates) == 1 {
		return clientTableChoice{Table: candidates[0], Hint: candidates[0].Hint()}, nil
	}
	var b [1]byte
	if _, err := crand.Read(b[:]); err != nil {
		return clientTableChoice{}, fmt.Errorf("random table pick failed: %w", err)
	}
	idx := int(b[0]) % len(candidates)
	return clientTableChoice{Table: candidates[idx], Hint: candidates[idx].Hint(), HasHint: true}, nil
}

type readOnlyConn struct {
	*bytes.Reader
}

func (c *readOnlyConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c *readOnlyConn) Close() error                     { return nil }
func (c *readOnlyConn) LocalAddr() net.Addr              { return nil }
func (c *readOnlyConn) RemoteAddr() net.Addr             { return nil }
func (c *readOnlyConn) SetDeadline(time.Time) error      { return nil }
func (c *readOnlyConn) SetReadDeadline(time.Time) error  { return nil }
func (c *readOnlyConn) SetWriteDeadline(time.Time) error { return nil }

func drainBuffered(r *bufio.Reader) ([]byte, error) {
	n := r.Buffered()
	if n <= 0 {
		return nil, nil
	}
	out := make([]byte, n)
	_, err := io.ReadFull(r, out)
	return out, err
}

func probeHandshakeBytes(probe []byte, cfg *ProtocolConfig, table *sudoku.Table, packedUplink bool) error {
	rc := &readOnlyConn{Reader: bytes.NewReader(probe)}
	_, obfsConn := buildServerObfsConn(rc, cfg, table, packedUplink, false)
	seed := ServerAEADSeed(cfg.Key)
	pskC2S, pskS2C := derivePSKDirectionalBases(seed)
	// Server side: recv is client->server, send is server->client.
	cConn, err := crypto.NewRecordConn(obfsConn, cfg.AEADMethod, pskS2C, pskC2S)
	if err != nil {
		return err
	}

	msg, err := ReadKIPMessage(cConn)
	if err != nil {
		return err
	}
	if msg.Type != KIPTypeClientHello {
		return fmt.Errorf("unexpected handshake message: %d", msg.Type)
	}
	ch, err := DecodeKIPClientHelloPayload(msg.Payload)
	if err != nil {
		return err
	}
	if absInt64(time.Now().Unix()-ch.Timestamp.Unix()) > int64(kipHandshakeSkew.Seconds()) {
		return fmt.Errorf("time skew/replay")
	}

	return nil
}

// probeCandidate is one way the client may have encoded its handshake: a table and an uplink layout.
type probeCandidate struct {
	table        *sudoku.Table
	packedUplink bool
}

// selectTableByProbe detects the table and the uplink layout (pure or packed) of the client handshake.
func selectTableByProbe(r *bufio.Reader, cfg *ProtocolConfig, tables []*sudoku.Table) (*sudoku.Table, bool, []byte, error) {
	const (
		maxProbeBytes = 64 * 1024
		readChunk     = 4 * 1024
	)
	if len(tables) == 0 {
		return nil, false, nil, fmt.Errorf("no table candidates")
	}
	if len(tables) > 255 {
		return nil, false, nil, fmt.Errorf("too many table candidates: %d", len(tables))
	}

	// Every table is tried with both uplink layouts; candidates are pruned as they fail.
	candidates := make([]probeCandidate, 0, len(tables)*2)
	for _, t := range tables {
		if t != nil {
			candidates = append(candidates, probeCandidate{table: t}, probeCandidate{table: t, packedUplink: true})
		}
	}
	if len(candidates) == 0 {
		return nil, false, nil, fmt.Errorf("no table candidates")
	}

	probe, err := drainBuffered(r)
	if err != nil {
		return nil, false, nil, fmt.Errorf("drain buffered bytes failed: %w", err)
	}

	// Most handshakes are decided by the bytes bufio already holds, so the read chunk is
	// only taken once another read is needed.
	var chunk []byte
	defer func() { _ = pool.Put(chunk) }()
	for {
		if len(candidates) == 1 {
			tail, err := drainBuffered(r)
			if err != nil {
				return nil, false, nil, fmt.Errorf("drain buffered bytes failed: %w", err)
			}
			probe = append(probe, tail...)
			return candidates[0].table, candidates[0].packedUplink, probe, nil
		}

		needMore := false
		next := candidates[:0]
		for _, c := range candidates {
			err := probeHandshakeBytes(probe, cfg, c.table, c.packedUplink)
			if err == nil {
				tail, err := drainBuffered(r)
				if err != nil {
					return nil, false, nil, fmt.Errorf("drain buffered bytes failed: %w", err)
				}
				probe = append(probe, tail...)
				return c.table, c.packedUplink, probe, nil
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				needMore = true
				next = append(next, c)
			}
			// Definitive mismatch: drop table.
		}
		candidates = next

		if len(candidates) == 0 || !needMore {
			return nil, false, probe, fmt.Errorf("handshake table selection failed")
		}
		if len(probe) >= maxProbeBytes {
			return nil, false, probe, fmt.Errorf("handshake probe exceeded %d bytes", maxProbeBytes)
		}

		if chunk == nil {
			chunk = pool.Get(readChunk)
		}
		n, err := r.Read(chunk)
		if n > 0 {
			probe = append(probe, chunk[:n]...)
		}
		if err != nil {
			return nil, false, probe, fmt.Errorf("handshake probe read failed: %w", err)
		}
	}
}
