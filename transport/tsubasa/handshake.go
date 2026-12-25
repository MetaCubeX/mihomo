//go:build !no_tsubasa

package tsubasa

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/metacubex/mihomo/common/net"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/wireguard-go/replay"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	wireVersion         = 2
	capKEM              = 1 << 0
	capStreams          = 1 << 3
	capDatagrams        = 1 << 4
	clientCaps          = capKEM | capStreams | capDatagrams
	kemFrameType        = 0x0e
	phaseBit     uint64 = 1 << 63
	numberLimit         = 1 << 56
)

var (
	errNoStreams     = errors.New("tsubasa: server does not support streams (use tsubasa-tun -streams)")
	errInvalidPacket = errors.New("tsubasa: invalid session packet")
)

func derivePSK(password string) []byte {
	return argon2.IDKey([]byte(password), []byte("tsubasa-psk-v1\x00\x00"), 3, 64*1024, 4, 32)
}

func expandKey(prk []byte, label string, transcript []byte) ([]byte, error) {
	key := make([]byte, 32)
	_, err := io.ReadFull(hkdf.Expand(sha256.New, prk, append([]byte(label), transcript...)), key)
	return key, err
}

func packetAEAD(prk []byte, label string, transcript []byte) (cipher.AEAD, error) {
	key, err := expandKey(prk, label, transcript)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type packetMask struct {
	block cipher.Block
	tls   bool
}

func (m packetMask) wrap(packet []byte) ([]byte, error) {
	if m.block == nil {
		return packet, nil
	}
	buf := make([]byte, 17+len(packet))
	if _, err := rand.Read(buf[:17]); err != nil {
		return nil, err
	}
	if m.tls {
		buf[0], buf[1], buf[2] = 0x17, 3, 3
		binary.BigEndian.PutUint16(buf[3:], uint16(len(buf)-5))
	}
	var iv [aes.BlockSize]byte
	copy(iv[:], buf[5:17])
	cipher.NewCTR(m.block, iv[:]).XORKeyStream(buf[17:], packet)
	return buf, nil
}

func (m packetMask) unwrap(buf []byte) []byte {
	if m.block == nil {
		return buf
	}
	if len(buf) < 17 {
		return nil
	}
	var iv [aes.BlockSize]byte
	copy(iv[:], buf[5:17])
	cipher.NewCTR(m.block, iv[:]).XORKeyStream(buf[17:], buf[17:])
	return buf[17:]
}

// 每个密钥阶段使用独立的计数器和重放窗口。KEM 完成后丢弃整个旧阶段。
type sessionKeys struct {
	id         uint32
	mask       packetMask
	send, recv cipher.AEAD
	datagrams  bool
	kemOnly    bool
	phase      uint64
	next       [16]atomic.Uint64
	mu         sync.Mutex
	seen       [16]*replay.Filter
}

func (s *sessionKeys) seal(path byte, frame []byte) ([]byte, error) {
	if int(path) >= len(s.next) || len(frame) == 0 || (frame[0]&0x3f == kemFrameType) != s.kemOnly {
		return nil, errInvalidPacket
	}
	number := s.next[path].Add(1) - 1
	if number >= numberLimit {
		return nil, errors.New("tsubasa: packet counter exhausted")
	}
	buf := make([]byte, 12, 12+len(frame)+s.send.Overhead())
	binary.BigEndian.PutUint32(buf, s.id)
	binary.BigEndian.PutUint64(buf[4:], s.phase|uint64(path)<<56|number)
	var nonce [12]byte
	copy(nonce[4:], buf[4:])
	return s.mask.wrap(s.send.Seal(buf, nonce[:], frame, buf))
}

// 原地解密，返回的帧与 packet 共用缓冲区。
func (s *sessionKeys) open(packet []byte) (byte, uint64, []byte, error) {
	packet = s.mask.unwrap(packet)
	if len(packet) < 12+1+s.recv.Overhead() || binary.BigEndian.Uint32(packet) != s.id {
		return 0, 0, nil, errInvalidPacket
	}
	counter := binary.BigEndian.Uint64(packet[4:])
	path := byte(counter>>56) & 0x7f
	if counter&phaseBit != s.phase || int(path) >= len(s.seen) {
		return 0, 0, nil, errInvalidPacket
	}
	var nonce [12]byte
	copy(nonce[4:], packet[4:12])
	frame, err := s.recv.Open(packet[12:12], nonce[:], packet[12:], packet[:12])
	if err != nil || (frame[0]&0x3f == kemFrameType) != s.kemOnly {
		return 0, 0, nil, errInvalidPacket
	}
	// 必须先认证，避免伪造的大计数器推进窗口。
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[path] == nil {
		s.seen[path] = new(replay.Filter)
	}
	if !s.seen[path].ValidateCounter(counter&(numberLimit-1), numberLimit) {
		return 0, 0, nil, errors.New("tsubasa: replayed or stale packet")
	}
	return path, counter, frame, nil
}

func handshakeSize() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(280-128+1))
	if err != nil {
		return 0, err
	}
	return 128 + int(n.Int64()), nil
}

func makeInit(psk []byte, key *ecdh.PrivateKey) ([]byte, error) {
	pub := key.PublicKey().Bytes()
	aead, err := packetAEAD(psk, "tsubasa-handshake-v1|", pub)
	if err != nil {
		return nil, err
	}
	size, err := handshakeSize()
	if err != nil {
		return nil, err
	}
	packet := make([]byte, size)
	copy(packet[4:], pub)
	if _, err := rand.Read(packet[36:48]); err != nil {
		return nil, err
	}
	body := packet[48 : size-aead.Overhead()]
	binary.BigEndian.PutUint64(body, uint64(time.Now().Unix()))
	copy(body[8:], []byte{1, 2, wireVersion, wireVersion, 2, 8, clientCaps})
	return aead.Seal(packet[:48], packet[36:48], body, pub), nil
}

func parseResponse(body []byte) (uint32, byte, error) {
	id := binary.BigEndian.Uint32(body[8:])
	var versions []byte
	var caps byte
	for fields := body[12:]; len(fields) > 0 && fields[0] != 0; {
		if len(fields) < 2 || len(fields) < 2+int(fields[1]) {
			return 0, 0, errors.New("tsubasa: malformed handshake fields")
		}
		value := fields[2 : 2+int(fields[1])]
		switch fields[0] {
		case 1:
			versions = value
		case 2:
			if len(value) > 0 {
				caps = value[0] & clientCaps
			}
		}
		fields = fields[2+len(value):]
	}
	if id == 0 && len(versions) == 2 {
		return 0, 0, fmt.Errorf("tsubasa: incompatible server versions %d-%d, expected v2", versions[0], versions[1])
	}
	if id == 0 || len(versions) != 1 || versions[0] != wireVersion {
		return 0, 0, errors.New("tsubasa: invalid session ID or protocol version")
	}
	if caps&capStreams == 0 {
		return 0, 0, errNoStreams
	}
	return id, caps, nil
}

func acceptResponse(psk []byte, keys []*ecdh.PrivateKey, packet []byte) (*sessionKeys, []byte, error) {
	if len(packet) < 128 {
		return nil, nil, nil
	}
	for _, key := range keys {
		transcript := append(key.PublicKey().Bytes(), packet[:32]...)
		aead, err := packetAEAD(psk, "tsubasa-handshake-v1|", transcript)
		if err != nil {
			return nil, nil, err
		}
		body, err := aead.Open(nil, packet[32:44], packet[44:], packet[:32])
		if err != nil {
			continue
		}
		id, caps, err := parseResponse(body)
		if err != nil {
			return nil, nil, err
		}
		peer, err := ecdh.X25519().NewPublicKey(packet[:32])
		if err != nil {
			return nil, nil, err
		}
		shared, err := key.ECDH(peer)
		if err != nil {
			return nil, nil, err
		}
		prk := hkdf.Extract(sha256.New, shared, psk)
		transcript = append(transcript, wireVersion)
		s := &sessionKeys{id: id, datagrams: caps&capDatagrams != 0, kemOnly: caps&capKEM != 0}
		s.send, err = packetAEAD(prk, "tsubasa key c2s v0|", transcript)
		if err != nil {
			return nil, nil, err
		}
		s.recv, err = packetAEAD(prk, "tsubasa key s2c v0|", transcript)
		if err != nil {
			return nil, nil, err
		}
		var chain []byte
		if s.kemOnly {
			chain, err = expandKey(prk, "tsubasa chain v1|", binary.LittleEndian.AppendUint64(transcript, uint64(caps)))
		}
		return s, chain, err
	}
	return nil, nil, nil
}

// 同一轮的无关报文不延长等待时间，两个阶段共用握手的总超时。
func exchangePackets(conn net.Conn, send func() error, accept func([]byte) (bool, error)) error {
	buf := make([]byte, 65535)
	for wait := 250 * time.Millisecond; ; wait *= 2 {
		if err := send(); err != nil {
			return err
		}
		if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return err
		}
		for {
			n, err := conn.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return err
			}
			if done, err := accept(buf[:n]); done || err != nil {
				return err
			}
		}
	}
}

func handshake(ctx context.Context, conn net.Conn, psk []byte, obfs bool, prefix string) (_ *sessionKeys, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	defer N.SetupContextForConn(ctx, conn)(&err)

	var mask packetMask
	if obfs {
		key := sha256.Sum256(append([]byte("tsubasa-obfs-v1\x00"), psk...))
		mask.block, err = aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		mask.tls = prefix == "tls"
	}
	var attempts []*ecdh.PrivateKey
	var session *sessionKeys
	var chain []byte
	err = exchangePackets(conn, func() error {
		// 重传必须换临时密钥，同时保留旧密钥以接受迟到的响应。
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return err
		}
		attempts = append(attempts, key)
		packet, err := makeInit(psk, key)
		if err != nil {
			return err
		}
		packet, err = mask.wrap(packet)
		if err != nil {
			return err
		}
		_, err = conn.Write(packet)
		return err
	}, func(packet []byte) (bool, error) {
		var err error
		session, chain, err = acceptResponse(psk, attempts, mask.unwrap(packet))
		return session != nil, err
	})
	if err != nil {
		return nil, err
	}
	session.mask = mask
	if session.kemOnly {
		session, err = exchangeKEM(conn, session, chain)
		if err != nil {
			return nil, err
		}
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	return session, nil
}

const (
	kemPiece     = 89
	keyPieces    = (mlkem.EncapsulationKeySize768 + kemPiece - 1) / kemPiece
	cipherPieces = (mlkem.CiphertextSize768 + kemPiece - 1) / kemPiece
)

func (s *sessionKeys) sendKEM(conn net.Conn, kind, n, index byte, seed uint32, data []byte) error {
	size, err := handshakeSize()
	if err != nil {
		return err
	}
	frame := make([]byte, size-28)
	frame[0], frame[1], frame[2], frame[3] = kemFrameType, kind, n, index
	binary.BigEndian.PutUint32(frame[4:], seed)
	frame[8] = byte(len(data))
	copy(frame[9:], data)
	packet, err := s.seal(0, frame)
	if err != nil {
		return err
	}
	_, err = conn.Write(packet)
	return err
}

func exchangeKEM(conn net.Conn, initial *sessionKeys, chain []byte) (*sessionKeys, error) {
	key, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	pub := key.EncapsulationKey().Bytes()
	padded := make([]byte, keyPieces*kemPiece)
	copy(padded, pub)
	sources := make([][]byte, keyPieces)
	for i := range sources {
		sources[i] = padded[i*kemPiece : (i+1)*kemPiece]
	}
	parts := make([][]byte, cipherPieces)
	repairs := make(map[uint32][]byte)
	var request, have byte
	err = exchangePackets(conn, func() error {
		if request != 0 {
			if err := initial.sendKEM(conn, 5, have, request, 0, nil); err != nil {
				return err
			}
		}
		request++
		if have != 0 {
			return nil
		}
		for i, source := range sources {
			if err := initial.sendKEM(conn, 1, keyPieces, byte(i), 0, source); err != nil {
				return err
			}
		}
		extra, err := rand.Int(rand.Reader, big.NewInt(5))
		if err != nil {
			return err
		}
		for i := 0; i < keyPieces+int(extra.Int64()); i++ {
			var raw [4]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return err
			}
			seed := binary.BigEndian.Uint32(raw[:])
			if err := initial.sendKEM(conn, 2, keyPieces, 0, seed, handshakeFEC.encodeRepair(sources, seed)); err != nil {
				return err
			}
		}
		return nil
	}, func(packet []byte) (bool, error) {
		_, _, frame, err := initial.open(packet)
		if err != nil || len(frame) < 9 || frame[2] != cipherPieces || len(frame) < 9+int(frame[8]) {
			return false, nil
		}
		data := frame[9 : 9+int(frame[8])]
		index, seed := frame[3], binary.BigEndian.Uint32(frame[4:])
		switch {
		case frame[1] == 3 && index < cipherPieces && len(data) == kemPiece && parts[index] == nil:
			parts[index] = append([]byte(nil), data...)
		case frame[1] == 4 && len(data) == kemPiece+2 && repairs[seed] == nil && len(repairs) < 2*cipherPieces:
			repairs[seed] = append([]byte(nil), data...)
		default:
			return false, nil
		}
		have++
		if have < cipherPieces {
			return false, nil
		}
		if !handshakeFEC.recoverSources(parts, repairs) {
			// 线性相关的修复符号不能算作已收齐，仍须请求补发。
			have = cipherPieces - 1
			return false, nil
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, mlkem.CiphertextSize768)
	for i, p := range parts {
		if len(p) != kemPiece {
			return nil, errors.New("tsubasa: invalid KEM symbol")
		}
		copy(ciphertext[i*kemPiece:], p)
	}
	secret, err := key.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	prk := hkdf.Extract(sha256.New, secret, chain)
	digest := sha256.Sum256(append(pub, ciphertext...))
	s := &sessionKeys{id: initial.id, mask: initial.mask, datagrams: initial.datagrams, phase: phaseBit}
	s.send, err = packetAEAD(prk, "tsubasa key c2s pq v1|", digest[:])
	if err != nil {
		return nil, err
	}
	s.recv, err = packetAEAD(prk, "tsubasa key s2c pq v1|", digest[:])
	if err != nil {
		return nil, err
	}
	// 用新阶段的首包确认密钥切换，服务端收到后可释放 KEM 状态。
	confirmation := make([]byte, 128-28)
	confirmation[0] = 3
	packet, err := s.seal(0, confirmation)
	if err != nil {
		return nil, err
	}
	_, err = conn.Write(packet)
	return s, err
}
