package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/utils"

	"github.com/metacubex/randv2"
)

type VlessFragmentOptions struct {
	Enabled  bool   `proxy:"enabled,omitempty"`
	Length   string `proxy:"length,omitempty"`
	Interval string `proxy:"interval,omitempty"`
}

type helloFragment struct {
	length, interval utils.Range[uint16]
}

func (o VlessFragmentOptions) parse(tls bool, network string) (*helloFragment, error) {
	if !o.Enabled {
		return nil, nil
	}
	if !tls || (network != "" && network != "tcp") {
		return nil, errors.New("VLESS fragment requires TLS over TCP")
	}
	length, err := utils.NewUnsignedRange[uint16](o.Length)
	if err != nil || length.Start() == 0 {
		return nil, errors.New("invalid VLESS fragment length")
	}
	interval, err := utils.NewUnsignedRange[uint16](o.Interval)
	if err != nil || interval.End() > 1000 {
		return nil, errors.New("invalid VLESS fragment interval (0-1000 ms)")
	}
	return &helloFragment{length, interval}, nil
}

type helloFragmentConn struct {
	net.Conn
	ctx      context.Context
	fragment helloFragment
	sent     atomic.Bool
}

func fragmentSample(r utils.Range[uint16]) int {
	return int(r.Start()) + randv2.IntN(int(r.End()-r.Start())+1)
}

// Split writes only. TLS record framing and all following records stay intact.
func (c *helloFragmentConn) Write(p []byte) (int, error) {
	if len(p) == 0 || c.sent.Swap(true) || len(p) < 9 || p[0] != 22 || p[1] != 3 || p[5] != 1 {
		return c.Conn.Write(p)
	}
	size := 5 + int(binary.BigEndian.Uint16(p[3:5]))
	if size < 9 || size > len(p) {
		return c.Conn.Write(p)
	}
	written := 0
	for written < size {
		if err := c.ctx.Err(); err != nil {
			return written, err
		}
		end := written + fragmentSample(c.fragment.length)
		if end > size {
			end = size
		}
		n, err := c.Conn.Write(p[written:end])
		written += n
		if err != nil {
			return written, err
		}
		if written != end {
			return written, io.ErrShortWrite
		}
		if written < size {
			if ms := fragmentSample(c.fragment.interval); ms > 0 {
				timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
				select {
				case <-c.ctx.Done():
					timer.Stop()
					return written, c.ctx.Err()
				case <-timer.C:
				}
			}
		}
	}
	if written == len(p) {
		return written, nil
	}
	n, err := c.Conn.Write(p[written:])
	return written + n, err
}
