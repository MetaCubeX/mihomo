package runtime

import (
	"context"
	"net"
	"time"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/seal"
)

func (s *scout) dialSeal(ctx context.Context, addr string) (*carrier, error) {
	dial := func(dctx context.Context) (net.Conn, error) {
		raw, err := s.dialTCP(dctx, addr)
		if err == nil {
			tuneConn(raw)
		}
		return raw, err
	}
	conn, err := seal.Dial(ctx, dial, seal.Call{
		Key:     s.key,
		Timeout: s.handshake,
	})
	if err != nil {
		return nil, err
	}
	return &carrier{sess: nmux.ClientWith(conn, s.mux), opened: time.Now()}, nil
}
