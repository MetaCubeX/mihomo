package runtime

import (
	"context"
	"net"

	"github.com/metacubex/mihomo/transport/nakis/internal/nmux"
	"github.com/metacubex/mihomo/transport/nakis/internal/seal"
)

func (l *Lair) handleSeal(ctx context.Context, raw net.Conn, mark *connMark, release func()) {
	conn, err := seal.Accept(ctx, raw, seal.Den{
		Key:     l.key,
		Timeout: serverHandshakeTimeout,
		Replay:  l.sealReplay,
	})
	if err != nil {
		l.logger.Debug("海豹の挨拶が合わなかった、クライアントが迷子かも", "remote", raw.RemoteAddr().String(), "err", err)
		if !isTimeout(err) {
			shoo(raw)
		}
		return
	}
	release()
	defer conn.Close()
	sess := nmux.ServerWith(conn, l.muxOpts)
	defer sess.Close()
	l.serveDen(ctx, sess, mark)
}
