package nakis

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	"github.com/metacubex/mihomo/log"
)

type mihomoHandler struct {
	level slog.Level
	attrs []slog.Attr
}

func mihomoLogger() *slog.Logger {
	return slog.New(&mihomoHandler{level: slog.LevelDebug})
}

func (h *mihomoHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h *mihomoHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString("[Nakis] ")
	b.WriteString(r.Message)
	for _, a := range h.attrs {
		appendAttr(&b, a)
	}
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(&b, a)
		return true
	})
	text := b.String()
	switch {
	case r.Level >= slog.LevelError:
		log.Errorln("%s", text)
	case r.Level >= slog.LevelWarn:
		log.Warnln("%s", text)
	case r.Level >= slog.LevelInfo:
		log.Infoln("%s", text)
	default:
		log.Debugln("%s", text)
	}
	return nil
}

func appendAttr(b *strings.Builder, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	b.WriteByte(' ')
	b.WriteString(a.Key)
	b.WriteByte('=')
	b.WriteString(fmt.Sprint(a.Value.Any()))
}

func (h *mihomoHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	next := *h
	next.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &next
}

func (h *mihomoHandler) WithGroup(string) slog.Handler { return h }
