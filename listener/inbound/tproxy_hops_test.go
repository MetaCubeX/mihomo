package inbound

import (
	"testing"

	"github.com/metacubex/mihomo/common/structure"
)

func TestTProxyReplyHopLimit(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{
		TagName: "inbound", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer,
	})
	for _, tc := range []struct {
		udp   bool
		value any
		want  int // -1 for invalid inputs
	}{
		{false, nil, 0}, {true, 0, 0}, {true, 1, 1}, {true, 255, 255}, {true, "64", 64},
		{false, 1, -1}, {true, -1, -1}, {true, 256, -1}, {true, 255.5, -1},
		{true, -0.5, -1}, {true, "bogus", -1}, {true, 65537, -1},
	} {
		cfg := &TProxyOption{}
		input := map[string]any{"name": "fixture", "port": 21000, "listen": "127.0.0.1", "udp": tc.udp}
		if tc.value != nil {
			input["udp-reply-hop-limit"] = tc.value
		}
		if err := decoder.Decode(input, cfg); err != nil {
			t.Fatal(err)
		}
		obj, err := NewTProxy(cfg)
		if (err != nil) != (tc.want < 0) {
			t.Fatalf("udp %v hops %v err %v", tc.udp, tc.value, err)
		}
		if err == nil && int(obj.udpOptions.ReplyHopLimit) != tc.want {
			t.Fatalf("hops %v: want %d", tc.value, tc.want)
		}
	}
}
