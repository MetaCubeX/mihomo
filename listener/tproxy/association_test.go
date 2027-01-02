package tproxy

import (
	"net"
	"strconv"
	"testing"

	"github.com/metacubex/mihomo/component/nat"
	C "github.com/metacubex/mihomo/constant"
)

func TestTrimReplySocketsByAssociation(t *testing.T) {
	table := nat.New()
	for _, key := range []string{"a", "b"} {
		table.GetOrCreate(key, func() C.PacketSender { return nil })
		for i := 0; i < 256; i++ {
			table.AddForLocalConn(key, strconv.Itoa(i), &net.UDPConn{})
		}
	}
	trimReplySockets(table, "b")
	for key, want := range map[string]int{"a": 256, "b": 192} {
		count := 0
		table.RangeForLocalConn(key, func(string, *net.UDPConn) bool {
			count++
			return true
		})
		if count != want {
			t.Fatalf("association %s has %d sockets, want %d", key, count, want)
		}
	}
}
