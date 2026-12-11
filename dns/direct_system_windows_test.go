package dns

import (
	"testing"
	"unsafe"
)

func TestWindowsRouteLayout(t *testing.T) {
	var r directWinRoute
	if unsafe.Sizeof(r) != 104 || unsafe.Offsetof(r.Prefix) != 12 || unsafe.Offsetof(r.NextHop) != 44 || unsafe.Offsetof(r.Metric) != 84 || unsafe.Offsetof(r.Age) != 96 {
		t.Fatal("Windows SDK route ABI mismatch")
	}
}
