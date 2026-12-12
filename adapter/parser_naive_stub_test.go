//go:build !(with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64))))

package adapter

import (
	"strings"
	"testing"

	"github.com/metacubex/mihomo/constant/features"
)

func TestNaiveUnsupportedBuild(t *testing.T) {
	if features.WithNaive {
		t.Fatal("Naive marked available in unsupported build")
	}
	_, err := ParseProxy(map[string]any{
		"type": "naive", "name": "test", "server": "example.com", "port": 443,
	})
	if err == nil || !strings.Contains(err.Error(), "with_naive") {
		t.Fatalf("unsupported Naive must fail with a build-tag error: %v", err)
	}
}
