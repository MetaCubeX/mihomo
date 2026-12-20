//go:build no_naive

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
	if err == nil || !strings.Contains(err.Error(), "no_naive") {
		t.Fatalf("unsupported Naive must fail with a build-tag error: %v", err)
	}
}
