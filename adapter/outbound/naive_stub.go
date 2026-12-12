//go:build !(with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64))))

package outbound

import "fmt"

type Naive struct{ *Base }

func NewNaive(_ NaiveOption) (*Naive, error) {
	return nil, fmt.Errorf("Naive outbound is unavailable: build with_naive using scripts/naive-go.sh on a supported platform with a compatible Cronet configuration")
}
