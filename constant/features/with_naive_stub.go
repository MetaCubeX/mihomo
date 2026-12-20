//go:build !(!no_naive && with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64))))

package features

const WithNaive = false
