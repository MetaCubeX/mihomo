//go:build !no_naive && with_naive && with_naive_bridge && ((linux && !android && (((amd64 || arm64 || 386 || arm || riscv64 || loong64) && (cgo || with_purego)) || ((mipsle || (mips64le && !with_musl)) && cgo && !with_purego))) || (darwin && !ios && (amd64 || arm64) && (cgo || with_purego)) || (windows && with_purego && (amd64 || arm64)))

package outbound

type NaiveOption struct {
	BasicOption
	Name                     string `proxy:"name"`
	Server                   string `proxy:"server"`
	Port                     int    `proxy:"port"`
	Username                 string `proxy:"username,omitempty"`
	Password                 string `proxy:"password,omitempty"`
	SNI                      string `proxy:"sni,omitempty"`
	QUIC                     bool   `proxy:"quic,omitempty"`
	UDP                      bool   `proxy:"udp,omitempty"`
	CertificatePath          string `proxy:"certificate-path,omitempty"`
	SkipCertVerify           bool   `proxy:"skip-cert-verify,omitempty"`
	ReceiveWindow            uint64 `proxy:"receive-window,omitempty"`
	QUICSessionReceiveWindow uint64 `proxy:"quic-session-receive-window,omitempty"`
}
