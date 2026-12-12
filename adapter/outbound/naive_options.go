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
