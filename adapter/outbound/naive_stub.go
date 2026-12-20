//go:build no_naive

package outbound

import "errors"

type Naive struct {
	*Base
}

type NaiveOption struct {
	BasicOption
	Name                string     `proxy:"name"`
	Server              string     `proxy:"server"`
	Port                int        `proxy:"port"`
	UserName            string     `proxy:"username,omitempty"`
	Password            string     `proxy:"password,omitempty"`
	Protocol            string     `proxy:"protocol,omitempty"`
	SNI                 string     `proxy:"sni,omitempty"`
	ECHOpts             ECHOptions `proxy:"ech-opts,omitempty"`
	InsecureConcurrency int        `proxy:"insecure-concurrency,omitempty"`
	ExtraHeaders        string     `proxy:"extra-headers,omitempty"`
	IdleTimeout         int        `proxy:"idle-timeout,omitempty"`
	TunnelTimeout       int        `proxy:"tunnel-timeout,omitempty"`
	CA                  string     `proxy:"ca,omitempty"`
	UDP                 bool       `proxy:"udp,omitempty"`
	UDPOverTCP          bool       `proxy:"udp-over-tcp,omitempty"`
	UDPOverTCPVersion   int        `proxy:"udp-over-tcp-version,omitempty"`
}

func NewNaive(NaiveOption) (*Naive, error) {
	return nil, errors.New("Naive support is disabled by the no_naive build tag")
}
