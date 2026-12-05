package config

import (
	"encoding/json"
)

type NakisServer struct {
	Enable           bool   `json:"enable"`
	Listen           string `json:"listen"`
	UUID             string `json:"uuid"`
	TLS              bool   `json:"tls"`
	Certificate      string `json:"certificate,omitempty"`
	PrivateKey       string `json:"private-key,omitempty"`
	ECHKey           string `json:"ech-key,omitempty"`
	HandshakeTimeout int    `json:"handshake-timeout,omitempty"`
	IdleTimeout      int    `json:"idle-timeout,omitempty"`
	ShutdownTimeout  int    `json:"shutdown-timeout,omitempty"`
	HalfCloseTimeout int    `json:"half-close-timeout,omitempty"`
	MaxConns         int    `json:"max-conns,omitempty"`
	SendPack         int    `json:"send-pack,omitempty"`
	SendTail         int    `json:"send-tail,omitempty"`
	SendQuiet        int    `json:"send-quiet,omitempty"`
	UDP              bool   `json:"udp"`
	UDPJitter        int    `json:"udp-jitter,omitempty"`
	UDPIdleTimeout   int    `json:"udp-idle-timeout,omitempty"`
}

func (s NakisServer) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}
