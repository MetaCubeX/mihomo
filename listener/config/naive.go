package config

import "encoding/json"

type NaiveServer struct {
	Enable               bool              `yaml:"enable" json:"enable"`
	Listen               string            `yaml:"listen" json:"listen"`
	Users                map[string]string `yaml:"users" json:"users"`
	Certificate          string            `yaml:"certificate" json:"certificate,omitempty"`
	PrivateKey           string            `yaml:"private-key" json:"private-key,omitempty"`
	ClientAuthType       string            `yaml:"client-auth-type" json:"client-auth-type,omitempty"`
	ClientAuthCert       string            `yaml:"client-auth-cert" json:"client-auth-cert,omitempty"`
	EchKey               string            `yaml:"ech-key" json:"ech-key,omitempty"`
	Network              []string          `yaml:"network" json:"network,omitempty"`
	CongestionController string            `yaml:"congestion-controller" json:"congestion-controller,omitempty"`
	CWND                 int               `yaml:"cwnd" json:"cwnd,omitempty"`
	BBRProfile           string            `yaml:"bbr-profile" json:"bbr-profile,omitempty"`
}

func (c NaiveServer) String() string {
	b, _ := json.Marshal(c)
	return string(b)
}
