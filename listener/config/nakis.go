package config

import "encoding/json"

type NakisServer struct {
	Enable      bool   `json:"enable"`
	Listen      string `json:"listen"`
	Key         string `json:"key"`
	Security    string `json:"security,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	PrivateKey  string `json:"private-key,omitempty"`
	ECHKey      string `json:"ech-key,omitempty"`
	MaxStreams  int    `json:"max-streams,omitempty"`
	Window      int    `json:"window,omitempty"`
	MaxWindow   int    `json:"max-window,omitempty"`
	SendPack    int    `json:"send-pack,omitempty"`
	SendTail    int    `json:"send-tail,omitempty"`
	ShapeUp     string `json:"shape-up,omitempty"`
}

func (s NakisServer) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}
