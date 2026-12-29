package config

import (
	"encoding/json"

	"github.com/metacubex/mihomo/listener/sing"
)

// SudokuServer describes a Sudoku inbound server configuration.
// It is internal to the listener layer and mainly used for logging and wiring.
type SudokuServer struct {
	Enable                 bool     `json:"enable"`
	Listen                 string   `json:"listen"`
	Key                    string   `json:"key"`
	AEADMethod             string   `json:"aead-method,omitempty"`
	TableType              string   `json:"table-type,omitempty"`
	HandshakeTimeoutSecond *int     `json:"handshake-timeout,omitempty"`
	EnablePureDownlink     *bool    `json:"enable-pure-downlink,omitempty"`
	CustomTable            string   `json:"custom-table,omitempty"`
	CustomTables           []string `json:"custom-tables,omitempty"`
	DisableHTTPMask        bool     `json:"disable-http-mask,omitempty"`
	HTTPMaskMode           string   `json:"http-mask-mode,omitempty"`
	PathRoot               string   `json:"path-root,omitempty"`
	Fallback               string   `json:"fallback,omitempty"`

	// Version 2: Key is then the server's private key.
	Version     int          `json:"version,omitempty"`
	Users       []SudokuUser `json:"users,omitempty"`
	PaddingRate float64      `json:"padding-rate,omitempty"` // in [0, 1]
	UDPMode     string       `json:"udp-mode,omitempty"`

	// mihomo private extension (not the part of standard Sudoku protocol)
	MuxOption sing.MuxOption `json:"mux-option,omitempty"`
}

// SudokuUser is a version 2 user: its credential and, for logs and rules,
// its name.
type SudokuUser struct {
	Key   string `json:"key"`
	Alias string `json:"alias,omitempty"`
}

func (s SudokuServer) String() string {
	b, _ := json.Marshal(s)
	return string(b)
}
