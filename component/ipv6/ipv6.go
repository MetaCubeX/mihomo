// Package ipv6 implements the tri-state IPv6 switch shared by the
// configuration, resolver and DNS layers.
package ipv6

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"go.yaml.in/yaml/v3"
)

// Mode is the value of an `ipv6` configuration switch.
type Mode uint8

const (
	// Off disables IPv6.
	Off Mode = iota
	// On enables IPv6.
	On
	// Auto enables IPv6 only while the current network provides IPv6 connectivity.
	Auto
)

// String returns the configuration spelling of m.
func (m Mode) String() string {
	switch m {
	case Off:
		return "false"
	case On:
		return "true"
	case Auto:
		return "auto"
	default:
		return fmt.Sprintf("ipv6.Mode(%d)", uint8(m))
	}
}

// Enabled reports whether IPv6 should be used right now.
func (m Mode) Enabled() bool {
	return m.enabled(Available())
}

func (m Mode) enabled(available bool) bool {
	switch m {
	case On:
		return true
	case Auto:
		return available
	default:
		return false
	}
}

func parseMode(text string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "auto":
		return Auto, nil
	case "true", "on":
		return On, nil
	case "false", "off":
		return Off, nil
	default:
		return Off, fmt.Errorf("invalid ipv6 mode %q: expected true, false or auto", text)
	}
}

// UnmarshalYAML accepts YAML booleans as well as the string "auto".
func (m *Mode) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New(`ipv6 must be true, false or "auto"`)
	}
	switch node.Tag {
	case "!!bool":
		var enabled bool
		if err := node.Decode(&enabled); err != nil {
			return err
		}
		if enabled {
			*m = On
		} else {
			*m = Off
		}
		return nil
	case "!!str":
		mode, err := parseMode(node.Value)
		if err != nil {
			return err
		}
		*m = mode
		return nil
	default:
		return fmt.Errorf("invalid ipv6 mode %q: expected true, false or auto", node.Value)
	}
}

// UnmarshalJSON accepts JSON booleans as well as the string "auto".
func (m *Mode) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	switch string(data) {
	case "true":
		*m = On
		return nil
	case "false":
		*m = Off
		return nil
	}
	if len(data) != 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		mode, err := parseMode(text)
		if err != nil {
			return err
		}
		*m = mode
		return nil
	}
	return fmt.Errorf("invalid ipv6 mode %s: expected true, false or \"auto\"", string(data))
}

// MarshalJSON keeps boolean output for true/false so existing API clients are
// unaffected, and emits "auto" for Auto.
func (m Mode) MarshalJSON() ([]byte, error) {
	switch m {
	case On:
		return []byte("true"), nil
	case Off:
		return []byte("false"), nil
	case Auto:
		return []byte(`"auto"`), nil
	default:
		return nil, fmt.Errorf("invalid ipv6 mode %d", uint8(m))
	}
}

// MarshalYAML mirrors MarshalJSON.
func (m Mode) MarshalYAML() (any, error) {
	switch m {
	case On:
		return true, nil
	case Off:
		return false, nil
	case Auto:
		return "auto", nil
	default:
		return nil, fmt.Errorf("invalid ipv6 mode %d", uint8(m))
	}
}

// current holds the top-level ipv6 mode of the running configuration.
// Its zero value is Off, matching the historical resolver.DisableIPv6 default.
var current atomic.Uint32

// SetMode records the top-level ipv6 mode used by runtime lookups.
func SetMode(m Mode) {
	if m > Auto {
		m = Off
	}
	current.Store(uint32(m))
}

// CurrentMode returns the top-level ipv6 mode set by the running configuration.
func CurrentMode() Mode {
	return Mode(current.Load())
}

// Enabled reports whether the top-level ipv6 switch currently allows IPv6.
func Enabled() bool {
	return CurrentMode().Enabled()
}
