package ipv6

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

func TestModeUnmarshalYAML(t *testing.T) {
	tests := []struct {
		input string
		want  Mode
	}{
		{"true", On},
		{"false", Off},
		{"auto", Auto},
		{`"auto"`, Auto},
		{"AUTO", Auto},
		{`"true"`, On},
		{`"false"`, Off},
	}
	for _, test := range tests {
		var value struct {
			IPv6 Mode `yaml:"ipv6"`
		}
		if err := yaml.Unmarshal([]byte("ipv6: "+test.input), &value); err != nil {
			t.Fatalf("unmarshal %q: %v", test.input, err)
		}
		if value.IPv6 != test.want {
			t.Fatalf("unmarshal %q = %v, want %v", test.input, value.IPv6, test.want)
		}
	}

	for _, input := range []string{"maybe", "1", "[auto]"} {
		var value struct {
			IPv6 Mode `yaml:"ipv6"`
		}
		if err := yaml.Unmarshal([]byte("ipv6: "+input), &value); err == nil {
			t.Fatalf("unmarshal %q unexpectedly succeeded: %v", input, value.IPv6)
		}
	}
}

func TestModeUnmarshalJSON(t *testing.T) {
	tests := []struct {
		input string
		want  Mode
	}{
		{"true", On},
		{"false", Off},
		{`"auto"`, Auto},
		{`"AUTO"`, Auto},
		{`"true"`, On},
		{`"false"`, Off},
	}
	for _, test := range tests {
		var value Mode
		if err := json.Unmarshal([]byte(test.input), &value); err != nil {
			t.Fatalf("unmarshal %q: %v", test.input, err)
		}
		if value != test.want {
			t.Fatalf("unmarshal %q = %v, want %v", test.input, value, test.want)
		}
	}

	for _, input := range []string{"1", `"maybe"`, "null", "{}"} {
		var value Mode
		if err := json.Unmarshal([]byte(input), &value); err == nil {
			t.Fatalf("unmarshal %q unexpectedly succeeded: %v", input, value)
		}
	}
}

func TestModeMarshal(t *testing.T) {
	tests := []struct {
		mode   Mode
		json   string
		yaml   string
		string string
	}{
		{On, `true`, "true", "true"},
		{Off, `false`, "false", "false"},
		{Auto, `"auto"`, "auto", "auto"},
	}
	for _, test := range tests {
		data, err := json.Marshal(struct {
			IPv6 Mode `json:"ipv6"`
		}{test.mode})
		if err != nil {
			t.Fatalf("marshal json %v: %v", test.mode, err)
		}
		if got, want := string(data), `{"ipv6":`+test.json+`}`; got != want {
			t.Fatalf("marshal json %v = %s, want %s", test.mode, got, want)
		}

		data, err = yaml.Marshal(struct {
			IPv6 Mode `yaml:"ipv6"`
		}{test.mode})
		if err != nil {
			t.Fatalf("marshal yaml %v: %v", test.mode, err)
		}
		if got, want := string(data), "ipv6: "+test.yaml+"\n"; got != want {
			t.Fatalf("marshal yaml %v = %q, want %q", test.mode, got, want)
		}

		if got := test.mode.String(); got != test.string {
			t.Fatalf("string %v = %q, want %q", test.mode, got, test.string)
		}
	}
}

func TestModeEnabled(t *testing.T) {
	if !On.enabled(false) || !On.enabled(true) {
		t.Fatal("on mode must always be enabled")
	}
	if Off.enabled(false) || Off.enabled(true) {
		t.Fatal("off mode must always be disabled")
	}
	if Auto.enabled(true) != true || Auto.enabled(false) != false {
		t.Fatal("auto mode must follow availability")
	}
}

func TestAutoModeUsesDetector(t *testing.T) {
	oldMode := CurrentMode()
	oldSystem := system
	defer func() {
		SetMode(oldMode)
		system = oldSystem
	}()

	available := false
	system = &detector{probe: func() bool { return available }, ttl: 0}

	SetMode(Auto)
	if Enabled() {
		t.Fatal("auto mode enabled without connectivity")
	}
	available = true
	if !Enabled() {
		t.Fatal("auto mode disabled with connectivity")
	}
	available = false
	if Enabled() {
		t.Fatal("auto mode stayed enabled after connectivity disappeared")
	}
}

func TestDetectorCache(t *testing.T) {
	calls := 0
	d := &detector{
		probe: func() bool {
			calls++
			return calls == 1
		},
		ttl: time.Minute,
	}
	if !d.available() {
		t.Fatal("first probe should be true")
	}
	if !d.available() {
		t.Fatal("cached probe should still be true")
	}
	if calls != 1 {
		t.Fatalf("probe called %d times, want 1", calls)
	}
}

func TestUsableIPv6(t *testing.T) {
	tests := map[string]bool{
		"2606:4700:4700::1111": true,
		"2001:db8::1":          true,
		"64:ff9b::1":           true,
		"fd00::1":              false,
		"fdfe:dcba:9876::1":    false,
		"fe80::1":              false,
		"::1":                  false,
		"::":                   false,
		"192.168.1.1":          false,
		"::ffff:8.8.8.8":       false,
	}
	for address, want := range tests {
		if got := usableIPv6(netip.MustParseAddr(address)); got != want {
			t.Fatalf("usableIPv6(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestAnyRoutableIPv6(t *testing.T) {
	addr := func(text string) netip.Addr { return netip.MustParseAddr(text) }
	global := addr("2606:4700:4700::1111")
	other := addr("2001:db8::1")
	probed := []netip.Addr{}
	route := func(candidate netip.Addr) bool {
		probed = append(probed, candidate)
		return candidate == global
	}
	if !anyRoutableIPv6([]netip.Addr{addr("::1"), addr("fd00::1"), global}, route) {
		t.Fatal("a usable IPv6 address with an outbound route should count")
	}
	if len(probed) != 1 || probed[0] != global {
		t.Fatalf("route lookup probed %v, want only %v", probed, global)
	}
	probed = nil
	if anyRoutableIPv6([]netip.Addr{other}, func(netip.Addr) bool { return false }) {
		t.Fatal("an address without an IPv6 route must not count")
	}
	called := false
	if anyRoutableIPv6([]netip.Addr{addr("fe80::1"), addr("fd00::1")}, func(netip.Addr) bool { called = true; return true }) {
		t.Fatal("local-only IPv6 addresses must not count")
	}
	if called {
		t.Fatal("route lookup should not run for local-only IPv6 addresses")
	}
}

func TestAvailableEnvOverride(t *testing.T) {
	oldSystem := system
	defer func() { system = oldSystem }()
	system = &detector{probe: func() bool { return false }, ttl: time.Minute}

	t.Setenv("SKIP_SYSTEM_IPV6_CHECK", "1")
	if !Available() {
		t.Fatal("SKIP_SYSTEM_IPV6_CHECK should force availability")
	}
}

func TestCurrentMode(t *testing.T) {
	oldMode := CurrentMode()
	defer SetMode(oldMode)

	SetMode(On)
	if CurrentMode() != On || !Enabled() {
		t.Fatal("on mode not applied")
	}
	SetMode(Off)
	if CurrentMode() != Off || Enabled() {
		t.Fatal("off mode not applied")
	}
	SetMode(Mode(42))
	if CurrentMode() != Off {
		t.Fatal("invalid mode should fall back to off")
	}
}
