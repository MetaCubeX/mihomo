package outbound

import "testing"

// The server is only asked for its ECH config if the configuration says so.
func TestECHOptionsPublicName(t *testing.T) {
	for _, test := range []struct {
		publicName string
		valid      bool
	}{{"", true}, {"cloudflare-ech.com", true}, {"not a name", false}} {
		config, err := ECHOptions{Enable: true, PublicName: test.publicName}.Parse("127.0.0.1:443")
		if (err == nil) != test.valid {
			t.Fatalf("%q: %v", test.publicName, err)
		}
		if err == nil && config.PublicName != test.publicName {
			t.Fatalf("%q: PublicName %q", test.publicName, config.PublicName)
		}
	}
}
