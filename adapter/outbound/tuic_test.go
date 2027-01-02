package outbound

import "testing"

func TestNewTuicInitialPacketSize(t *testing.T) {
	testCases := []struct {
		name   string
		option TuicOption
	}{
		{
			name: "v5",
			option: TuicOption{
				Name:     "tuic-v5",
				Server:   "1.2.3.4",
				Port:     443,
				UUID:     "00000000-0000-0000-0000-000000000001",
				Password: "test",
			},
		},
		{
			name: "v4",
			option: TuicOption{
				Name:   "tuic-v4",
				Server: "1.2.3.4",
				Port:   443,
				Token:  "test-token",
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tuicOutbound, err := NewTuic(tc.option)
			if err != nil {
				t.Fatalf("NewTuic() error = %v", err)
			}
			if got, want := tuicOutbound.quicConfig.InitialPacketSize, uint16(1200); got != want {
				t.Errorf("quicConfig.InitialPacketSize = %d, want %d", got, want)
			}
		})
	}
}
