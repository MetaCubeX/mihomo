package dialer

import "testing"

func TestCanSwitchHotspot(t *testing.T) {
	for _, tc := range []struct {
		state, clients uint32
		forward, want  bool
	}{
		{0, 0, true, false}, {1, 0, true, true}, {1, 0, false, false}, {1, 1, true, false}, {2, 0, true, false}, {3, 0, true, false},
	} {
		if got := canSwitchHotspot(tc.state, tc.clients, tc.forward); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}
