package process

import "testing"

// TestReadProcStat covers unusual comm values and independently missing fields.
func TestReadProcStat(t *testing.T) {
	const prefix = "123 (a ) name\n) S 456 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 "
	var identity processIdentity
	identity.readProcStat(prefix + "100 0 0")
	if identity.parentPID != 456 || identity.startTime == 0 || identity.startTime != bootMillis+100000/ticksPerSecond {
		t.Fatalf("unexpected identity: %+v", identity)
	}
	identity = processIdentity{}
	identity.readProcStat(prefix + "bad")
	if identity.parentPID != 456 || identity.startTime != 0 {
		t.Fatalf("unexpected partial identity: %+v", identity)
	}
	for _, stat := range []string{"", "123 (truncated", "123 (name) S 456"} {
		var empty processIdentity
		empty.readProcStat(stat)
		if empty != (processIdentity{}) {
			t.Fatalf("unexpected identity for %q: %+v", stat, empty)
		}
	}
}
