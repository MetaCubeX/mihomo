package dns

import (
	"math"
	"net"
	"testing"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func makeARecord(name string, ttl uint32) *D.A {
	return &D.A{
		Hdr: D.RR_Header{
			Name:   D.Fqdn(name),
			Rrtype: D.TypeA,
			Class:  D.ClassINET,
			Ttl:    ttl,
		},
		A: net.IPv4(198, 51, 100, 1),
	}
}

func makeOPTRecord(do bool) *D.OPT {
	opt := &D.OPT{
		Hdr: D.RR_Header{
			Name:   ".",
			Rrtype: D.TypeOPT,
		},
	}
	opt.SetUDPSize(1232)
	if do {
		opt.SetDo()
	}
	return opt
}

func TestMinimalTTL_IgnoresOPT(t *testing.T) {
	records := []D.RR{
		makeOPTRecord(false), // Header().Ttl == 0 (RFC 6891 extended RCODE/flags)
		makeARecord("example.com", 300),
	}
	require.Equal(t, uint32(300), minimalTTL(records))
}

func TestUpdateTTL_PreservesOPTAndDecrementsRealRecords(t *testing.T) {
	t.Run("DO=1 OPT flags are not corrupted", func(t *testing.T) {
		opt := makeOPTRecord(true)
		origOPTHeaderTTL := opt.Header().Ttl // 0x8000 (DO bit set)
		a := makeARecord("example.com", 300)

		records := []D.RR{a, opt}
		updateTTL(records, 50)

		require.Equal(t, uint32(50), a.Header().Ttl)
		require.Equal(t, origOPTHeaderTTL, opt.Header().Ttl, "OPT extended RCODE/flags must not be modified")
		require.True(t, opt.Do(), "EDNS0 DO bit must remain set")
	})

	t.Run("DO=0 OPT does not freeze real record TTLs via underflow", func(t *testing.T) {
		opt := makeOPTRecord(false) // Header().Ttl == 0
		a := makeARecord("example.com", 300)

		records := []D.RR{a, opt}
		updateTTL(records, 50)

		require.Equal(t, uint32(50), a.Header().Ttl)
		require.Equal(t, uint32(0), opt.Header().Ttl)
	})
}

func TestUpdateTTL_NoUint32UnderflowWhenTargetExceedsMinimalTTL(t *testing.T) {
	shortRec := makeARecord("short.example.com", 2)
	maxRec := makeARecord("max.example.com", math.MaxUint32)

	// target ttl (10) > minimalTTL (2): delta must not underflow uint32 and wrap maxRec.Ttl down to 1.
	records := []D.RR{shortRec, maxRec}
	updateTTL(records, 10)

	require.Equal(t, uint32(2), shortRec.Header().Ttl)
	require.Equal(t, uint32(math.MaxUint32), maxRec.Header().Ttl)
}
