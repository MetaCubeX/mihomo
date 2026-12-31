package tsubasa

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"

	"github.com/metacubex/mlkem"
	"github.com/metacubex/randv2"
	"golang.org/x/exp/slices"
)

const (
	tlsLegacyVersion       = 0x0303
	tlsVersion13           = 0x0304
	tlsRandomSize          = 32
	tlsMaxSessionID        = 32
	tlsHandshakeHeaderSize = 1 + 3 // type, length
	tlsClientHello         = 1
	tlsServerHello         = 2
	tlsAES128GCM           = 0x1301
	tlsAES256GCM           = 0x1302
	tlsChaCha20Poly1305    = 0x1303

	extServerName          = 0
	extStatusRequest       = 5
	extSupportedGroups     = 10
	extSignatureAlgorithms = 13
	extALPN                = 16
	extSCT                 = 18
	extCompressCertificate = 27
	extPreSharedKey        = 41
	extEarlyData           = 42
	extVersions            = 43
	extPSKModes            = 45
	extKeyShare            = 51
	extQUICParameters      = 57
	extECH                 = 0xfe0d

	hybridGroup = 0x11ec
	x25519Group = 0x001d
)

var echPayloadSizes = [...]int{144, 176, 208, 240}

func extension(b []byte, kind int, data []byte) []byte {
	return appendVector(be.AppendUint16(b, uint16(kind)), data)
}

func tlsMessage(kind byte, body []byte) []byte {
	return append(append24([]byte{kind}, uint32(len(body))), body...)
}

func quicParameters() []byte {
	type parameter struct {
		id    uint64
		value []byte
	}
	versions := []uint32{quicVersion, 0x0a0a0a0a | randv2.Uint32()&0xf0f0f0f0}
	if randv2.IntN(2) == 0 {
		versions[0], versions[1] = versions[1], versions[0]
	}
	info := be.AppendUint32(nil, quicVersion)
	for _, v := range versions {
		info = be.AppendUint32(info, v)
	}
	// RFC 9000 reserves transport parameter IDs of the form 31*N + 27.
	const reserved = ((1 << 62) - 1 - 27) / 31
	params := []parameter{
		{15, nil},                // initial_source_connection_id
		{17, info},               // version_information
		{0x3128, []byte("ORIG")}, // google_connection_options
		{27 + 31*randv2.Uint64N(reserved+1), randomBytes(randv2.IntN(16))},
	}
	for _, p := range [][2]uint64{
		{1, 30000},    // max_idle_timeout
		{3, 1472},     // max_udp_payload_size
		{4, 15 << 20}, // initial_max_data
		{5, 6 << 20},  // initial_max_stream_data_bidi_local
		{6, 6 << 20},  // initial_max_stream_data_bidi_remote
		{7, 6 << 20},  // initial_max_stream_data_uni
		{8, 100},      // initial_max_streams_bidi
		{9, 103},      // initial_max_streams_uni
		{32, 1 << 16}, // max_datagram_frame_size
	} {
		params = append(params, parameter{p[0], appendQUIC(nil, p[1])})
	}
	var b []byte
	for _, i := range randv2.Perm(len(params)) {
		p := params[i]
		b = appendQUIC(b, p.id)
		b = append(appendQUIC(b, uint64(len(p.value))), p.value...)
	}
	return b
}

// Only the registrable label under .com selects the long ticket profile.
// Both the ticket and the Initial token must use the same profile.
func returnLengths(name string) (ticket, token int) {
	const defaultTicket = 192
	host, ok := strings.CutSuffix(name, ".com")
	if !ok {
		return defaultTicket, 0
	}
	switch host[strings.LastIndexByte(host, '.')+1:] {
	case "google", "googleapis", "gstatic", "youtube", "ytimg":
		return 416 + len(name), 70
	}
	return defaultTicket, 0
}

func ticketOffer(size int) []byte {
	identity := appendVector(nil, randomBytes(size))
	identity = append(identity, randomBytes(4)...)
	return appendVector(appendVector(nil, identity), append([]byte{32}, randomBytes(32)...))
}

func (x *clientExchange) clientHello(name string) ([]byte, error) {
	if name == "" {
		name = "www.cloudflare.com"
	}
	single := x.priv
	if !x.oneKey {
		var err error
		single, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
	}
	outer, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := x.priv.PublicKey().Bytes()
	share := append(append([]byte(nil), x.ek...), pub...)
	shares := extension(nil, hybridGroup, share)
	shares = extension(shares, x25519Group, single.PublicKey().Bytes())
	size := echPayloadSizes[int(randomBytes(1)[0])%len(echPayloadSizes)]
	aad := append(append([]byte(nil), pub...), x.ek...)
	fields := requestFields(x.caps)
	fields.path = x.join
	var sealed []byte
	if x.request == nil {
		// A cover-site observation uses a fresh, unrelated GREASE payload.
		sealed = randomBytes(size)
	} else {
		sealed = sealHello(x.request, fields, aad, size)
	}
	ech := []byte{0, 0, 1, 0, 1, randomBytes(1)[0]}
	ech = appendVector(ech, outer.PublicKey().Bytes())
	ech = appendVector(ech, sealed)
	// Build a fresh TLS 1.3 ClientHello using the negotiated h3 parameters.
	// Only the hybrid group and ECH payload carry the tunnel handshake.
	body := append(be.AppendUint16(nil, tlsLegacyVersion), randomBytes(tlsRandomSize)...)
	suites := [...]uint16{tlsAES128GCM, tlsAES256GCM, tlsChaCha20Poly1305}
	body = be.AppendUint16(append(body, 0), uint16(2*len(suites))) // empty session ID
	for _, suite := range suites {
		body = be.AppendUint16(body, suite)
	}
	body = append(body, 1, 0) // null compression
	sni := appendVector(nil, appendVector([]byte{0}, []byte(name)))
	extensions := [][]byte{
		extension(nil, extServerName, sni),
		extension(nil, extStatusRequest, []byte{1, 0, 0, 0, 0}),
		extension(nil, extSupportedGroups, []byte{0, 8, 0x11, 0xec, 0, 29, 0, 23, 0, 24}),
		extension(nil, extSignatureAlgorithms, []byte{0, 16, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1}),
		extension(nil, extALPN, []byte{0, 3, 2, 'h', '3'}),
		extension(nil, extSCT, nil),
		extension(nil, extCompressCertificate, []byte{2, 0, 2}),
		extension(nil, extVersions, be.AppendUint16([]byte{2}, tlsVersion13)),
		extension(nil, extPSKModes, []byte{1, 1}),
		extension(nil, extQUICParameters, quicParameters()),
		extension(nil, extKeyShare, appendVector(nil, shares)),
		extension(nil, extECH, ech),
	}
	if x.returning {
		extensions = append(extensions, extension(nil, extEarlyData, nil))
	}
	var ext []byte
	for _, i := range randv2.Perm(len(extensions)) {
		ext = append(ext, extensions[i]...)
	}
	if x.returning {
		ticket, _ := returnLengths(name)
		ext = extension(ext, extPreSharedKey, ticketOffer(ticket))
	}
	return tlsMessage(tlsClientHello, appendVector(body, ext)), nil
}

type tlsHello struct {
	name      string
	sessionID []byte
	returns   bool
	suite     int
	share     []byte
	payload   []byte
}

func tls13Suite(id int) bool {
	return id >= tlsAES128GCM && id <= tlsChaCha20Poly1305
}

func parseTLSHello(b []byte, server bool) (tlsHello, bool) {
	var h tlsHello
	r := cursor{b: b}
	kind := r.u8()
	size := r.u24()
	if server && kind != tlsServerHello || !server && kind != tlsClientHello ||
		int(size) != len(r.b) || r.u16() != tlsLegacyVersion {
		return h, false
	}
	r.take(tlsRandomSize)
	h.sessionID = r.vector8()
	if len(h.sessionID) > tlsMaxSessionID {
		return h, false
	}
	if server {
		h.suite = r.u16()
		if len(h.sessionID) != 0 || !tls13Suite(h.suite) || r.u8() != 0 {
			return h, false
		}
	} else {
		suites := cursor{b: r.vector16()}
		for len(suites.b) >= 2 {
			v := suites.u16()
			if h.suite == 0 && tls13Suite(v) {
				h.suite = v
			}
		}
		if h.suite == 0 || len(suites.b) > 0 || len(r.vector8()) == 0 {
			return h, false
		}
	}
	ext := cursor{b: r.vector16()}
	if r.bad || len(r.b) != 0 {
		return h, false
	}
	seen := make(map[int]bool)
	hasX25519, tls13 := false, false
	for len(ext.b) > 0 && !ext.bad {
		id := ext.u16()
		v := cursor{b: ext.vector16()}
		if seen[id] {
			return h, false
		}
		seen[id] = true
		switch id {
		case extServerName:
			if server {
				return h, false
			}
			names := cursor{b: v.vector16()}
			for len(names.b) > 0 && !names.bad {
				kind, data := names.u8(), names.vector16()
				if kind == 0 && !names.bad && validServerName(string(data)) {
					h.name = strings.ToLower(string(data))
				}
			}
			if names.bad {
				return h, false
			}
		case extPreSharedKey:
			h.returns = true
			if !server {
				continue
			}
			if v.u16() != 0 {
				return h, false
			}
		case extVersions:
			if server {
				tls13 = v.u16() == tlsVersion13
			} else {
				versions := cursor{b: v.vector8()}
				for len(versions.b) >= 2 {
					if versions.u16() == tlsVersion13 {
						tls13 = true
					}
				}
			}
		case extKeyShare:
			if server {
				if v.u16() != hybridGroup {
					return h, false
				}
				h.share = v.vector16()
			} else {
				shares := cursor{b: v.vector16()}
				for len(shares.b) > 0 {
					group, key := shares.u16(), shares.vector16()
					if group == hybridGroup {
						h.share = key
					}
					if group == x25519Group && len(key) == x25519KeySize {
						hasX25519 = true
					}
				}
				if shares.bad {
					return h, false
				}
			}
		case extECH:
			if server || v.u8() != 0 || v.u16() != 1 || v.u16() != 1 {
				return h, false
			}
			v.u8()
			if len(v.vector16()) != x25519KeySize {
				return h, false
			}
			h.payload = v.vector16()
			if !slices.Contains(echPayloadSizes[:], len(h.payload)) {
				return h, false
			}
		default:
			if server {
				return h, false
			}
			continue
		}
		if v.bad || len(v.b) != 0 {
			return h, false
		}
	}
	if ext.bad || !tls13 {
		return h, false
	}
	if server {
		return h, len(h.share) == mlkem.CiphertextSize768+x25519KeySize
	}
	return h, hasX25519 && len(h.share) == mlkem.EncapsulationKeySize768+x25519KeySize && len(h.payload) > 0
}

func (h tlsHello) serverHello(r *response) []byte {
	body := append(be.AppendUint16(nil, tlsLegacyVersion), randomBytes(tlsRandomSize)...)
	body = append(append(body, byte(len(h.sessionID))), h.sessionID...)
	body = append(be.AppendUint16(body, uint16(h.suite)), 0)
	share := append(append([]byte(nil), r.ct...), r.pub...)
	ext := extension(nil, extVersions, be.AppendUint16(nil, tlsVersion13))
	ext = extension(ext, extKeyShare, extension(nil, hybridGroup, share))
	if h.returns {
		ext = extension(ext, extPreSharedKey, []byte{0, 0})
	}
	return tlsMessage(tlsServerHello, appendVector(body, ext))
}
