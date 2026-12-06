package vision

import (
	"encoding/binary"

	"github.com/metacubex/mihomo/log"
)

type tlsRecordBoundary struct {
	header      [5]byte
	headerBytes int
	remaining   int
	invalid     bool
}

// consume tracks the inner stream across writes. When direct copy is allowed
// and the current write has not carried non-application-data records, it
// returns the offset just after the first complete TLS 1.3 application data record.
func (r *tlsRecordBoundary) consume(data []byte, allowDirect *bool) int {
	if r.invalid {
		return 0
	}
	for offset := 0; offset < len(data); {
		if r.headerBytes < len(r.header) {
			n := copy(r.header[r.headerBytes:], data[offset:])
			r.headerBytes += n
			offset += n
			if r.headerBytes < len(r.header) {
				return 0
			}
			r.remaining = int(binary.BigEndian.Uint16(r.header[3:]))
			const maxTLSCiphertext = (1 << 14) + 2048
			if r.header[0] < 20 || r.header[0] > 24 || r.header[1] != 3 || r.header[2] > 3 ||
				r.remaining > maxTLSCiphertext {
				r.invalid = true
				log.Debugln("XTLS Vision invalid inner TLS record header")
				return 0
			}
		}
		n := r.remaining
		if available := len(data) - offset; n > available {
			n = available
		}
		r.remaining -= n
		offset += n
		if r.header[0] != tlsApplicationDataStart[0] {
			*allowDirect = false
		}
		if r.remaining == 0 {
			r.headerBytes = 0
			const maxTLS13Ciphertext = (1 << 14) + 256
			size := binary.BigEndian.Uint16(r.header[3:])
			// TLS 1.3 ciphertext contains at least the inner content type and a tag.
			if *allowDirect && r.header[0] == tlsApplicationDataStart[0] && r.header[2] == 3 &&
				size >= 17 && size <= maxTLS13Ciphertext {
				return offset
			}
		}
	}
	return 0
}
