package vision

import (
	"bytes"
	"encoding/binary"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
)

// After draining a record, tls.Conn.Read peeks at the next buffered byte and parses it as a TLS record
// if it is 0x15 (alert). Behind the direct frame that byte already belongs to the raw inner stream,
// so the frame must be consumed without letting tls.Conn drain its last record, and we must not start
// the raw stream with 0x15 because the peer usually runs the same check.
const tlsRecordTypeAlert = 0x15

type directFrameReader struct {
	N.ExtendedReader
	input *bytes.Reader
}

func (vc *Conn) guardDirectRead() {
	if vc.readLastCommand == commandPaddingDirect && vc.input != nil {
		vc.ExtendedReader = &directFrameReader{vc.ExtendedReader, vc.input}
	}
}

// Read lets tls.Conn decrypt a record by reading one byte and takes the rest from its input buffer.
func (r *directFrameReader) Read(p []byte) (n int, err error) {
	if r.input.Len() == 0 {
		n, err = r.ExtendedReader.Read(p[:1])
	}
	if err == nil {
		m, _ := r.input.Read(p[n:])
		n += m
	}
	return
}

// guardDirectWrite splits the buffer that would carry the direct command if the raw stream
// would start with 0x15, or if its first byte is not known yet.
func (vc *Conn) guardDirectWrite(buffers []*buf.Buffer) []*buf.Buffer {
	for i, buffer := range buffers {
		if !vc.enableXTLS || buffer.Len() <= 6 || !bytes.Equal(tlsApplicationDataStart, buffer.To(3)) {
			continue
		}
		if i+1 < len(buffers) && buffers[i+1].Byte(0) != tlsRecordTypeAlert || i+1 == len(buffers) && endsOnRecord(buffer.Bytes()) {
			break
		}
		cutAt := buffer.Len() / 2
		for buffer.Byte(cutAt) == tlsRecordTypeAlert {
			cutAt--
		}
		head := N.NewReadWaitOptions(nil, vc).NewBuffer() // keep the headroom required by vc.netConn
		buf.Must(buf.Error(head.ReadFullFrom(buffer, cutAt)))
		return append(buffers[:i:i], append([]*buf.Buffer{head}, buffers[i:]...)...)
	}
	return buffers
}

func endsOnRecord(b []byte) bool {
	for len(b) >= 5 {
		n := 5 + int(binary.BigEndian.Uint16(b[3:]))
		if n > len(b) {
			return false
		}
		b = b[n:]
	}
	return len(b) == 0
}
