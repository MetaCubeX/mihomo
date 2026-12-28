package vision

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
)

func TestApplyPaddingClearsPooledMemory(t *testing.T) {
	uuid := bytes.Repeat([]byte{0x11}, 16)
	for _, size := range []int{0, 1, 300, 899, 900, 4000} {
		for _, tls := range []bool{true, false} {
			for i := 0; i < 50; i++ {
				buffer := buf.NewSize(8192)
				for j := range buffer.FreeBytes() {
					buffer.FreeBytes()[j] = 0xAA
				}
				buffer.Resize(PaddingHeaderLen, 0)
				content := bytes.Repeat([]byte{0x55}, size)
				buf.Must(buf.Error(buffer.Write(content)))
				id := uuid
				ApplyPadding(buffer, commandPaddingContinue, &id, tls)
				frame := buffer.Bytes()
				if !bytes.Equal(frame[:16], uuid) || frame[16] != commandPaddingContinue {
					t.Fatalf("size %d: bad header % x", size, frame[:17])
				}
				contentLen := int(binary.BigEndian.Uint16(frame[17:]))
				paddingLen := int(binary.BigEndian.Uint16(frame[19:]))
				if contentLen != size || len(frame) != PaddingHeaderLen+contentLen+paddingLen {
					t.Fatalf("size %d: content %d padding %d frame %d", size, contentLen, paddingLen, len(frame))
				}
				if !bytes.Equal(frame[PaddingHeaderLen:PaddingHeaderLen+size], content) {
					t.Fatalf("size %d: content changed", size)
				}
				if padding := frame[PaddingHeaderLen+size:]; bytes.Count(padding, []byte{0}) != len(padding) {
					t.Fatalf("size %d: %d padding bytes carry pooled memory", size, len(padding)-bytes.Count(padding, []byte{0}))
				}
				buffer.Release()
			}
		}
	}
}
