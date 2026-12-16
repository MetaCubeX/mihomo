package vision

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
)

func TestVisionDirectWritePreservesTLSRecordBoundary(t *testing.T) {
	largeRecord := testTLSRecord(23, 16401)
	smallRecord := testTLSRecord(23, 50)
	mediumRecord := testTLSRecord(23, 5000)
	secondLargeRecord := testTLSRecord(23, 15000)
	coalescedFirst := testTLSRecord(23, 3000)
	coalescedSecond := testTLSRecord(23, 3000)
	coalescedThird := testTLSRecord(23, 14000)

	for _, tc := range []struct {
		name        string
		writes      [][]byte
		wantWrapped []byte
		wantRaw     []byte
	}{
		{
			name:        "large buffer",
			writes:      [][]byte{concatBytes(largeRecord, smallRecord)},
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
		{
			name:        "multiple reshaped records after switch",
			writes:      [][]byte{concatBytes(mediumRecord, secondLargeRecord)},
			wantWrapped: mediumRecord,
			wantRaw:     secondLargeRecord,
		},
		{
			name:        "coalesced small records before large record",
			writes:      [][]byte{concatBytes(coalescedFirst, coalescedSecond, coalescedThird)},
			wantWrapped: coalescedFirst,
			wantRaw:     concatBytes(coalescedSecond, coalescedThird),
		},
		{
			name: "fragmented header and body",
			writes: func() [][]byte {
				stream := concatBytes(largeRecord, smallRecord)
				return [][]byte{stream[:3], stream[3:4096], stream[4096:]}
			}(),
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
		{
			name:        "later write starts on record boundary",
			writes:      [][]byte{largeRecord, smallRecord},
			wantWrapped: largeRecord,
			wantRaw:     smallRecord,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer, raw := new(visionTestConn), new(visionTestConn)
			vc := newTestVisionConn(outer, raw)
			for _, write := range tc.writes {
				writeTestVisionBuffer(t, vc, write)
			}

			wrapped, commands := unpackVisionWire(t, outer.output.Bytes())
			if len(commands) == 0 || commands[len(commands)-1] != commandPaddingDirect {
				t.Fatalf("commands = %v, want trailing commandPaddingDirect", commands)
			}
			for _, cmd := range commands[:len(commands)-1] {
				if cmd != commandPaddingContinue {
					t.Fatalf("unexpected intermediate command %d in %v", cmd, commands)
				}
			}
			if !bytes.Equal(wrapped, tc.wantWrapped) {
				t.Fatalf("wrapped %d bytes, want %d", len(wrapped), len(tc.wantWrapped))
			}
			if !bytes.Equal(raw.output.Bytes(), tc.wantRaw) {
				t.Fatalf("raw writer got %d bytes, want %d", raw.output.Len(), len(tc.wantRaw))
			}
		})
	}
}

func TestTLSRecordBoundaryUsesRecordLengths(t *testing.T) {
	handshake := testTLSRecord(22, 50)
	handshake[2] = 1 // TLS 1.0 legacy record version in ClientHello.
	record := testTLSRecord(23, 500)
	copy(record[200:], testTLSRecord(23, 20)) // Header-shaped bytes inside a record.

	var boundary tlsRecordBoundary
	allowDirect := true
	if got := boundary.consume(handshake, &allowDirect); got != 0 {
		t.Fatalf("cut inside the handshake at %d", got)
	}
	if allowDirect {
		t.Fatal("handshake record allowed direct switch in the same write")
	}
	allowDirect = true
	if got := boundary.consume(record[:200], &allowDirect); got != 0 {
		t.Fatalf("cut inside an incomplete record at %d", got)
	}
	if got := boundary.consume(record[200:], &allowDirect); got != len(record)-200 {
		t.Fatalf("cut at %d, want %d", got, len(record)-200)
	}
}

func TestVisionHandshakeFlightStaysPadded(t *testing.T) {
	serverHello := testTLSRecord(22, 128)
	ccs := testTLSRecord(20, 1)
	encryptedExtensions := testTLSRecord(23, 128)
	certificate := testTLSRecord(23, 9000)
	finished := testTLSRecord(23, 64)

	appData1 := testTLSRecord(23, 5000)
	appData2 := testTLSRecord(23, 50)

	for _, tc := range []struct {
		name   string
		flight []byte
	}{
		{
			name:   "server handshake flight across reshaped buffers",
			flight: concatBytes(serverHello, ccs, encryptedExtensions, certificate, finished),
		},
		{
			name:   "client ccs and finished",
			flight: concatBytes(ccs, finished),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outer, raw := new(visionTestConn), new(visionTestConn)
			vc := newTestVisionConn(outer, raw)

			writeTestVisionBuffer(t, vc, tc.flight)
			if vc.writeDirect || !vc.writeFilterApplicationData {
				t.Fatalf("handshake flight triggered premature switch: writeDirect=%v writeFilterApplicationData=%v",
					vc.writeDirect, vc.writeFilterApplicationData)
			}
			if raw.output.Len() != 0 {
				t.Fatalf("raw writer received %d bytes during handshake flight", raw.output.Len())
			}

			writeTestVisionBuffer(t, vc, concatBytes(appData1, appData2))

			wrapped, commands := unpackVisionWire(t, outer.output.Bytes())
			if len(commands) < 2 || commands[len(commands)-1] != commandPaddingDirect {
				t.Fatalf("commands = %v, want continue(s) followed by commandPaddingDirect", commands)
			}
			for _, cmd := range commands[:len(commands)-1] {
				if cmd != commandPaddingContinue {
					t.Fatalf("unexpected pre-direct command %d in %v", cmd, commands)
				}
			}
			wantWrapped := concatBytes(tc.flight, appData1)
			if !bytes.Equal(wrapped, wantWrapped) {
				t.Fatalf("wrapped %d bytes, want %d", len(wrapped), len(wantWrapped))
			}
			if !bytes.Equal(raw.output.Bytes(), appData2) {
				t.Fatalf("raw writer got %d bytes, want %d", raw.output.Len(), len(appData2))
			}
		})
	}
}

func TestVisionInvalidInnerStreamEndsPaddingWithoutDirect(t *testing.T) {
	outer, raw := new(visionTestConn), new(visionTestConn)
	vc := newTestVisionConn(outer, raw)

	first := []byte("not a valid tls record payload")
	second := []byte("following unpadded outer payload")
	writeTestVisionBuffer(t, vc, first)
	if vc.writeDirect || vc.writeFilterApplicationData {
		t.Fatalf("unexpected state after invalid stream: writeDirect=%v writeFilterApplicationData=%v",
			vc.writeDirect, vc.writeFilterApplicationData)
	}
	writeTestVisionBuffer(t, vc, second)

	wire := outer.output.Bytes()
	if len(wire) < 5 {
		t.Fatal("missing Vision header")
	}
	contentSize := int(binary.BigEndian.Uint16(wire[1:3]))
	paddingSize := int(binary.BigEndian.Uint16(wire[3:5]))
	blockSize := 5 + contentSize + paddingSize
	if wire[0] != commandPaddingEnd || blockSize > len(wire) {
		t.Fatalf("first block command=%d blockSize=%d total=%d", wire[0], blockSize, len(wire))
	}
	if !bytes.Equal(wire[5:5+contentSize], first) {
		t.Fatalf("first payload = %q, want %q", wire[5:5+contentSize], first)
	}
	if !bytes.Equal(wire[blockSize:], second) {
		t.Fatalf("trailing outer payload = %q, want %q", wire[blockSize:], second)
	}
	if raw.output.Len() != 0 {
		t.Fatalf("raw writer unexpectedly received %d bytes", raw.output.Len())
	}
}

func newTestVisionConn(outer, raw net.Conn) *Conn {
	return &Conn{
		Conn:                       outer,
		ExtendedWriter:             N.NewExtendedWriter(outer),
		netConn:                    raw,
		isTLS:                      true,
		isTLS12orAbove:             true,
		enableXTLS:                 true,
		writeFilterApplicationData: true,
	}
}

func writeTestVisionBuffer(t *testing.T, vc *Conn, data []byte) {
	t.Helper()
	buffer := N.NewReadWaitOptions(nil, vc).NewBuffer()
	if _, err := buffer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := vc.WriteBuffer(buffer); err != nil {
		t.Fatal(err)
	}
}

func unpackVisionWire(t *testing.T, wire []byte) (wrapped []byte, commands []byte) {
	t.Helper()
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatal("truncated Vision header")
		}
		cmd := wire[0]
		contentSize := int(binary.BigEndian.Uint16(wire[1:3]))
		paddingSize := int(binary.BigEndian.Uint16(wire[3:5]))
		blockSize := 5 + contentSize + paddingSize
		if blockSize > len(wire) {
			t.Fatal("truncated Vision block")
		}
		wrapped = append(wrapped, wire[5:5+contentSize]...)
		commands = append(commands, cmd)
		if cmd == commandPaddingDirect && blockSize != len(wire) {
			t.Fatal("outer write followed the direct command")
		}
		wire = wire[blockSize:]
	}
	return wrapped, commands
}

func concatBytes(slices ...[]byte) []byte {
	var out []byte
	for _, s := range slices {
		out = append(out, s...)
	}
	return out
}

func testTLSRecord(recordType byte, payloadSize int) []byte {
	record := bytes.Repeat([]byte{0x41}, 5+payloadSize)
	record[0], record[1], record[2] = recordType, 3, 3
	binary.BigEndian.PutUint16(record[3:5], uint16(payloadSize))
	return record
}

type visionTestConn struct {
	net.Conn
	output bytes.Buffer
}

func (c *visionTestConn) Write(p []byte) (int, error) {
	return c.output.Write(p)
}
