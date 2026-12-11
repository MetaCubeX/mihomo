package nakis

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

func TestHelloVectors(t *testing.T) {
	for _, c := range []struct {
		host string
		port uint16
		want string
	}{
		{"example.com", 443, "0101000b6578616d706c652e636f6d01bb"},
		{"localhost", 19000, "010100096c6f63616c686f73744a38"},
	} {
		got, err := HelloBytes(c.host, c.port)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(got) != c.want {
			t.Fatalf("%s: %x, want %s", c.host, got, c.want)
		}
	}
	if _, err := HelloBytes("", 1); err == nil {
		t.Fatal("empty host accepted")
	}
	name := string(bytes.Repeat([]byte{'a'}, 256))
	if _, err := HelloBytes(name, 1); err == nil {
		t.Fatal("long host accepted")
	}
}

func pipeTunnel() (*Tunnel, *Tunnel) {
	a, b := net.Pipe()
	return WrapTunnel(a, nil), WrapTunnel(b, nil)
}

func TestFrameStream(t *testing.T) {
	a, b := pipeTunnel()
	defer a.Close()
	defer b.Close()

	go func() {
		_ = a.Send([]byte("head"), []byte("body"))
		wire := GetBuf(Headroom + 3)
		copy(wire[Headroom:], "abc")
		_ = a.SendWirePad(wire, 16)
		PutBuf(wire)
		_ = a.Nap()
	}()

	var got bytes.Buffer
	buf := make([]byte, 7)
	for {
		n, err := b.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			if err != ErrNap {
				t.Fatalf("read: %v", err)
			}
			break
		}
	}
	if got.String() != "headbodyabc" {
		t.Fatalf("stream %q", got.String())
	}
	if b.Dirty() {
		t.Fatal("nap followed by nothing reported dirty")
	}
}

func TestNapShape(t *testing.T) {
	a, b := pipeTunnel()
	defer b.Close()
	done := make(chan []byte)
	go func() {
		var buf bytes.Buffer
		one := make([]byte, 7)
		for {
			n, err := b.Conn.Read(one)
			buf.Write(one[:n])
			if err != nil {
				break
			}
		}
		done <- buf.Bytes()
	}()
	if err := a.Nap(); err != nil {
		t.Fatal(err)
	}
	a.Close()
	raw := <-done
	if len(raw) < 34 || len(raw) > 402 {
		t.Fatalf("nap write is %d bytes", len(raw))
	}
	if binary.BigEndian.Uint16(raw) != padMark {
		t.Fatalf("nap write does not start with pad")
	}
	padLen := int(binary.BigEndian.Uint16(raw[2:]))
	if 4+padLen+2 != len(raw) {
		t.Fatalf("pad len %d, total %d", padLen, len(raw))
	}
	if raw[len(raw)-2] != 0 || raw[len(raw)-1] != 0 {
		t.Fatalf("nap marker missing")
	}
}

func TestReadFirstRejectsWeb(t *testing.T) {
	a, b := pipeTunnel()
	defer a.Close()
	defer b.Close()
	go func() {
		_, _ = a.Conn.Write([]byte{0x47, 0x45, 0x54, 0x20, 0x2f})
	}()
	frame, prefix, err := b.ReadFirst(time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if frame != nil {
		t.Fatal("accepted a non nakis first frame")
	}
	if len(prefix) != 2 {
		t.Fatalf("prefix %d", len(prefix))
	}
}

func TestReadFirstShortBody(t *testing.T) {
	a, b := pipeTunnel()
	defer a.Close()
	defer b.Close()
	go func() {
		_, _ = a.Conn.Write([]byte{0x00, 0x10, 'x', 'y'})
	}()
	frame, prefix, err := b.ReadFirst(300*time.Millisecond, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if frame != nil {
		t.Fatal("timeout should not yield a frame")
	}
	if len(prefix) != 4 {
		t.Fatalf("prefix %d", len(prefix))
	}
}

func TestReadFrameAcrossPad(t *testing.T) {
	a, b := pipeTunnel()
	defer a.Close()
	defer b.Close()
	go func() {
		wire := GetBuf(Headroom + 5)
		copy(wire[Headroom:], "hello")
		_ = a.SendWirePad(wire, 100)
		PutBuf(wire)
		wire = GetBuf(Headroom + 2)
		copy(wire[Headroom:], "ok")
		_ = a.SendWire(wire)
		PutBuf(wire)
	}()
	p, err := b.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != "hello" {
		t.Fatalf("frame %q", p)
	}
	PutBuf(p)
	p, err = b.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != "ok" {
		t.Fatalf("frame %q", p)
	}
	PutBuf(p)
	_ = a.Close()
	if _, err := b.ReadFrame(); err == nil {
		t.Fatal("closed pipe should not report a frame")
	}
}
