package outbound

import (
	"bytes"
	"context"
	"io"
	"net"
	"reflect"
	"testing"
)

type fragmentWriter struct {
	net.Conn
	buf    bytes.Buffer
	sizes  []int
	short  bool
	cancel context.CancelFunc
}

func (w *fragmentWriter) Write(p []byte) (int, error) {
	if w.cancel != nil {
		w.cancel()
	}
	if w.short {
		return 1, nil
	}
	w.sizes = append(w.sizes, len(p))
	return w.buf.Write(p)
}

func TestVlessFragment(t *testing.T) {
	option := VlessFragmentOptions{Enabled: true, Length: "4"}
	f, err := option.parse(true, "tcp")
	if err != nil {
		t.Fatal(err)
	}
	hello := []byte{22, 3, 1, 0, 5, 1, 0, 0, 1, 0}
	w := new(fragmentWriter)
	c := &helloFragmentConn{Conn: w, ctx: context.Background(), fragment: *f}
	data := append(append([]byte{}, hello...), 23, 3, 3, 0, 0)
	for _, p := range [][]byte{data, hello} {
		if n, err := c.Write(p); err != nil || n != len(p) {
			t.Fatalf("write: %d %v", n, err)
		}
	}
	if !bytes.Equal(w.buf.Bytes(), append(data, hello...)) || !reflect.DeepEqual(w.sizes, []int{4, 4, 2, 5, 10}) {
		t.Fatalf("writes %v, data %x", w.sizes, w.buf.Bytes())
	}
	c = &helloFragmentConn{Conn: &fragmentWriter{short: true}, ctx: context.Background(), fragment: *f}
	if n, err := c.Write(hello); n != 1 || err != io.ErrShortWrite {
		t.Fatalf("short write: %d %v", n, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	option.Interval = "10-20"
	delayed, err := option.parse(true, "")
	if err != nil {
		t.Fatal(err)
	}
	c = &helloFragmentConn{Conn: &fragmentWriter{cancel: cancel}, ctx: ctx, fragment: *delayed}
	if n, err := c.Write(hello); n != 4 || err != context.Canceled {
		t.Fatalf("cancel: %d %v", n, err)
	}
}

func TestVlessFragmentOptions(t *testing.T) {
	if f, err := (VlessFragmentOptions{}).parse(false, ""); f != nil || err != nil {
		t.Fatal("enabled by default")
	}
	for _, tc := range []struct {
		length, interval, network string
		tls                       bool
	}{
		{"0", "0", "", true}, {"10", "1001", "", true}, {"bad", "", "", true}, {"10-20", "", "ws", true}, {"10", "", "", false},
	} {
		if _, err := (VlessFragmentOptions{Enabled: true, Length: tc.length, Interval: tc.interval}).parse(tc.tls, tc.network); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
	}
}
