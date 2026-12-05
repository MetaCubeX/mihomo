package nakis

import (
	"encoding/hex"
	"testing"
)

func TestProofVectors(t *testing.T) {
	id, err := ParseUUID("6c1c4a52-3b8e-4d9a-9a52-0d4f5f0f7a11")
	if err != nil {
		t.Fatal(err)
	}
	stamp, _ := hex.DecodeString("18e5917eb70d0000")
	nonce, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")

	got := hex.EncodeToString(proof(id, stamp, nonce, nil))
	want := "2dc9e2e4f909f7c31baafb12d3e7051b24abee112bbbbf05033f12b876e5921e"
	if got != want {
		t.Fatalf("plain mac %s, want %s", got, want)
	}

	binding := make([]byte, 32)
	for i := range binding {
		binding[i] = byte(0xA0 + i)
	}
	got = hex.EncodeToString(proof(id, stamp, nonce, binding))
	want = "09862ac857816c29057c084a9e823f7e290d4b08c17ac59d830b7080b6326997"
	if got != want {
		t.Fatalf("bound mac %s, want %s", got, want)
	}
}

func TestGuard(t *testing.T) {
	id, _ := ParseUUID("6c1c4a52-3b8e-4d9a-9a52-0d4f5f0f7a11")
	g := NewGuard(id)
	msg := MakeProof(id, []byte("bind"))
	if err := g.Accept(msg, []byte("bind")); err != nil {
		t.Fatalf("first accept: %v", err)
	}
	if err := g.Accept(msg, []byte("bind")); err != ErrReplay {
		t.Fatalf("second accept: %v, want replay", err)
	}
	if err := g.Accept(msg, []byte("other")); err != ErrBadMac {
		t.Fatalf("bad binding: %v, want bad mac", err)
	}
	if err := g.Accept(msg[:len(msg)-1], []byte("bind")); err != ErrBadMac {
		t.Fatalf("short proof: %v, want bad mac", err)
	}
}
