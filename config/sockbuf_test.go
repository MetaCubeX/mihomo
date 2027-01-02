package config

import "testing"

func TestParseGeneralTCPSocketBuffers(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte("tcp-receive-buffer: 4194304\ntcp-send-buffer: 2097152\n"))
	if err != nil {
		t.Fatalf("UnmarshalRawConfig failed: %v", err)
	}
	general, err := parseGeneral(raw)
	if err != nil {
		t.Fatalf("parseGeneral failed: %v", err)
	}
	if general.TCPReceiveBuffer != 4194304 {
		t.Fatalf("TCPReceiveBuffer = %d, want 4194304", general.TCPReceiveBuffer)
	}
	if general.TCPSendBuffer != 2097152 {
		t.Fatalf("TCPSendBuffer = %d, want 2097152", general.TCPSendBuffer)
	}

	defRaw, err := UnmarshalRawConfig([]byte(""))
	if err != nil {
		t.Fatalf("UnmarshalRawConfig(empty) failed: %v", err)
	}
	defGeneral, err := parseGeneral(defRaw)
	if err != nil {
		t.Fatalf("parseGeneral(empty) failed: %v", err)
	}
	if defGeneral.TCPReceiveBuffer != 0 || defGeneral.TCPSendBuffer != 0 {
		t.Fatalf("expected default buffer sizes to be 0, got rcv=%d snd=%d", defGeneral.TCPReceiveBuffer, defGeneral.TCPSendBuffer)
	}
}
