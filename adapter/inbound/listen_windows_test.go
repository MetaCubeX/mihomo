package inbound

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDefaultWindowsSDDL(t *testing.T) {
	sddl := defaultWindowsSDDL()
	if strings.Contains(sddl, ";;;BU)") {
		t.Fatalf("default SDDL must not grant access to Builtin Users (BU): %q", sddl)
	}
	if !strings.Contains(sddl, "(A;OICI;GWGR;;;SY)") {
		t.Fatalf("default SDDL must grant access to Local System (SY): %q", sddl)
	}

	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("default SDDL %q failed to parse: %v", sddl, err)
	}
	if sd == nil {
		t.Fatalf("expected non-nil security descriptor for %q", sddl)
	}

	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		t.Fatalf("OpenCurrentProcessToken: %v", err)
	}
	defer token.Close()

	tokenUser, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	sid := tokenUser.User.Sid.String()
	if sid != "S-1-5-18" {
		wantACE := fmt.Sprintf("(A;OICI;GWGR;;;%s)", sid)
		if !strings.Contains(sddl, wantACE) {
			t.Fatalf("default SDDL %q missing current user ACE %q", sddl, wantACE)
		}
	}
}

func TestListenNamedPipeDefaultAndOverride(t *testing.T) {
	t.Setenv("LISTEN_NAMEDPIPE_SDDL", "")
	pipePath := fmt.Sprintf(`\\.\pipe\mihomo-test-sddl-%d`, os.Getpid())

	ln, err := ListenNamedPipe(pipePath)
	if err != nil {
		t.Fatalf("ListenNamedPipe with default SDDL failed: %v", err)
	}
	_ = ln.Close()

	t.Setenv("LISTEN_NAMEDPIPE_SDDL", "invalid-sddl")
	if ln, err := ListenNamedPipe(pipePath); err == nil {
		_ = ln.Close()
		t.Fatalf("expected error for invalid LISTEN_NAMEDPIPE_SDDL")
	}
}
