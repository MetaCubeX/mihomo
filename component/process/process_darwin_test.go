package process

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestHelperSleep is the body of the helper process started by
// TestGetExecPathFromPIDAfterBinaryRemoved, it does nothing in a normal run.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("MIHOMO_PROCESS_TEST_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

func TestParseProcArgsExecPath(t *testing.T) {
	tests := []struct {
		name    string
		buf     []byte
		want    string
		wantErr bool
	}{
		{"path then args", append([]byte{2, 0, 0, 0}, []byte("/usr/bin/foo\x00\x00\x00foo\x00-x\x00")...), "/usr/bin/foo", false},
		{"path without trailing NUL", append([]byte{1, 0, 0, 0}, []byte("/usr/bin/foo")...), "/usr/bin/foo", false},
		{"only argc", []byte{1, 0, 0, 0}, "", true},
		{"empty path", []byte{1, 0, 0, 0, 0, 'a'}, "", true},
		{"too short", []byte{1, 0}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProcArgsExecPath(tt.buf)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGetExecPathFromPIDAfterBinaryRemoved(t *testing.T) {
	// run a copy of the test binary itself as the helper process
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// copy the binary so that it can be replaced and unlinked
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "mihomo-process-test")
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		src.Close()
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	src.Close()
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bin, "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "MIHOMO_PROCESS_TEST_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot run copied binary: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	pid := uint32(cmd.Process.Pid)

	// wait until the new process is visible with its own path
	var got string
	for i := 0; i < 50; i++ {
		if got, err = getExecPathFromPID(pid); err == nil && got == bin {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || got != bin {
		t.Fatalf("before replace: got %q, err %v, want %q", got, err, bin)
	}

	// replace the binary like a self-updater: rename away, put new file, unlink old
	old := bin + ".old"
	if err := os.Rename(bin, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(old); err != nil {
		t.Fatal(err)
	}

	got, err = getExecPathFromPID(pid)
	if err != nil {
		t.Fatalf("after replace: %v", err)
	}
	if got != bin {
		t.Fatalf("after replace: got %q, want %q", got, bin)
	}
}
