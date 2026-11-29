package geodata

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/geodata/router"
	"google.golang.org/protobuf/proto"
)

func buildTestGeoSiteFile(t *testing.T) []byte {
	t.Helper()
	list := &router.GeoSiteList{
		Entry: []*router.GeoSite{
			{
				CountryCode: "CN",
				Domain: []*router.Domain{
					{Type: router.Domain_Domain, Value: "baidu.com"},
				},
			},
			{
				CountryCode: "CLOUDFLARE-CN",
				Domain: []*router.Domain{
					{Type: router.Domain_Domain, Value: "cloudflare.com"},
					{Type: router.Domain_Domain, Value: "cloudflare-dns.com"},
				},
			},
		},
	}
	data, err := proto.Marshal(list)
	if err != nil {
		t.Fatalf("marshal test geosite: %v", err)
	}
	return data
}

func TestVerifyGeodataStream(t *testing.T) {
	dir := t.TempDir()
	validData := buildTestGeoSiteFile(t)

	validPath := filepath.Join(dir, "valid.dat")
	if err := os.WriteFile(validPath, validData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyGeodataStream(validPath); err != nil {
		t.Fatalf("expected valid geodata stream to pass, got: %v", err)
	}

	// Truncate inside the second entry (after the complete CN entry)
	truncatedPath := filepath.Join(dir, "truncated.dat")
	if err := os.WriteFile(truncatedPath, validData[:len(validData)-5], 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyGeodataStream(truncatedPath); err == nil {
		t.Fatalf("expected truncated geodata stream to fail")
	}

	// Empty file
	emptyPath := filepath.Join(dir, "empty.dat")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyGeodataStream(emptyPath); err == nil {
		t.Fatalf("expected empty geodata stream to fail")
	}

	// Invalid tag byte
	garbagePath := filepath.Join(dir, "garbage.dat")
	if err := os.WriteFile(garbagePath, []byte("not a protobuf"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyGeodataStream(garbagePath); err == nil {
		t.Fatalf("expected garbage file to fail")
	}
}

func TestDownloadToPathAtomicAndIncomplete(t *testing.T) {
	payload := buildTestGeoSiteFile(t)

	t.Run("complete download", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		dir := t.TempDir()
		dst := filepath.Join(dir, "GeoSite.dat")
		if err := downloadToPath(srv.URL, dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("read destination: %v", err)
		}
		if len(got) != len(payload) {
			t.Fatalf("got %d bytes, want %d", len(got), len(payload))
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Fatalf("leftover temp file found: %s", e.Name())
			}
		}
	})

	t.Run("truncated download leaves no partial file", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload[:len(payload)/2])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Hijack and close connection abruptly to simulate truncated transfer
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
			}
		}))
		defer srv.Close()

		dir := t.TempDir()
		dst := filepath.Join(dir, "GeoSite.dat")
		if err := downloadToPath(srv.URL, dst); err == nil {
			t.Fatalf("expected error on truncated download")
		}

		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("expected no leftover partial file at %s", dst)
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected temp files to be cleaned up, found %d entries", len(entries))
		}
	})

	t.Run("non-200 status leaves existing file intact", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}))
		defer srv.Close()

		dir := t.TempDir()
		dst := filepath.Join(dir, "GeoSite.dat")
		if err := os.WriteFile(dst, payload, 0o644); err != nil {
			t.Fatal(err)
		}

		if err := downloadToPath(srv.URL, dst); err == nil {
			t.Fatalf("expected error on HTTP 404")
		}

		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(payload) {
			t.Fatalf("existing file was corrupted: got %d bytes, want %d", len(got), len(payload))
		}
	})
}
