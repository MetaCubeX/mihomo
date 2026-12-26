package cachefile

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/metacubex/bbolt"
)

func TestECHRetryConfigs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	db, err := bbolt.Open(path, 0o666, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &CacheFile{DB: db}
	key, value := []byte("key"), []byte{0, 3, 1, 2, 3}
	if c.GetECHRetryConfigs(key) != nil {
		t.Fatal("unexpected value")
	}
	c.SetECHRetryConfigs(key, value)
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}

	// still there after reopening (a restart)
	db, err = bbolt.Open(path, 0o666, nil)
	if err != nil {
		t.Fatal(err)
	}
	c = &CacheFile{DB: db}
	defer c.Close()
	if got := c.GetECHRetryConfigs(key); !bytes.Equal(got, value) {
		t.Fatalf("got %v, want %v", got, value)
	}
	c.SetECHRetryConfigs(key, nil)
	if c.GetECHRetryConfigs(key) != nil {
		t.Fatal("not removed")
	}
	if (&CacheFile{}).GetECHRetryConfigs(key) != nil {
		t.Fatal("unexpected value without a cache file")
	}
}
