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

// The bucket is emptied rather than growing without limit.
func TestECHRetryConfigsBounded(t *testing.T) {
	db, err := bbolt.Open(filepath.Join(t.TempDir(), "cache.db"), 0o666, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &CacheFile{DB: db}
	defer c.Close()
	value := []byte{1}
	err = db.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucket(bucketECHRetryConfigs)
		for i := 0; err == nil && i < maxECHRetryConfigs; i++ {
			err = bucket.Put([]byte{byte(i >> 8), byte(i)}, value)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	old, added := []byte{0, 1}, []byte("new")
	c.SetECHRetryConfigs(old, []byte{2}) // no new entry
	if c.GetECHRetryConfigs([]byte{0, 2}) == nil {
		t.Fatal("emptied too early")
	}
	c.SetECHRetryConfigs(added, value)
	if c.GetECHRetryConfigs(old) != nil || !bytes.Equal(c.GetECHRetryConfigs(added), value) {
		t.Fatal("not emptied, or the new entry is missing")
	}
}
