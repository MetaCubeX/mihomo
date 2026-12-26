package cachefile

import (
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

var bucketECHRetryConfigs = []byte("ech_retry_configs")

const maxECHRetryConfigs = 4096

// GetECHRetryConfigs returns the ECHConfigList saved by SetECHRetryConfigs for key, or nil.
func (c *CacheFile) GetECHRetryConfigs(key []byte) (echConfigList []byte) {
	if c.DB == nil {
		return nil
	}
	_ = c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(bucketECHRetryConfigs); bucket != nil {
			if v := bucket.Get(key); v != nil {
				echConfigList = append([]byte(nil), v...) // v is only valid in the transaction
			}
		}
		return nil
	})
	return
}

// SetECHRetryConfigs saves an ECHConfigList received in a server's ECH retry_configs.
// An empty echConfigList removes what was saved for key.
func (c *CacheFile) SetECHRetryConfigs(key []byte, echConfigList []byte) {
	if c.DB == nil {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(bucketECHRetryConfigs)
		if err != nil {
			return err
		}
		if len(echConfigList) == 0 {
			return bucket.Delete(key)
		}
		if bucket.Stats().KeyN >= maxECHRetryConfigs && bucket.Get(key) == nil {
			// Most entries are for configs that are no longer in use. Starting over costs one more
			// handshake for each of the others.
			if err = t.DeleteBucket(bucketECHRetryConfigs); err != nil {
				return err
			}
			if bucket, err = t.CreateBucket(bucketECHRetryConfigs); err != nil {
				return err
			}
		}
		return bucket.Put(key, echConfigList)
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}
