package cachefile

import (
	"bytes"
	"net/netip"

	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/bbolt"
)

const (
	offsetKey = "key-offset-fake-ip"
	cycleKey  = "key-cycle-fake-ip"
)

type FakeIpStore struct {
	*CacheFile
	bucketName []byte
}

func (c *CacheFile) FakeIpStore() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip}
}

func (c *CacheFile) FakeIpStore6() *FakeIpStore {
	return &FakeIpStore{c, bucketFakeip6}
}

func fakeIPHostKey(host string) string {
	if host == offsetKey || host == cycleKey {
		return "\x00" + host
	}
	return host
}

func (c *FakeIpStore) LoadState() (offset netip.Addr, cycle bool) {
	_, cycle = c.getIP(cycleKey)
	offset, _ = c.getIP(offsetKey)
	return
}

func (c *FakeIpStore) StoreState(offset netip.Addr, cycle bool) {
	c.putIP(offsetKey, offset)
	if cycle {
		c.putIP(cycleKey, offset)
	}
}

func (c *FakeIpStore) GetByHost(host string) (netip.Addr, bool) {
	return c.getIP(fakeIPHostKey(host))
}

func (c *FakeIpStore) getIP(key string) (ip netip.Addr, exist bool) {
	if c.DB == nil {
		return
	}
	c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(c.bucketName); bucket != nil {
			if v := bucket.Get([]byte(key)); v != nil {
				ip, exist = netip.AddrFromSlice(v)
			}
		}
		return nil
	})
	return
}

func (c *FakeIpStore) PutByHost(host string, ip netip.Addr) {
	c.putIP(fakeIPHostKey(host), ip)
}

func (c *FakeIpStore) putIP(key string, ip netip.Addr) {
	if c.DB == nil {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(key), ip.AsSlice())
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) GetByIP(ip netip.Addr) (host string, exist bool) {
	if c.DB == nil {
		return
	}
	c.DB.View(func(t *bbolt.Tx) error {
		if bucket := t.Bucket(c.bucketName); bucket != nil {
			if v := bucket.Get(ip.AsSlice()); v != nil {
				host, exist = string(v), true
			}
		}
		return nil
	})
	return
}

func deleteHost(bucket *bbolt.Bucket, addr []byte) error {
	if host := bucket.Get(addr); host != nil {
		key := []byte(fakeIPHostKey(string(host)))
		if bytes.Equal(bucket.Get(key), addr) {
			return bucket.Delete(key)
		}
	}
	return nil
}

func (c *FakeIpStore) PutAllocation(ip netip.Addr, host string, cycle bool) {
	if c.DB == nil {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		addr := ip.AsSlice()
		if err := deleteHost(bucket, addr); err != nil {
			return err
		}
		if err := bucket.Put(addr, []byte(host)); err != nil {
			return err
		}
		if err := bucket.Put([]byte(fakeIPHostKey(host)), addr); err != nil {
			return err
		}
		if err := bucket.Put([]byte(offsetKey), addr); err != nil {
			return err
		}
		if cycle {
			return bucket.Put([]byte(cycleKey), addr)
		}
		return nil
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) PutByIP(ip netip.Addr, host string) {
	if c.DB == nil {
		return
	}
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		return bucket.Put(ip.AsSlice(), []byte(host))
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) DelByIP(ip netip.Addr) {
	if c.DB == nil {
		return
	}

	addr := ip.AsSlice()
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(c.bucketName)
		if err != nil {
			return err
		}
		if err := deleteHost(bucket, addr); err != nil {
			return err
		}
		return bucket.Delete(addr)
	})
	if err != nil {
		log.Warnln("[CacheFile] write cache to %s failed: %s", c.DB.Path(), err.Error())
	}
}

func (c *FakeIpStore) FlushFakeIP() error {
	err := c.DB.Batch(func(t *bbolt.Tx) error {
		bucket := t.Bucket(c.bucketName)
		if bucket == nil {
			return nil
		}
		return t.DeleteBucket(c.bucketName)
	})
	return err
}
