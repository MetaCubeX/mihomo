package mekya

import "github.com/metacubex/mihomo/transport/mkcp"

type Config struct {
	KCP                            mkcp.Config
	URL                            string
	H2PoolSize                     int
	MaxWriteDelay                  int
	MaxRequestSize                 int
	PollingIntervalInitial         int
	MaxWriteSize                   int
	MaxWriteDurationMs             int
	MaxSimultaneousWriteConnection int
	PacketWritingBuffer            int
}

func (c Config) pollingIntervalInitial() int {
	if c.PollingIntervalInitial <= 0 {
		return 200
	}
	return c.PollingIntervalInitial
}
