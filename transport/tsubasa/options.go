package tsubasa

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

// Options holds the settings shared by inbound and outbound configurations.
// Sizes use binary units. Rates use decimal bits per second.
type Options struct {
	MaxRate          string
	ConnWindow       string
	StreamWindow     string
	StreamSendBuffer string
	TailRepair       *bool
	Reorder          *bool
	ReorderHold      string
	FECFlush         string
	FECAdapt         string
}

func (o Options) Apply(c *Config) error {
	rate := strings.TrimSpace(o.MaxRate)
	if rate != "" && rate != "0" && rate != "none" {
		unit := map[byte]float64{'k': 1e3, 'K': 1e3, 'm': 1e6, 'M': 1e6, 'g': 1e9, 'G': 1e9}[rate[len(rate)-1]]
		n, err := strconv.ParseFloat(rate[:len(rate)-1], 64)
		n *= unit
		if err != nil || unit == 0 || math.IsNaN(n) || n < 1 || n > math.MaxInt64/2 {
			return fmt.Errorf("tsubasa: invalid max-rate %q", rate)
		}
		c.MaxRate = int64(n)
	}
	var err error
	if c.ConnWindow, err = parseSize(o.ConnWindow); err != nil {
		return fmt.Errorf("tsubasa: conn-window: %w", err)
	}
	if c.StreamWindow, err = parseSize(o.StreamWindow); err != nil {
		return fmt.Errorf("tsubasa: stream-window: %w", err)
	}
	buf, err := parseSize(o.StreamSendBuffer)
	if err != nil || buf > math.MaxInt {
		return fmt.Errorf("tsubasa: invalid stream-send-buffer %q", o.StreamSendBuffer)
	}
	c.StreamSendBuffer = int(buf)
	c.DisableTailRepair = o.TailRepair != nil && !*o.TailRepair
	c.DisableReorder = o.Reorder != nil && !*o.Reorder
	if c.ReorderHold, err = parseDuration(o.ReorderHold); err != nil {
		return fmt.Errorf("tsubasa: reorder-hold: %w", err)
	}
	if c.FECFlush, err = parseDuration(o.FECFlush); err != nil {
		return fmt.Errorf("tsubasa: fec-flush: %w", err)
	}
	if c.FECAdapt, err = parseDuration(o.FECAdapt); err != nil {
		return fmt.Errorf("tsubasa: fec-adapt: %w", err)
	}
	return nil
}

func parseDuration(value string) (time.Duration, error) {
	if value == "" {
		return 0, nil
	}
	return time.ParseDuration(value)
}

func parseSize(value string) (uint64, error) {
	v := strings.TrimSpace(value)
	if v == "" || v == "0" {
		return 0, nil
	}
	shift := map[byte]uint{'k': 10, 'K': 10, 'm': 20, 'M': 20, 'g': 30, 'G': 30}[v[len(v)-1]]
	n, err := strconv.ParseUint(v[:len(v)-1], 10, 64)
	if err != nil || shift == 0 || n == 0 || n > maxWindowSize>>shift {
		return 0, fmt.Errorf("invalid size %q, expected a positive integer with K, M or G suffix", value)
	}
	return n << shift, nil
}

func (c *Config) validateSizes() error {
	switch strings.ToLower(strings.TrimSpace(c.Policy)) {
	case "", "auto":
		c.Policy = "auto"
	case "pad", "pad-up", "padup":
		c.Policy = "padup"
	case "split":
		c.Policy = "split"
	default:
		return fmt.Errorf("tsubasa: invalid policy %q", c.Policy)
	}
	c.low, c.high = 0, 0
	w := strings.TrimSpace(c.Window)
	switch w {
	case "", "auto", "0", "none":
		return nil
	}
	left, right, ok := strings.Cut(w, "-")
	lo, errLo := strconv.ParseUint(strings.TrimSpace(left), 10, 16)
	hi, errHi := strconv.ParseUint(strings.TrimSpace(right), 10, 16)
	if !ok || errLo != nil || errHi != nil || hi < lo {
		return fmt.Errorf("tsubasa: invalid window %q", c.Window)
	}
	// The configured interval includes the IPv4 and UDP headers.
	c.low, c.high = max(1, int(lo)-ipv4UDPOverhead), max(0, int(hi)-ipv4UDPOverhead)
	if c.high >= c.MTU && c.low <= mtuFloor {
		return errors.New("tsubasa: window leaves no usable stream packet size")
	}
	return nil
}

// A missing value uses the transport default. An explicit zero turns
// periodic work off, even when the QUIC look supplies a default interval.
func ParseInterval(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid interval %q", value)
	}
	if d == 0 {
		return -1, nil
	}
	return d, nil
}
