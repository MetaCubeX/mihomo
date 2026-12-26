//go:build no_tsubasa

package convert

// Keep skipping unsupported links in mixed provider subscriptions.
func convertTsubasa(string, map[string]int) map[string]any { return nil }
