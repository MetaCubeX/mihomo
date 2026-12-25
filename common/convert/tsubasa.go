//go:build !no_tsubasa

package convert

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

func convertTsubasa(line string, names map[string]int) map[string]any {
	u, err := url.Parse(line)
	if err != nil {
		return nil
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil
	}

	// 整个 userinfo 都是密码。net/url 已解码转义，只需还原分隔冒号。
	password := u.User.Username()
	if tail, ok := u.User.Password(); ok {
		password += ":" + tail
	}
	if password == "" {
		return nil
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || query.Has("via") || query.Has("look") {
		return nil
	}
	if v, ok := query["transport"]; ok && (len(v) != 1 || !strings.EqualFold(v[0], "udp")) {
		return nil
	}
	prefix := strings.ToLower(query.Get("obfs"))
	if query.Has("obfs") && (len(query["obfs"]) != 1 || prefix != "none" && prefix != "tls") {
		return nil
	}
	name := u.Fragment
	if name == "" {
		name = u.Host
	}
	return map[string]any{
		"type":        "tsubasa",
		"name":        uniqueName(names, name),
		"server":      host,
		"port":        port,
		"password":    password,
		"obfs":        prefix == "tls",
		"obfs-prefix": prefix,
		"udp":         true,
	}
}
