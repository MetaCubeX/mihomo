package dns

import (
	"bufio"
	"errors"
	"strconv"
	"strings"
)

func parseSystemDNS(text, defaultInterface string) (systemDNSSnapshot, error) {
	s := systemDNSSnapshot{defaultInterface: defaultInterface}
	var current *systemDNSRoute
	scoped := false
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "DNS configuration (") {
			scoped = true
			current = nil
			continue
		}
		// These are duplicates restricted to explicitly scoped application queries.
		// A normal unscoped destination uses the default/supplemental section above.
		if scoped {
			continue
		}
		if strings.HasPrefix(line, "resolver #") {
			s.resolvers = append(s.resolvers, systemDNSRoute{primary: len(s.resolvers) == 0, port: "53", order: 200000})
			current = &s.resolvers[len(s.resolvers)-1]
			continue
		}
		if current == nil {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case key == "domain":
			current.domain = value
		case strings.HasPrefix(key, "nameserver["):
			current.servers = append(current.servers, value)
		case strings.HasPrefix(key, "search domain[") && current.primary:
			s.search = append(s.search, value)
		case key == "if_index":
			if start := strings.IndexByte(value, '('); start >= 0 && strings.HasSuffix(value, ")") {
				current.iface = value[start+1 : len(value)-1]
			}
		case key == "port":
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil || port == 0 {
				return s, errors.New("invalid system DNS port")
			}
			current.port = value
		case key == "order":
			order, err := strconv.Atoi(value)
			if err != nil {
				return s, err
			}
			current.order = order
		case key == "options":
			for _, option := range strings.Fields(value) {
				if option == "mdns" {
					current.mdns = true
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return s, err
	}
	if len(s.resolvers) == 0 {
		return s, errors.New("macOS reports no DNS resolvers")
	}
	return s, nil
}
