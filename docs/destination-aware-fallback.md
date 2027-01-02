# Destination-aware TCP fallback

`destination-aware` enables per-destination TCP selection in a `fallback`
group. The option defaults to `false`. It applies when a top-level `MATCH`
rule selects the group in Rule mode. Add explicit rules above that rule for
destinations with a required route.

```yaml
proxies:
  - name: office-connect
    type: http
    server: proxy.example.net
    port: 8080

proxy-groups:
  - name: destination-fallback
    type: fallback
    destination-aware: true
    proxies: [DIRECT, office-connect]

rules:
  - DOMAIN,internal.example.net,office-connect
  - MATCH,destination-fallback
```

Configure two distinct static candidates. Supported candidates are direct,
HTTP CONNECT and SOCKS5 outbounds. TCP Fast Open, multiplexed outbounds and
`dialer-proxy` chains are excluded. An active manual selection takes
precedence. UDP, explicit rules, nested groups, internal connections, Global
mode and Direct mode continue through the ordinary routing and dial paths.

On the first connection to a domain and port, Mihomo attempts both candidate
dials and uses the first completed TCP dial or proxy handshake. Losing
connections are canceled and closed. The selected connection alone receives
the client's bytes. Both configured candidates can see the attempted
destination. Include `DIRECT` only where direct attempts are acceptable.
This signal measures connection setup and has no application-layer health
or throughput signal.

Each group keeps up to 1,024 preferences in memory. A working choice lasts
ten minutes. A dial failure can move the preference to the other path. The
first request after expiration can compare both paths again. Adaptive
attempts share a one-second budget within the ordinary TCP dial timeout.
If adaptive selection yields no connection, Mihomo uses ordinary fallback.
At most eight cold races can be in flight per group.

This mode issues no extra application-layer test requests and adds no
telemetry. The configured resolvers and proxy tunnels still handle
connection setup, and the group's ordinary health checks retain their
configured URL and schedule. The ordinary controller schema is sufficient
for clients to display the fallback group and report the winning
connection's proxy chain.

## Optional TLS probes for additional proxy protocols

Set `destination-tls-probe: true` with `destination-aware: true` to compare
two explicitly named proxies on named HTTPS destinations. Candidates may
be HTTP CONNECT, SOCKS5, Hysteria2, VLESS or VMess. VLESS and VMess are
limited to TCP and WebSocket transports. DIRECT, dialer chains, TCP Fast
Open, multiplexing and dynamically selected candidates are excluded.
The empty-group fallback is REJECT.

```yaml
proxy-groups:
  - name: adaptive
    type: fallback
    destination-aware: true
    destination-tls-probe: true
    proxies: [my-hysteria2, my-vless]
rules:
  - MATCH,adaptive
```

On a cache miss for a domain on TCP port 443, both proxies may see the
destination and receive a certificate-verified TLS handshake. Neither
probe sends an HTTP request or forwards user payload. After a successful
probe the client receives a new connection through the winning proxy.
Probes and the fresh dial share the existing adaptive deadline; if they
do not yield a connection, ordinary fallback still applies within the
configured proxy group. A successful TLS handshake does not establish
HTTP health, throughput or the geographic location of an exit. Other
ports, IP literals, UDP, explicit rules and fixed selections keep the
existing behavior. The preference cache remains memory-only.

## Verification

```sh
go test ./adapter/outboundgroup ./tunnel -run TestDestination -count=10
go test -race ./adapter/outboundgroup ./tunnel -run TestDestination
go test ./adapter/outboundgroup -run '^$' -bench BenchmarkDestination -benchmem
```

The benchmark compares in-process fallback dial paths using a local
connection double. It measures bookkeeping and allocations. Use real
target connections for any comparison of end-to-end routing outcomes.
