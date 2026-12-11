# System DNS for final DIRECT destinations

This change resolves an application's destination through an isolated system DNS
resolver when the selected outbound adapter is DIRECT. It also applies to named
direct adapters and nested proxy groups that ultimately select DIRECT. No new
configuration option or per-domain/process rule is required.

## Motivation

Routing the application connection directly does not ensure that its DNS query
used the local network. A configured DoH/DoT resolver may itself be reached through
a proxy, and its answer may select a CDN endpoint unsuitable for the direct path.
This was observed while investigating slow WeChat service-account pages. The
intended result is to make destination resolution agree with the final outbound,
while retaining the existing resolution behavior for proxy connections.

This is a change to default behavior, not a promise that system DNS is always
faster, more private, or resistant to DNS poisoning.

## Two separate resolution stages

1. Rules such as IP-CIDR may need an address before an outbound can be selected.
   This stage keeps the configured resolver, its policies, and the original rule
   ordering. It never calls the new direct resolver.
2. After rule matching and proxy-group selection, the final DIRECT adapter
   resolves the original destination name through the new resolver for TCP/UDP.
   An address learned during rule matching or proxy resolution is not reused.
   The resulting address does not trigger another rule evaluation.

Fake-IP and redir-host mappings restore the original name before the second
stage. Literal addresses and explicit hosts mappings retain their meaning.
Proxy-server and internal DNS underlay dials retain configured DNS even if their
underlay adapter happens to be DIRECT; otherwise DoH bootstrap could recurse.

## Configuration precedence and compatibility

For a final DIRECT destination, the isolated system resolver takes precedence
over `direct-nameserver`, `direct-nameserver-follow-policy`, and `nameserver-policy`.
Startup logs explicitly announce the change. These configuration fields still
parse, and configured DNS continues to serve rule matching and proxy/internal
paths where it previously applied. This is intentionally incompatible with
using `direct-nameserver` to override final DIRECT destination resolution.

The system resolver uses its own answer cache. It reads the current network/DNS
configuration before consulting that cache; a changed network identity replaces
the cache. It never falls back to configured/proxy answers or hard-coded public
resolvers when discovery, interface binding, or a query fails.

## Bypassing the core's DNS interception

Queries use the system-configured upstream resolvers and domain/interface scopes,
with UDP-to-TCP fallback when required. Sockets are explicitly bound to the
selected interface. Linux also applies the core's outbound routing mark. The
implementation rejects its own TUN interface and unsafe local resolver endpoints.
Unknown local DNS forwarders are not silently used. This is not a claim that it
can bypass arbitrary third-party firewall redirection.

## Platform support and limitations

- macOS: reads live `scutil --dns` configuration and the default route, including
  scoped/supplemental resolvers. Uses `IP_BOUND_IF` / `IPV6_BOUND_IF`. IPv6-only mDNS
  is not implemented.
- Windows: reads IP Helper adapter DNS and route metrics, then binds the socket
  to the selected interface. NRPT, enabled system encrypted DNS, and equal-cost
  multi-link resolver selection are explicitly rejected by this implementation.
- Linux: reads `resolv.conf`, or the actual systemd-resolved upstream servers and
  domain routing through D-Bus. Uses `SO_BINDTODEVICE` and `SO_MARK`. Resolved
  DoT/DNSSEC policies that cannot be preserved are rejected.
- Android and other operating systems currently have no safe backend. DIRECT
  destination names that require this resolver fail explicitly on those systems;
  they do not fall back to the old resolver. This limitation must be addressed
  before enabling the behavior for those platforms in an upstream release.

The implementation reads OS resolver configuration and sends interface-bound
queries itself. It is not a complete replacement for every platform's native
resolver API or enterprise DNS policy.

## Regression coverage

The added tests cover final DIRECT selection through nested groups, named direct
adapters, unchanged proxy/internal resolution, independent caches and network
changes, fake-IP restoration, IP-based rule evaluation, loop/fallback rejection,
real bound UDP/TCP sockets, truncation fallback, and cancellation. Linux has a
privileged socket binding/mark test; Windows has a native route-structure test.

Cloud unit tests and cross-compilation do not replace real TUN/network-policy
validation. A macOS WeChat investigation included application routing and
physical/TUN packet captures, but the page measurements had different cache
conditions and cannot establish a controlled performance improvement ratio.
