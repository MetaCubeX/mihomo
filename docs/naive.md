# NaiveProxy outbound

This optional outbound uses the Chromium-based `cronet-go` client. It supports HTTP/2, HTTP/3 over QUIC, and sing-box compatible UDP over TCP (UoT). The server must support UoT for UDP forwarding; HTTP/3 by itself does not provide UDP forwarding.

```yaml
proxies:
  - name: naive-h2
    type: naive
    server: proxy.example.com
    port: 443
    username: user
    password: password
    sni: proxy.example.com
    quic: false # true selects HTTP/3
    udp: true # use UoT for UDP
    # certificate-path: ./ca.pem
```

Certificate verification is required. `certificate-path` supplies additional trusted root certificates; relative paths are resolved against the Mihomo configuration directory. `skip-cert-verify: true` is rejected. The `receive-window` and `quic-session-receive-window` options are in bytes and default to 4 MiB and 8 MiB, respectively. A Cronet engine starts on first use and is closed after the final connection is closed and the node is idle for 120 seconds. Running health checks on many nodes can start multiple engines.

## Building

The ordinary build does not include Naive. Because Cronet requires Go 1.24 and newer versions of shared libraries, its implementation is kept in `adapter/outbound/testdata/naive` and is exposed to Go using a build overlay. This keeps the default module graph, `go mod tidy`, and `go mod vendor` compatible with Go 1.20. Use the wrapper on a supported target with a compatible Cronet configuration:

```sh
# Go 1.24 or newer, CGO toolchain and Cronet library for the target required
./scripts/naive-go.sh build .
```

On Linux amd64 or arm64, a dynamically loaded Cronet library can be used instead by setting `NAIVE_GO_TAGS=with_purego` and placing the matching `libcronet.so` in the runtime library path. Platform, architecture, C library and target kernel compatibility still depend on the chosen Cronet build. Unsupported platform/build combinations use a stub that reports why Naive is unavailable. No official release artifact is changed by this option.

The `naive.mod` and `naive.sum` files are a separate dependency graph. Use `./scripts/naive-go.sh tidy` to update them; the wrapper supplies the overlay. Default `go mod vendor` contains dependencies for the ordinary build. Keep both dependency graphs in sync when changing shared dependencies. Set `NAIVE_GO_TAGS` to add other build tags, for example `with_musl`.
