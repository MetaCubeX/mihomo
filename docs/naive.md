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

The ordinary build uses the native Naive outbound. The wrapper selects the Chromium implementation on supported targets. Because Cronet requires Go 1.24 and newer versions of shared libraries, its implementation is kept in `adapter/outbound/testdata/naive` and is exposed to Go using a build overlay. This keeps the default module graph, `go mod tidy`, and `go mod vendor` compatible with Go 1.20. Use the wrapper on a supported target with a compatible Cronet configuration:

```sh
# Go 1.24 or newer, CGO toolchain and Cronet library for the target required
./scripts/naive-go.sh build .
```

On Linux amd64 or arm64, a dynamically loaded Cronet library can be used instead by setting `NAIVE_GO_TAGS=with_purego` and placing the matching `libcronet.so` in the runtime library path. Platform, architecture, C library and target kernel compatibility still depend on the chosen Cronet build. Unsupported Cronet targets retain the native outbound. The `no_naive` tag disables both implementations. No official release artifact is changed by this option.

The `naive.mod` and `naive.sum` files are a separate dependency graph. Use `./scripts/naive-go.sh tidy` to update them; the wrapper supplies the overlay. Default `go mod vendor` contains dependencies for the ordinary build. Keep both dependency graphs in sync when changing shared dependencies. Set `NAIVE_GO_TAGS` to add other build tags, for example `with_musl`.

## Local interoperability check

The loopback check exercises TCP and UoT UDP through both HTTP/2 and HTTP/3 against a real sing-box Naive inbound. With Go 1.26.11, Python 3, and OpenSSL installed, build both binaries and run:

```sh
mkdir -p /tmp/naive-interop-bin
GOBIN=/tmp/naive-interop-bin go install -tags with_quic github.com/sagernet/sing-box/cmd/sing-box@v1.15.0-beta.1
./scripts/naive-go.sh build -o /tmp/naive-interop-bin/mihomo .
python3 scripts/naive-interop.py --mihomo /tmp/naive-interop-bin/mihomo --sing-box /tmp/naive-interop-bin/sing-box
```

It uses temporary certificates and configurations and loopback-only listeners. The optional Naive CI job runs this check using sing-box v1.15.0-beta.1. This is not a substitute for production or device testing.

## License and redistribution

Mihomo's Alpha branch is released under GPL-3.0. The optional build uses the pinned SagerNet `cronet-go` and platform `libcronet` modules listed in `naive.mod`; their distributed license files state GPL-3.0-or-later. The pinned library sources refer to SagerNet/naiveproxy revision `be1be963131154ba82761a7ed85ba426b2027319`, based on Chromium 154.0.8037.49.

The complete applicable Chromium and other third-party notices, corresponding source, and redistribution requirements for each platform and linkage have not been verified. Before distributing a Naive-enabled binary, verify the notices and source obligations for the exact library used. The source revision alone does not establish reproducibility of a prebuilt library.
