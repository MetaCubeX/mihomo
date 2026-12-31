// Package tsubasa provides an independent implementation of the Tsubasa
// Streams client and server.
//
// The wire format and transport behavior follow [Tsubasa v313.34],
// with selected updates through [Tsubasa v314.03].
//
// A session multiplexes TCP streams and UDP flows over one or more UDP paths.
// The outer packets use native framing, obfuscation with an optional TLS
// record prefix, or the QUIC look.
//
// # Wire format
//
// The [wire v2 specification] defines the outer STREAM frame and leaves the
// encoding of its payload unspecified. For the inner frames in stream_wire.go,
// see the comments and codec in [upstream wire.go].
//
// Both peers must advertise capStream during the handshake. On an upstream
// tsubasa-tun server this requires -streams. UDP also requires capDatagram.
// Without capDatagramPacket, peers carry DATAGRAM frames inside numbered
// stream packets (datagram.go).
//
// # Dialing and serving
//
// A [Client] uses [ServerDialer.Dial] to resolve and dial a configured server.
// The optional [Config.DialPath] opens paths to known IP endpoints. Both
// return a dedicated [net.PacketConn] and the destination for WriteTo.
// The client closes each socket when it retires the path.
// [Config.Ports] overrides the server's default and advertised ports.
// An explicit port on an alternate address applies only to that address.
//
// [Client.DialContext] sends the target host and port in OPEN, so a TCP
// target can remain a domain name. The [PacketConn] returned by
// [Client.ListenPacket] opens a UDP flow on the first write to each address.
//
// A [Server] shares sessions across listening sockets. The listener calls
// [Server.Serve] once per [net.PacketConn] and [Server.Shutdown] before
// closing the sockets. The [Handler] takes ownership of each accepted [Conn].
// The listener routes both accepted streams and [Config.DialLookSite]
// requests through the tunnel.
//
// # Session lifetime and I/O
//
// The mux and its streams share the session lock. Reconnecting to the same
// server can replace the authenticated link while preserving the mux token,
// streams and flow control state (reconnect.go). Switching servers starts
// a new session and closes the old streams (failover.go).
//
// With the QUIC look, a path can replace its UDP socket without changing
// session keys, packet numbers or stream state (renew.go). Peers that
// negotiate capCredit can coordinate how many packets to send on each
// socket. The client keeps its observations in memory for its own lifetime.
//
// Each path has its own writer. Reserve queue space under the session lock
// and release the lock before socket I/O so a blocked path cannot stall the
// others. The deadline rules in socket.go apply only to underlying sockets.
//
// # License
//
// All code in this package is licensed under the GNU General Public License
// version 3 (GPLv3), the same license as Mihomo. This differs from the
// PolyForm Noncommercial License 1.0.0 used by upstream [Tsubasa v313.34].
//
// [Tsubasa v313.34]: https://github.com/AFK-in-RL/tsubasa/tree/v313.34
// [Tsubasa v314.03]: https://github.com/AFK-in-RL/tsubasa/tree/v314.03
// [wire v2 specification]: https://github.com/AFK-in-RL/tsubasa/blob/v314.03/PROTOCOL.md
// [upstream wire.go]: https://github.com/AFK-in-RL/tsubasa/blob/v314.03/internal/stream/wire.go#L12
package tsubasa
