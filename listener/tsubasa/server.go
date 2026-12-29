package tsubasa

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/socks5"
	"github.com/metacubex/mihomo/transport/tsubasa"
)

type Listener struct {
	server       *tsubasa.Server
	udpListeners []net.PacketConn
	wg           sync.WaitGroup
}

func New(config LC.TsubasaServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-TSUBASA"),
			inbound.WithSpecialRules(""),
		}
	}

	options, err := config.Build()
	if err != nil {
		return nil, err
	}
	var (
		mu          sync.Mutex
		refused     uint64
		lastRefusal time.Time
	)
	options.OnRefuse = func(from net.Addr, username, reason string) {
		mu.Lock()
		refused++
		if time.Since(lastRefusal) < 10*time.Second {
			mu.Unlock()
			return
		}
		n := refused
		refused, lastRefusal = 0, time.Now()
		mu.Unlock()
		log.Warnln("[Tsubasa] refused %d handshakes, latest from %s as %q: %q", n, from, username, reason)
	}
	if config.LookSite != "none" {
		options.DialLookSite = func(ctx context.Context, address string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			pc, addr, err := inner.HandleUdp(tunnel, "udp", address, "")
			if err != nil {
				return nil, err
			}
			return N.NewBindPacketConn(pc, addr), nil
		}
	}
	server, err := tsubasa.NewServer(options, func(network, address string, conn *tsubasa.Conn) {
		target := socks5.ParseAddr(address)
		if target == nil {
			const resetDialFailed = 1
			conn.Reset(resetDialFailed)
			return
		}
		extra := additions
		if name := conn.User(); name != "" {
			extra = append(additions[:len(additions):len(additions)], inbound.WithInUser(name))
		}
		if network == "udp" {
			handleUDP(conn, target, tunnel, extra...)
			return
		}
		tunnel.HandleTCPConn(inbound.NewSocket(target, conn, C.TSUBASA, extra...))
	})
	if err != nil {
		return nil, err
	}
	l := &Listener{server: server}
	for _, addr := range strings.Split(config.Listen, ",") {
		pc, err := lc.ListenPacket(context.Background(), "udp", addr)
		if err != nil {
			_ = l.Close()
			return nil, err
		}
		l.udpListeners = append(l.udpListeners, pc)
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			if err := server.Serve(pc); err != nil && !errors.Is(err, net.ErrClosed) {
				log.Warnln("[Tsubasa] server stopped: %v", err)
			}
		}()
	}
	return l, nil
}

func (l *Listener) UpdateUsers(users, refuse map[string]string, peers ...LC.TsubasaPeer) error {
	return l.server.UpdateUsers(users, refuse, utils.Map(peers, LC.TsubasaPeer.Build)...)
}

func (l *Listener) AddrList() (addrList []net.Addr) {
	for _, pc := range l.udpListeners {
		addrList = append(addrList, pc.LocalAddr())
	}
	return
}

func (l *Listener) Close() error {
	l.server.Shutdown()
	var err error
	for _, pc := range l.udpListeners {
		err = errors.Join(err, pc.Close())
	}
	l.wg.Wait()
	return err
}

func handleUDP(conn *tsubasa.Conn, target socks5.Addr, tunnel C.Tunnel, additions ...inbound.Addition) {
	defer conn.Close()
	local := N.NewCustomAddr(C.TSUBASA.String(), utils.NewUUIDV4().String(), conn.RemoteAddr())
	additions = append(additions[:len(additions):len(additions)], inbound.WithInAddr(conn.LocalAddr()))
	for {
		data, err := conn.ReadDatagram()
		if err != nil {
			return
		}
		packet := &udpPacket{conn: conn, local: local, data: data}
		tunnel.HandleUDPPacket(inbound.NewPacket(target, packet, C.TSUBASA, additions...))
	}
}

type udpPacket struct {
	conn  net.Conn
	local net.Addr
	data  []byte
}

func (p *udpPacket) LocalAddr() net.Addr {
	return p.local
}

func (p *udpPacket) Data() []byte {
	return p.data
}

func (p *udpPacket) Drop() {
	p.data = nil
}

// The stream's OPEN already identifies the remote UDP endpoint.
func (p *udpPacket) WriteBack(b []byte, _ net.Addr) (int, error) {
	return p.conn.Write(b)
}
