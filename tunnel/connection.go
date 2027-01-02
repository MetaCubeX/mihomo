package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

type packetSender struct {
	ctx    context.Context
	cancel context.CancelFunc
	ch     chan C.PacketAdapter

	// destination NAT mapping
	originToTarget map[string]netip.Addr
	targetToOrigin map[netip.Addr]netip.Addr
	mappingMutex   sync.RWMutex

	// One client socket may talk to destinations of different rules. The session
	// carries those of its own route and hands each other one to the session of its
	// route. Set before Process and used by it alone.
	key      string
	diverted bool               // handed over by another session: takes what it is given
	first    udpFlow            // what the session was made for, always its own
	route    string             // the proxy first was matched to
	routes   map[udpFlow]string // the others -> key of their session, empty for this one
}

// udpInput is where the engine took a packet from: rules look at it, and one client
// port may be heard at several inputs.
type udpInput struct {
	kind            C.Type
	ip              netip.Addr
	name, user      string
	port            uint16
	proxy, subRules string
}

// udpFlow is what tells packets of one client socket apart for the rules.
type udpFlow struct {
	input udpInput
	host  string
	ip    netip.Addr
	port  uint16
	dscp  uint8
}

func flowOf(m *C.Metadata) udpFlow {
	return udpFlow{
		input: udpInput{m.Type, m.InIP, m.InName, m.InUser, m.InPort, m.SpecialProxy, m.SpecialRules},
		host:  m.Host, ip: m.DstIP, port: m.DstPort, dscp: m.DSCP,
	}
}

// Bound the route cache for long-lived clients with many peers.
const maxDestinations = 4096

// newPacketSender return a chan based C.PacketSender
// It ensures that packets can be sent sequentially and without blocking
func newPacketSender() *packetSender {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan C.PacketAdapter, senderCapacity)
	return &packetSender{
		ctx:    ctx,
		cancel: cancel,
		ch:     ch,

		originToTarget: make(map[string]netip.Addr),
		targetToOrigin: make(map[netip.Addr]netip.Addr),
	}
}

// Keep the first match and its resolved metadata together. A second lookup
// during dial could select a different proxy for the same association key.
type udpMatch struct {
	metadata *C.Metadata
	proxy    C.Proxy
	rule     C.Rule
}

// Only the primary sender selects routes. A packet is handed off at most once.
func (s *packetSender) divert(packet C.PacketAdapter) bool {
	if s.diverted {
		return false
	}
	m := packet.Metadata()
	flow := flowOf(m)
	if flow == s.first {
		return false
	}
	if key, ok := s.routes[flow]; ok {
		if key == "" {
			return false
		}
		if sender, live := natTable.Get(key); live {
			m.UDPAssociation = key
			sender.Send(packet)
			return true
		}
		// The other session expired. Match again before creating its replacement.
		delete(s.routes, flow)
	}

	base := s.key
	if flow.input != s.first.input {
		base = fmt.Sprintf("%s|in:%x", s.key, utils.MapHash(fmt.Sprintf("%#v", flow.input)))
	}
	var key string
	var matched *udpMatch
	if sniffingEnable && snifferDispatcher.Enable() && snifferDispatcher.SniffsUDP(m) {
		// Sniff the first packet for this destination in its own session.
		key = fmt.Sprintf("%s|dst:%x", base, utils.MapHash(fmt.Sprintf("%#v", flow)))
	} else {
		metadata := m.Clone()
		if err := preHandleMetadata(metadata); err != nil {
			packet.Drop()
			return true
		}
		proxy, rule, err := resolveMetadata(metadata)
		if err != nil || proxy == nil {
			packet.Drop()
			return true
		}
		if proxy.Name() != s.route || base != s.key {
			key = base + "|route:" + proxy.Name()
			matched = &udpMatch{metadata, proxy, rule}
		}
	}
	if s.routes == nil || len(s.routes) >= maxDestinations {
		s.routes = make(map[udpFlow]string)
	}
	s.routes[flow] = key
	if key == "" {
		return false
	}
	sendUDP(packet, key, matched)
	return true
}

func (s *packetSender) AddMapping(originMetadata *C.Metadata, metadata *C.Metadata) {
	s.mappingMutex.Lock()
	defer s.mappingMutex.Unlock()
	if len(s.originToTarget) > 0 && len(s.originToTarget)%maxDestinations == 0 {
		// The ones that change nothing can be found out again, the others are kept:
		// without them a reply would come from an address the client did not ask.
		for origin, target := range s.originToTarget {
			if origin == target.String() && s.targetToOrigin[target] == target {
				delete(s.originToTarget, origin)
				delete(s.targetToOrigin, target)
			}
		}
	}
	originKey := originMetadata.String()
	originAddr := originMetadata.DstIP
	targetAddr := metadata.DstIP
	if addr := s.originToTarget[originKey]; !addr.IsValid() { // overwrite only if the record is illegal
		s.originToTarget[originKey] = targetAddr
	}
	if addr := s.targetToOrigin[targetAddr]; !addr.IsValid() { // overwrite only if the record is illegal
		s.targetToOrigin[targetAddr] = originAddr
	}
}

func (s *packetSender) RestoreReadFrom(addr netip.Addr) netip.Addr {
	s.mappingMutex.RLock()
	defer s.mappingMutex.RUnlock()
	if originAddr := s.targetToOrigin[addr]; originAddr.IsValid() {
		return originAddr
	}
	return addr
}

func (s *packetSender) processPacket(pc C.PacketConn, packet C.PacketAdapter, proxy C.WriteBackProxy) {
	if s.divert(packet) {
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout)) // keep the route cache active
		return
	}
	defer packet.Drop()
	if proxy != nil {
		proxy.UpdateWriteBack(packet)
	}
	metadata := packet.Metadata()

	var addr *net.UDPAddr

	s.mappingMutex.RLock()
	targetAddr := s.originToTarget[metadata.String()]
	s.mappingMutex.RUnlock()

	if targetAddr.IsValid() {
		addr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(targetAddr, metadata.DstPort))
	}

	if addr == nil {
		originMetadata := metadata  // save origin metadata
		metadata = metadata.Clone() // don't modify PacketAdapter's metadata

		_ = preHandleMetadata(metadata) // error was pre-checked
		metadata = metadata.Pure()
		if metadata.Host != "" {
			// TODO: ResolveUDP may take a long time to block the Process loop
			//       but we want keep sequence sending so can't open a new goroutine
			if err := pc.ResolveUDP(s.ctx, metadata); err != nil {
				log.Warnln("[UDP] Resolve Ip error: %s", err)
				return
			}
		}

		if !metadata.DstIP.IsValid() {
			log.Warnln("[UDP] Destination ip not valid: %#v", metadata)
			return
		}
		s.AddMapping(originMetadata, metadata)
		addr = metadata.UDPAddr()
	}
	_ = handleUDPToRemote(packet, pc, addr)
}

func (s *packetSender) Process(pc C.PacketConn, proxy C.WriteBackProxy) {
	for {
		select {
		case <-s.ctx.Done():
			return // sender closed
		case packet := <-s.ch:
			s.processPacket(pc, packet, proxy)
		}
	}
}

func (s *packetSender) dropAll() {
	for {
		select {
		case data := <-s.ch:
			data.Drop() // drop all data still in chan
		default:
			return // no data, exit goroutine
		}
	}
}

func (s *packetSender) Send(packet C.PacketAdapter) {
	select {
	case <-s.ctx.Done():
		packet.Drop() // sender closed before Send()
		return
	default:
	}

	select {
	case s.ch <- packet:
		// put ok, so don't drop packet, will process by other side of chan
	case <-s.ctx.Done():
		packet.Drop() // sender closed when putting data to chan
	default:
		packet.Drop() // chan is full
	}
}

func (s *packetSender) Close() {
	s.cancel()
	s.dropAll()
}

func (s *packetSender) DoSniff(metadata *C.Metadata) error { return nil }

func handleUDPToRemote(packet C.UDPPacket, pc C.PacketConn, addr *net.UDPAddr) error {
	if addr == nil {
		return errors.New("udp addr invalid")
	}

	if _, err := pc.WriteTo(packet.Data(), addr); err != nil {
		return err
	}
	// reset timeout
	_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))

	return nil
}

func handleUDPToLocal(writeBack C.WriteBack, pc C.PacketConn, sender C.PacketSender, key string, oAddrPort netip.AddrPort) {
	defer func() {
		sender.Close()
		_ = pc.Close()
		closeAllLocalCoon(key)
		natTable.Delete(key)
	}()

	for {
		_ = pc.SetReadDeadline(time.Now().Add(udpTimeout))
		data, put, from, err := pc.WaitReadFrom()
		if err != nil {
			return
		}

		fromUDPAddr, isUDPAddr := from.(*net.UDPAddr)
		if !isUDPAddr {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a [%T](%s) which isn't a *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", from, from, oAddrPort)
		} else if fromUDPAddr == nil {
			fromUDPAddr = net.UDPAddrFromAddrPort(oAddrPort) // oAddrPort was Unmapped
			log.Warnln("server return a nil *net.UDPAddr, force replace to (%s), this may be caused by a wrongly implemented server", oAddrPort)
		}

		fromAddrPort := fromUDPAddr.AddrPort()
		fromAddr := fromAddrPort.Addr().Unmap()

		// restore DestinationNAT
		fromAddr = sender.RestoreReadFrom(fromAddr).Unmap()

		fromAddrPort = netip.AddrPortFrom(fromAddr, fromAddrPort.Port())

		_, err = writeBack.WriteBack(data, net.UDPAddrFromAddrPort(fromAddrPort))
		if put != nil {
			put()
		}
		if err != nil {
			return
		}
	}
}

func closeAllLocalCoon(lAddr string) {
	natTable.RangeForLocalConn(lAddr, func(key string, value *net.UDPConn) bool {
		conn := value

		conn.Close()
		log.Debugln("Closing TProxy local conn... lAddr=%s rAddr=%s", lAddr, key)
		return true
	})
}

func handleSocket(inbound, outbound net.Conn) {
	N.Relay(inbound, outbound)
}
