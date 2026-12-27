package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The only OS socket used for the tunnel is connected to its single peer.
// No roaming, wildcard UDP listener, system TUN, routes or DNS settings.
type peerBind struct {
	remote netip.AddrPort
	socket *net.UDPConn // Open/Close and Send are synchronized by Device.net.
}

func (b *peerBind) BatchSize() int       { return 1 }
func (b *peerBind) SetMark(uint32) error { return errWGConfig }
func (b *peerBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if s != b.remote.String() {
		return nil, errWGConfig
	}
	return &conn.StdNetEndpoint{AddrPort: b.remote}, nil
}

func (b *peerBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if b.socket != nil || port != 0 {
		return nil, 0, errWGConfig
	}
	socket, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(b.remote))
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := socket.Read(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: b.remote}
		return 1, nil
	}
	return []conn.ReceiveFunc{receive}, socket.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}

func (b *peerBind) Close() error {
	if b.socket == nil {
		return nil
	}
	socket := b.socket
	b.socket = nil
	return socket.Close()
}

func (b *peerBind) Send(packets [][]byte, remote conn.Endpoint) error {
	if b.socket == nil {
		return net.ErrClosed
	}
	if remote.DstToString() != b.remote.String() {
		return errWGConfig
	}
	for _, packet := range packets {
		if _, err := b.socket.Write(packet); err != nil {
			return err
		}
	}
	return nil
}

type wireGuard struct {
	outbound.Adapter
	peer       M.Socksaddr
	resolver   adapter.DNSRouter
	query      adapter.DNSQueryOptions
	local, dns []netip.Addr
	allowed    []netip.Prefix
	mtu        int
	mu         sync.Mutex
	settings   string
	dev        *device.Device
	stack      *netstack.Net
	closed     bool
}

func newWireGuard(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, o wgOptions) (adapter.Outbound, error) {
	settings, local, err := o.prepare()
	if err != nil {
		return nil, err
	}
	query, err := adapter.DNSQueryOptionsFrom(ctx, o.DomainResolver)
	if err != nil {
		return nil, errWGConfig
	}
	w := &wireGuard{
		Adapter: outbound.NewAdapter("wireguard", tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		peer:    o.Build().Unwrap(), resolver: service.FromContext[adapter.DNSRouter](ctx), query: *query,
		local: local, allowed: o.AllowedIPs, mtu: int(o.MTU), settings: settings,
	}
	if w.peer.IsIP() && !w.peer.Addr.IsGlobalUnicast() {
		return nil, errWGConfig
	}
	for _, ip := range o.DNS {
		if w.routed(ip) {
			w.dns = append(w.dns, ip)
		}
	}
	return w, nil
}

func (w *wireGuard) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.dev != nil {
		w.dev.Close()
		w.dev = nil
	}
	return nil
}

func (w *wireGuard) routed(addr netip.Addr) bool {
	return addr.IsGlobalUnicast() && addr.Zone() == "" && !slices.Contains(w.local, addr) &&
		slices.ContainsFunc(w.local, func(local netip.Addr) bool { return local.Is4() == addr.Is4() }) &&
		slices.ContainsFunc(w.allowed, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// Only the upstream endpoint may use WirePilot's bootstrap DNS. Defer this
// and all device creation until the first flow so "check" stays offline.
func (w *wireGuard) connect(ctx context.Context) (*netstack.Net, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, net.ErrClosed
	}
	if w.stack != nil {
		return w.stack, nil
	}
	peer := w.peer.Addr
	if w.peer.IsFqdn() {
		ips, err := w.resolver.Lookup(ctx, w.peer.Fqdn, w.query)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if ip.Unmap().IsGlobalUnicast() {
				peer = ip.Unmap()
				break
			}
		}
	}
	if !peer.IsGlobalUnicast() {
		return nil, errors.New("dns: no address for WireGuard peer")
	}
	remote := netip.AddrPortFrom(peer, w.peer.Port)
	virtual, stack, err := netstack.CreateNetTUN(w.local, w.dns, w.mtu)
	if err != nil {
		return nil, errWGConfig
	}
	// CreateNetTUN queues EventUp immediately. Consume it before NewDevice
	// starts its event loop so configuration precedes any socket or keepalive.
	<-virtual.Events()
	dev := device.NewDevice(virtual, &peerBind{remote: remote}, device.NewLogger(device.LogLevelSilent, ""))
	if err := dev.IpcSet(w.settings + "endpoint=" + remote.String() + "\n"); err != nil {
		dev.Close()
		return nil, errWGConfig
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	w.settings = ""
	w.dev, w.stack = dev, stack
	return stack, nil
}

var errNoWGRoute = errors.New("no WireGuard route to destination")

// Resolve application names strictly inside gVisor. Its DNS client talks
// to the profile's IPs via the virtual NIC and has no system fallback.
func (w *wireGuard) targets(ctx context.Context, stack *netstack.Net, dest M.Socksaddr) ([]netip.Addr, error) {
	if dest.IsIP() {
		ip := dest.Addr.Unmap()
		if N.IsPublicAddr(ip) && w.routed(ip) {
			return []netip.Addr{ip}, nil
		}
		return nil, errNoWGRoute
	}
	if !dest.IsFqdn() || len(w.dns) == 0 {
		return nil, errNoWGRoute
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	names, err := stack.LookupContextHost(ctx, strings.TrimSuffix(dest.Fqdn, "."))
	if err != nil {
		return nil, err
	}
	var targets []netip.Addr
	for _, name := range names {
		ip, err := netip.ParseAddr(name)
		if err == nil && N.IsPublicAddr(ip.Unmap()) && w.routed(ip.Unmap()) {
			targets = append(targets, ip.Unmap())
		}
	}
	if len(targets) == 0 {
		return nil, errNoWGRoute
	}
	return targets, nil
}

func (w *wireGuard) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if network != N.NetworkTCP && network != N.NetworkUDP {
		return nil, net.UnknownNetworkError(network)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	stack, err := w.connect(ctx)
	if err != nil {
		return nil, err
	}
	ips, err := w.targets(ctx, stack, dest)
	if err != nil {
		return nil, err
	}
	for i, ip := range ips {
		address := netip.AddrPortFrom(ip, dest.Port)
		if network == N.NetworkUDP {
			return stack.DialUDPAddrPort(netip.AddrPort{}, address)
		}
		deadline, _ := ctx.Deadline()
		attempt, stop := context.WithTimeout(ctx, time.Until(deadline)/time.Duration(len(ips)-i))
		var tcp net.Conn
		tcp, err = stack.DialContextTCPAddrPort(attempt, address)
		stop()
		if err == nil {
			return tcp, nil
		}
	}
	return nil, err
}

// One SOCKS UDP association can carry more than one destination. Recheck
// later packets instead of assuming they all match the first packet.
type wgPackets struct {
	net.PacketConn
	tunnel *wireGuard
}

func (p *wgPackets) WriteTo(data []byte, to net.Addr) (int, error) {
	destination := M.SocksaddrFromNet(to).Unwrap()
	switch destination.Port {
	case 0, 53, 137, 138, 5353, 5355, 34010, 34011:
		return 0, errNoWGRoute
	}
	if !N.IsPublicAddr(destination.Addr) || !p.tunnel.routed(destination.Addr) {
		return 0, errNoWGRoute
	}
	return p.PacketConn.WriteTo(data, destination.UDPAddr())
}

func (w *wireGuard) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	stack, err := w.connect(ctx)
	if err != nil {
		return nil, err
	}
	ips, err := w.targets(ctx, stack, dest)
	if err != nil {
		return nil, err
	}
	// gVisor treats 0.0.0.0 and :: here as concrete source addresses.
	// Bind an assigned address so the first WriteTo can find a route.
	index := slices.IndexFunc(w.local, func(ip netip.Addr) bool { return ip.Is4() == ips[0].Is4() })
	if index < 0 {
		return nil, errNoWGRoute
	}
	socket, err := stack.ListenUDPAddrPort(netip.AddrPortFrom(w.local[index], 0))
	if err != nil {
		return nil, err
	}
	packets := &wgPackets{socket, w}
	if dest.IsFqdn() {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packets), M.SocksaddrFrom(ips[0], dest.Port), dest), nil
	}
	return packets, nil
}
