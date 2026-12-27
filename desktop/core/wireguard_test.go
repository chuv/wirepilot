package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func syntheticPeer() wgOptions {
	key := func(value byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32)) }
	return wgOptions{
		ServerOptions: option.ServerOptions{Server: "192.0.2.1", ServerPort: 51820},
		PrivateKey:    key(1), PeerPublicKey: key(2), PreSharedKey: key(3),
		LocalAddress: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")},
		AllowedIPs:   []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		DNS:          []netip.Addr{netip.MustParseAddr("10.77.0.1")},
		MTU:          1280, KeepAlive: 25,
	}
}

// Exercise the SOCKS UDP bind without opening any OS socket. Inject a
// memory-only gVisor stack directly so connect never starts a peer.
func TestWireGuardUDPUsesTunnelAddress(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("fd00::2")}
	virtual, stack, err := netstack.CreateNetTUN(local, nil, 1280)
	if err != nil {
		t.Fatal("failed to create in-memory stack")
	}
	defer virtual.Close()
	w := wireGuard{local: local, stack: stack, allowed: []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0"),
	}}
	for i, remote := range []string{"203.0.113.11:18080", "[2001:db8::11]:18080"} {
		packet, err := w.ListenPacket(context.Background(), M.ParseSocksaddr(remote))
		if err != nil {
			t.Fatalf("in-memory UDP bind failed: %v", err)
		}
		got := M.SocksaddrFromNet(packet.LocalAddr()).Unwrap()
		frame := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 1500)
			sizes := []int{0}
			if _, err := virtual.Read([][]byte{buf}, sizes, 0); err == nil {
				frame <- buf[:sizes[0]]
			}
		}()
		dest := M.ParseSocksaddr(remote)
		if _, err := packet.WriteTo([]byte("probe"), dest.UDPAddr()); err != nil {
			packet.Close()
			t.Fatalf("UDP write failed on in-memory stack: %v", err)
		}
		packet.Close()
		select {
		case data := <-frame:
			start := 12
			if local[i].Is6() {
				start = 8
			}
			if len(data) < start+len(local[i].AsSlice()) || !bytes.HasPrefix(data[start:], local[i].AsSlice()) ||
				!bytes.HasSuffix(data, []byte("probe")) {
				t.Fatal("wrong in-memory UDP packet")
			}
		case <-time.After(time.Second):
			t.Fatal("missing packet on in-memory stack")
		}
		if got.Addr != local[i] || got.Port == 0 {
			t.Fatalf("UDP address does not match the profile: %v", got)
		}
	}
}

// Exercise the real UAPI parser with in-memory channel doubles. Neither
// the OS network stack nor a system interface is involved in this check.
func checkWGDevice(t *testing.T, config string) {
	t.Helper()
	virtual := tuntest.NewChannelTUN().TUN()
	<-virtual.Events()
	dev := device.NewDevice(virtual, bindtest.NewChannelBinds()[0], device.NewLogger(device.LogLevelSilent, ""))
	defer dev.Close()
	if err := dev.IpcSet(config + "endpoint=192.0.2.1:51820\n"); err != nil {
		t.Fatal("upstream rejected generated UAPI")
	}
	stored, err := dev.IpcGet()
	if err != nil || !strings.Contains(stored, "\nallowed_ip=0.0.0.0/0\n") || strings.Contains(stored, "listen_port=") {
		t.Fatal("unexpected device configuration")
	}
}

func checkPeer(t *testing.T, o wgOptions, extra string) bool {
	t.Helper()
	settings, err := json.Marshal(o)
	if err != nil {
		t.Fatal("synthetic peer failed to serialize")
	}
	left, _, _ := strings.Cut(sample, `"outbounds":`)
	_, right, _ := strings.Cut(sample, `"route":`)
	text := left + `"dns":{"servers":[{"type":"local","tag":"system"}],"final":"system"},"outbounds":[{"type":"wireguard","tag":"profile",` + extra + string(settings[1:]) + `],"route":` + right
	return execute([]string{"check"}, strings.NewReader(text))
}

func TestWireGuardOffline(t *testing.T) {
	for _, extra := range []map[string]string{
		nil,
		{"jc": "5", "jmin": "30", "jmax": "80", "s1": "17", "s2": "32", "h1": "100", "h2": "101", "h3": "102", "h4": "103"},
		{"i1": "<b 0x0011><r 2><rc 4><rd 8><t>"},
		{"h1": "10-20", "h2": "21-22", "s3": "9", "s4": "7", "i5": "<r 1>"},
	} {
		o := syntheticPeer()
		o.Amnezia = extra
		if !checkPeer(t, o, "") {
			t.Fatal("valid synthetic profile failed")
		}
		config, _, err := o.prepare()
		if err != nil || !strings.Contains(config, "\nallowed_ip=0.0.0.0/0\n") || strings.Contains(config, "endpoint=") ||
			!strings.Contains(config, "\npreshared_key=") || !strings.Contains(config, "\npersistent_keepalive_interval=25\n") {
			t.Fatal("wrong in-memory UAPI configuration")
		}
		checkWGDevice(t, config)
	}
	o := syntheticPeer()
	o.Server = "peer.example.test"
	o.DomainResolver = &option.DomainResolveOptions{Server: "system"}
	if !checkPeer(t, o, "") {
		t.Fatal("resolver could not be configured offline")
	}
	for _, extra := range []string{`"system":true,`, `"listen_port":54321,`, `"detour":"direct",`} {
		if checkPeer(t, o, extra) {
			t.Fatal("accepted unsupported option")
		}
	}
}

func TestWireGuardRejectsInvalidSettings(t *testing.T) {
	for _, bad := range []map[string]string{
		{"i1": "<r 1>\nlisten_port=5"}, {"i1": "<r -3>"}, {"i1": "<r 1499><rd 2>"}, {"i2": "<t>trailing"},
		{"h1": "1-4"}, {"h1": "5-7", "h3": "7-9"}, {"h4": "-3"}, {"h3": "5-2"},
		{"s4": "1501"}, {"jmin": "101", "jmax": "90"}, {"jc": "65535", "jmax": "1"}, {"unknown": "2"},
		{"rekeytimeout": "0-1"}, {"rekeyaftertime": "65536"}, {"randomtrailers": "yes"},
		{"persistentkeepalive": "10-25"}, {"contentpaddingaddition": "0-1501"},
		{"headerprotectionkey": syntheticPeer().PreSharedKey, "s1": "12", "s2": "12", "s3": "12", "s4": "11"},
		{"relay_path": "other"}, {"settings": "{}"},
	} {
		o := syntheticPeer()
		o.Amnezia = bad
		if checkPeer(t, o, "") {
			t.Fatal("accepted unsafe UAPI option")
		}
	}
	for _, change := range []func(*wgOptions){
		func(o *wgOptions) { o.PrivateKey = "bad" },
		func(o *wgOptions) { o.PeerPublicKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		func(o *wgOptions) { o.PreSharedKey = "bad" },
		func(o *wgOptions) { o.AllowedIPs = nil },
		func(o *wgOptions) { o.LocalAddress = nil },
		func(o *wgOptions) { o.MTU = 0 },
		func(o *wgOptions) { o.ServerPort = 0 },
		func(o *wgOptions) { o.Server = "127.0.0.1" },
	} {
		o := syntheticPeer()
		change(&o)
		if checkPeer(t, o, "") {
			t.Fatal("accepted invalid peer")
		}
	}
}

func TestAmnezia31Profile(t *testing.T) {
	o := syntheticPeer()
	o.KeepAlive = 0
	o.Amnezia = map[string]string{
		"s1": "12", "s2": "13", "s3": "14", "s4": "15", "h1": "100-300",
		"headerprotectionkey": o.PreSharedKey, "contentpaddingaddition": "0-15",
		"rekeyaftertime": "90-100", "rejectaftertime": "0", "rekeytimeout": "0-0",
		"keepalivetimeout": "9", "maxhandshakeattempts": "6-8",
		"disablecookies": "off", "randomtrailers": "on", "persistentkeepalive": "15-25",
	}
	if !checkPeer(t, o, "") {
		t.Fatal("valid AWG 3.1 profile failed")
	}
	config, _, err := o.prepare()
	if err != nil {
		t.Fatal("could not prepare AWG 3.1 settings")
	}
	checkWGDevice(t, config)
	global, peer, ok := strings.Cut(config, "\npublic_key=")
	if !ok || !strings.Contains(peer, "\npersistent_keepalive_interval=15-25\n") || strings.Contains(global, "persistent_keepalive") ||
		strings.Contains(global, "reject_after_time") || strings.Contains(global, "rekey_timeout") {
		t.Fatal("wrong UAPI section or disabled timer")
	}
	for _, setting := range []string{"header_protection_key=" + strings.Repeat("03", 32), "random_trailers=true", "disable_cookies=false", "max_handshake_attempts=6-8", "rekey_after_time=90-100", "content_padding_addition=0-15"} {
		if !strings.Contains(global, setting) {
			t.Fatal("missing AWG 3.1 setting")
		}
	}
}

func TestWireGuardRoutingBoundary(t *testing.T) {
	ctx := context.Background()
	o := syntheticPeer()
	o.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	output, err := newWireGuard(ctx, nil, nil, "profile", o)
	if err != nil {
		t.Fatal("valid configuration failed")
	}
	w := output.(*wireGuard)
	if w.dev != nil || w.stack != nil || len(w.dns) != 0 {
		t.Fatal("device created during check or DNS outside AllowedIPs")
	}
	for _, host := range []string{"example.test", "198.51.100.10", "10.77.0.2", "127.0.0.1", "2001:db8::1"} {
		if _, err := w.targets(ctx, nil, M.ParseSocksaddrHostPort(host, 80)); err != errNoWGRoute {
			t.Fatal("unexpected fallback")
		}
	}
	dest := M.ParseSocksaddrHostPort("203.0.113.1", 443)
	if ips, err := w.targets(ctx, nil, dest); err != nil || len(ips) != 1 || ips[0] != dest.Addr {
		t.Fatal("allowed address declined")
	}
	packets := wgPackets{tunnel: w}
	for _, addr := range []string{"203.0.113.2:53", "192.0.2.9:80"} {
		if _, err := packets.WriteTo(nil, M.ParseSocksaddr(addr)); err != errNoWGRoute {
			t.Fatal("UDP route changed")
		}
	}
	w.Close()
	if _, err := w.DialContext(ctx, "tcp", dest); err != net.ErrClosed {
		t.Fatal("closed device restarted")
	}
}
