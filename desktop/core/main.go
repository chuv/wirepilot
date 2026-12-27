// WirePilot's private, stdin-only entry point for the Hiddify sing-box fork.
// The Rust manager constructs the complete document from typed fields.
// Never pass a subscription or a user-supplied sing-box file to this process.
package main

import (
	"context"
	"io"
	"net/netip"
	"os"
	"os/signal"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/shadowsocks"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tuic"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	"github.com/sagernet/sing/common/json"
)

func engineContext(ctx context.Context) context.Context {
	in := inbound.NewRegistry()
	mixed.RegisterInbound(in)
	out := outbound.NewRegistry()
	vless.RegisterOutbound(out)
	vmess.RegisterOutbound(out)
	trojan.RegisterOutbound(out)
	shadowsocks.RegisterOutbound(out)
	hysteria2.RegisterOutbound(out)
	tuic.RegisterOutbound(out)
	outbound.Register(out, "wireguard", newWireGuard)
	resolvers := dns.NewTransportRegistry()
	local.RegisterTransport(resolvers)
	transport.RegisterHTTPS(resolvers)
	return box.Context(ctx, in, out, endpoint.NewRegistry(), resolvers, service.NewRegistry())
}

func validOptions(o option.Options) bool {
	if len(o.Outbounds) != 1 || o.Outbounds[0].Tag != "profile" || len(o.Inbounds) != 1 ||
		len(o.Endpoints) != 0 || len(o.Services) != 0 || o.Experimental != nil ||
		o.NTP != nil || o.Certificate != nil || o.Custom != nil || o.Log == nil || o.Log.Output != "" ||
		o.Route == nil || len(o.Route.RuleSet) != 0 || o.Route.AutoDetectInterface ||
		o.Route.GeoIP != nil || o.Route.Geosite != nil {
		return false
	}
	in, ok := o.Inbounds[0].Options.(*option.HTTPMixedInboundOptions)
	return ok && !in.SetSystemProxy && in.ListenPort >= 1024 &&
		in.Listen != nil && netip.Addr(*in.Listen) == netip.MustParseAddr("127.0.0.1")
}

func execute(args []string, input io.Reader) bool {
	if len(args) != 1 || (args[0] != "check" && args[0] != "run") {
		return false
	}
	const limit = 64 * 1024
	data, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || len(data) > limit {
		return false
	}
	ctx, cancel := context.WithCancel(engineContext(context.Background()))
	defer cancel()
	var o option.Options
	if json.UnmarshalContext(ctx, data, &o) != nil || !validOptions(o) {
		return false
	}
	o.Log.DisableColor = true
	instance, err := box.New(box.Options{Context: ctx, Options: o})
	if err != nil {
		return false
	}
	// The same registrations and constructors validate the document offline.
	// Only the run path can start services and open the listener.
	if args[0] == "check" {
		instance.Close()
		return true
	}
	if instance.Start() != nil {
		return false
	}
	defer instance.Close()
	done := make(chan os.Signal, 1)
	signal.Notify(done, os.Interrupt)
	defer signal.Stop(done)
	<-done
	return true
}

func main() {
	if !execute(os.Args[1:], os.Stdin) {
		// Parser errors can include credentials. Never print them.
		os.Exit(1)
	}
}
