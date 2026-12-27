package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/sing-box/option"
)

// Only the Rust renderer can provide this single-peer dialect. There is no
// interface name, listen port, system route, hook, peer list or raw UAPI.
type wgOptions struct {
	option.ServerOptions
	PrivateKey     string                       `json:"private_key"`
	PeerPublicKey  string                       `json:"peer_public_key"`
	PreSharedKey   string                       `json:"pre_shared_key,omitempty"`
	LocalAddress   []netip.Prefix               `json:"local_address"`
	AllowedIPs     []netip.Prefix               `json:"allowed_ips"`
	MTU            uint16                       `json:"mtu"`
	KeepAlive      uint16                       `json:"persistent_keepalive_interval"`
	DNS            []netip.Addr                 `json:"dns"`
	Amnezia        map[string]string            `json:"amnezia,omitempty"`
	DomainResolver *option.DomainResolveOptions `json:"domain_resolver,omitempty"`
}

var errWGConfig = errors.New("invalid WireGuard profile")

func wgKey(key string) (string, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(key)
	if err != nil || len(key) != 44 || len(b) != 32 || [32]byte(b) == [32]byte{} {
		return "", errWGConfig
	}
	return hex.EncodeToString(b), nil
}

// Header ranges must be disjoint, including implicit WireGuard defaults.
func validWGHeaders(data map[string]string) bool {
	var ranges [4]device.UintRange
	for i := range ranges {
		ranges[i].FromUint32(uint32(i+1), uint32(i+1))
		if value, ok := data["h"+strconv.Itoa(i+1)]; ok {
			if ranges[i].FromString(value) != nil {
				return false
			}
		}
		for _, previous := range ranges[:i] {
			if ranges[i].Overlap(previous) {
				return false
			}
		}
	}
	return true
}

// Bound the *expanded* length before passing a signature to the library.
// Never allow untrusted input to add an extra line to the UAPI operation.
func validWGSignature(value string) bool {
	if len(value) > 4096 || strings.ContainsAny(value, "\r\n\x00") {
		return false
	}
	total := 0
	for value = strings.TrimSpace(value); value != ""; {
		tag, rest, ok := strings.Cut(value, ">")
		if !ok || !strings.HasPrefix(tag, "<") {
			return false
		}
		value = strings.TrimSpace(rest)
		fields := strings.Fields(tag[1:])
		if len(fields) == 1 && fields[0] == "t" {
			total += 4
		} else if len(fields) == 2 {
			switch fields[0] {
			case "b":
				data, err := hex.DecodeString(strings.TrimPrefix(fields[1], "0x"))
				if err != nil || len(data) == 0 {
					return false
				}
				total += len(data)
			case "r", "rd", "rc":
				n, err := strconv.ParseUint(fields[1], 10, 16)
				if err != nil || n == 0 {
					return false
				}
				total += int(n)
			default:
				return false
			}
		} else {
			return false
		}
		if total > 1500 {
			return false
		}
	}
	return total > 0
}

var wireGuardOptions = map[string]string{
	"headerprotectionkey":    "header_protection_key",
	"contentpaddingaddition": "content_padding_addition",
	"rekeyaftertime":         "rekey_after_time",
	"rekeytimeout":           "rekey_timeout",
	"rejectaftertime":        "reject_after_time",
	"keepalivetimeout":       "keepalive_timeout",
	"maxhandshakeattempts":   "max_handshake_attempts",
	"randomtrailers":         "random_trailers",
	"disablecookies":         "disable_cookies",
}

func wgTimer(value string) (device.UintRange, error) {
	var r device.UintRange
	if r.FromString(value) != nil || r.Hi() > 65535 || (r.Lo() == 0 && r.Hi() != 0) {
		return 0, errWGConfig
	}
	return r, nil
}

func wgExtensions(b *strings.Builder, data map[string]string) error {
	if !validWGHeaders(data) {
		return errWGConfig
	}
	var count, minSize, maxSize uint64
	for key, value := range data {
		switch key {
		case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4":
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil || n > 1500 {
				return errWGConfig
			}
			switch key {
			case "jc":
				count = n
			case "jmin":
				minSize = n
			case "jmax":
				maxSize = n
			}
		case "h1", "h2", "h3", "h4":
			// Already parsed and checked above.
		case "i1", "i2", "i3", "i4", "i5":
			if !validWGSignature(value) {
				return errWGConfig
			}
		case "headerprotectionkey":
			hexKey, err := wgKey(value)
			if err != nil {
				return err
			}
			for _, padding := range []string{"s1", "s2", "s3", "s4"} {
				n, err := strconv.ParseUint(data[padding], 10, 16)
				if err != nil || n < device.HeaderCipherNonceSize {
					return errWGConfig
				}
			}
			value = hexKey
		case "randomtrailers", "disablecookies":
			if value != "on" && value != "off" {
				return errWGConfig
			}
			value = strconv.FormatBool(value == "on")
		case "contentpaddingaddition":
			var padding device.UintRange
			if padding.FromString(value) != nil || padding.Hi() > 1500 {
				return errWGConfig
			}
		case "rekeyaftertime", "rekeytimeout", "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts":
			r, err := wgTimer(value)
			if err != nil {
				return err
			}
			if r.IsZero() {
				continue
			}
		case "persistentkeepalive":
			continue // Peer option, validated and emitted after public_key.
		default:
			return errWGConfig
		}
		if name, ok := wireGuardOptions[key]; ok {
			key = name
		}
		fmt.Fprintf(b, "%s=%s\n", key, value)
	}
	if count > 128 || minSize > maxSize || (count > 0 && maxSize == 0) {
		return errWGConfig
	}
	return nil
}

// Validate and build the device configuration in memory during "check".
// Only a resolved numeric UDP endpoint is appended later, at first use.
func (o wgOptions) prepare() (string, []netip.Addr, error) {
	if o.ServerPort == 0 || !o.Build().IsValid() || o.MTU < 576 || o.MTU > 9000 ||
		len(o.AllowedIPs) == 0 || len(o.LocalAddress) == 0 {
		return "", nil, errWGConfig
	}
	private, err := wgKey(o.PrivateKey)
	if err != nil {
		return "", nil, err
	}
	public, err := wgKey(o.PeerPublicKey)
	if err != nil {
		return "", nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", private)
	if err := wgExtensions(&b, o.Amnezia); err != nil {
		return "", nil, err
	}
	fmt.Fprintf(&b, "public_key=%s\n", public)
	if o.PreSharedKey != "" {
		psk, err := wgKey(o.PreSharedKey)
		if err != nil {
			return "", nil, err
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", psk)
	}
	if value, ok := o.Amnezia["persistentkeepalive"]; ok {
		r, err := wgTimer(value)
		if err != nil || o.KeepAlive != 0 || !strings.Contains(value, "-") {
			return "", nil, errWGConfig
		}
		if !r.IsZero() {
			fmt.Fprintf(&b, "persistent_keepalive_interval=%s\n", r.ToString())
		}
	} else if o.KeepAlive != 0 {
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", o.KeepAlive)
	}
	for _, prefix := range o.AllowedIPs {
		if !prefix.IsValid() || prefix.Addr().Is4In6() {
			return "", nil, errWGConfig
		}
		fmt.Fprintf(&b, "allowed_ip=%s\n", prefix.Masked())
	}
	var local []netip.Addr
	for _, prefix := range o.LocalAddress {
		ip := prefix.Addr()
		if !ip.IsGlobalUnicast() || ip.Is4In6() || (ip.Is6() && o.MTU < 1280) || slices.Contains(local, ip) {
			return "", nil, errWGConfig
		}
		local = append(local, ip)
	}
	for _, ip := range o.DNS {
		if !ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "" || slices.Contains(local, ip) {
			return "", nil, errWGConfig
		}
	}
	return b.String(), local, nil
}
