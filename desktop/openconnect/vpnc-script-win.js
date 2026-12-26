// Windows Script Host. OpenConnect runs this hook with the tunnel parameters.
// Only configure the new Wintun adapter, never the default or LAN routes.
// Wintun removes the interface and its active routes when the client exits.
var shell = WScript.CreateObject("WScript.Shell");
var env = shell.Environment("Process");

function requireValue(ok) {
    if (!ok) WScript.Quit(1);
}
function number(value, min, max) {
    requireValue(/^(0|[1-9][0-9]{0,9})$/.test(value) && +value >= min && +value <= max);
    return +value;
}
function ip(value) {
    var parts = value.split(".");
    requireValue(parts.length === 4);
    for (var j = 0; j < 4; ++j) number(parts[j], 0, 255);
    return value;
}
function unicast(value) {
    var first = +ip(value).split(".")[0];
    requireValue(first > 0 && first !== 127 && first < 224);
    return value;
}
function prefix(value, bits) {
    var a = value.split(".");
    return ((+a[0] << 24) | (+a[1] << 16) | (+a[2] << 8) | +a[3]) >>> (32 - bits);
}
function maskBits(mask) {
    var value = prefix(ip(mask), 32);
    for (var bits = 2; bits <= 32; ++bits) {
        if (((-1 << (32 - bits)) >>> 0) === value) return bits;
    }
    WScript.Quit(1);
}
function apply(args) {
    var exe = '"' + env("SystemRoot") + '\\System32\\netsh.exe"';
    requireValue(shell.Run(exe + " interface ipv4 " + args, 0, true) === 0);
}

if (env("reason") !== "connect") WScript.Quit(0);
requireValue(/^[A-Za-z]:\\[^"<>|%&\x00-\x1f]+$/.test(env("SystemRoot")));
var name = env("TUNDEV");
requireValue(/^WirePilot-VPN-[0-9a-f]{16}$/.test(name));
var address = unicast(env("INTERNAL_IP4_ADDRESS"));
var mask = env("INTERNAL_IP4_NETMASK") || "255.255.255.255";
var localBits = maskBits(mask);
var lengthHint = env("INTERNAL_IP4_NETMASKLEN");
requireValue(!lengthHint || number(lengthHint, 2, 32) === localBits);
var mtu = number(env("INTERNAL_IP4_MTU"), 576, 65535);
var dns = env("INTERNAL_IP4_DNS").split(/ +/);
var count = number(env("CISCO_SPLIT_INC"), 1, 128);
var gateway = unicast(env("VPNGATEWAY"));
requireValue(prefix(address, localBits) !== prefix(gateway, localBits));
var routes = [];
var reachable = [];
var i;
requireValue(!env("INTERNAL_IP6_ADDRESS") &&
    !env("INTERNAL_IP6_NETMASK") && !env("CISCO_SPLIT_EXC") &&
    !env("CISCO_IPV6_SPLIT_INC") && !env("CISCO_IPV6_SPLIT_EXC"));
requireValue(dns.length <= 3);
for (i = 0; i < dns.length; ++i) {
    requireValue(unicast(dns[i]) !== address);
    reachable[i] = prefix(dns[i], localBits) === prefix(address, localBits);
}
for (i = 0; i < count; ++i) {
    var field = "CISCO_SPLIT_INC_" + i;
    var target = ip(env(field + "_ADDR"));
    var bits = number(env(field + "_MASKLEN"), 2, 32);
    var routeMask = env(field + "_MASK");
    requireValue(!routeMask || maskBits(routeMask) === bits);
    requireValue(prefix(target, 32) === ((prefix(target, bits) << (32 - bits)) >>> 0));
    requireValue(prefix(target, bits) !== prefix(gateway, bits));
    for (var j = 0; j < dns.length; ++j) {
        if (prefix(dns[j], bits) === prefix(target, bits)) reachable[j] = true;
    }
    routes.push(target + "/" + bits);
}
for (i = 0; i < dns.length; ++i) requireValue(reachable[i]);
apply("set subinterface " + name + " mtu=" + mtu + " store=active");
apply("set address name=" + name + " source=static address=" + address + " mask=" + mask +
    " gateway=none store=active");
for (i = 0; i < routes.length; ++i) {
    apply("add route prefix=" + routes[i] + " interface=" + name + " store=active");
}
// Install DNS last. Readiness in the controller requires the actual DNS route.
for (i = 0; i < dns.length; ++i) {
    apply("add dnsservers name=" + name + " address=" + dns[i] + " validate=no");
}
