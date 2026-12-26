package main

import (
	"strings"
	"testing"
)

const sample = `{
"log":{"level":"error"},
"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":2316,"set_system_proxy":false}],
"outbounds":[{"type":"trojan","tag":"profile","server":"192.0.2.3","server_port":443,"password":"synthetic","tls":{"enabled":true,"server_name":"example.test"}}],
"route":{"rules":[{"action":"reject"}]}}`

func TestOfflineBoundary(t *testing.T) {
	check := func(body string) bool { return execute([]string{"check"}, strings.NewReader(body)) }
	if !check(sample) {
		t.Fatal("offline check failed")
	}
	for from, to := range map[string]string{
		"127.0.0.1": "0.0.0.0",
		"2316":      "80",
		"false":     "true",
		"mixed":     "tun",
		"trojan":    "direct",
		"profile":   "other",
		`"log":`:    `"experimental":{"monitoring":{}},"log":`,
		`"level":`:  `"output":"unexpected","level":`,
		`"rules":`:  `"auto_detect_interface":true,"rules":`,
	} {
		if check(strings.Replace(sample, from, to, 1)) {
			t.Errorf("accepted replacement of %s", from)
		}
	}
	if execute([]string{"run", "-c", "stdin"}, strings.NewReader(sample)) ||
		check(strings.Repeat(" ", 65536)+sample) {
		t.Fatal("accepted CLI override or unbounded input")
	}
}
