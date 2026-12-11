package mcp

import (
	"net"
	"testing"
)

func TestBlockedIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "0.0.0.0", "::", "0.1.2.3", "10.0.0.5", "172.16.0.1", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "198.18.0.1", "240.0.0.1", "255.255.255.255", "fd00::1", "fe80::1",
		"::ffff:127.0.0.1", "64:ff9b::7f00:1", "224.0.0.1"}
	for _, s := range blocked {
		if !blockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if blockedIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}
