package db

import (
	"net"
	"testing"
)

func TestValidateAgentScopeCIDR(t *testing.T) {
	cases := []struct {
		cidr string
		want bool // true = allowed
	}{
		{"0.0.0.0/0", false},
		{"10.0.0.0/8", false},
		{"127.0.0.1/32", false},
		{"169.254.169.254/32", false},
		{"::1/128", false},
		{"fe80::/64", false},
		{"2001:db8::/48", false},
		{"203.0.113.0/24", true},
		{"203.0.113.42/32", true},
		{"2001:db8:abcd:1234::/64", true},
	}
	for _, tc := range cases {
		ip, n, err := net.ParseCIDR(tc.cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%s): %v", tc.cidr, err)
		}
		gotErr := validateAgentScopeCIDR(ip, n)
		if tc.want && gotErr != nil {
			t.Fatalf("expected %s allowed, got error: %v", tc.cidr, gotErr)
		}
		if !tc.want && gotErr == nil {
			t.Fatalf("expected %s rejected, got nil", tc.cidr)
		}
	}
}

func TestCanonicalDomainAndIP(t *testing.T) {
	if got := canonicalDomain("EXAMPLE%2eGOV."); got != "example.gov" {
		t.Fatalf("canonicalDomain failed: %q", got)
	}
	if ip := canonicalIP("2130706433"); ip == nil || ip.String() != "127.0.0.1" {
		t.Fatalf("expected decimal IPv4 -> 127.0.0.1, got %v", ip)
	}
	if ip := canonicalIP("0177.0.0.1"); ip == nil || ip.String() != "127.0.0.1" {
		t.Fatalf("expected octal IPv4 -> 127.0.0.1, got %v", ip)
	}
	if ip := canonicalIP("[::1%eth0]"); ip == nil || ip.String() != "::1" {
		t.Fatalf("expected bracketed IPv6 zone -> ::1, got %v", ip)
	}
}
