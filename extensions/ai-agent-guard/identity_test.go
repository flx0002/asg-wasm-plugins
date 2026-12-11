package main

import "testing"

func TestResolveClientIP(t *testing.T) {
	tests := []struct {
		name           string
		peerAddress    string
		xff            string
		xRealIP        string
		trustedProxies []string
		want           string
	}{
		{
			name:        "default no trusted proxies ignores forged XFF",
			peerAddress: "192.168.122.156:39354",
			xff:         "10.77.88.99, 192.168.122.156",
			xRealIP:     "10.77.88.99",
			want:        "192.168.122.156",
		},
		{
			name:        "default no trusted proxies strips peer port",
			peerAddress: "192.168.122.156:39354",
			want:        "192.168.122.156",
		},
		{
			name:           "trusted peer skips proxy hops and takes first untrusted from right",
			peerAddress:    "10.0.0.1:12345",
			xff:            "1.2.3.4, 10.0.0.2, 10.0.0.1",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "1.2.3.4",
		},
		{
			name:           "trusted peer ignores leftmost forged IP behind proxy",
			peerAddress:    "10.0.0.1:12345",
			xff:            "198.51.100.9, 203.0.113.7, 10.0.0.1",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "203.0.113.7",
		},
		{
			name:           "XFF entry with port is treated as untrusted client",
			peerAddress:    "10.0.0.1:12345",
			xff:            "10.0.0.9:8080, 10.0.0.1",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "10.0.0.9",
		},
		{
			name:           "all XFF hops trusted falls back to X-Real-IP",
			peerAddress:    "10.0.0.1:12345",
			xff:            "10.0.0.2, 10.0.0.1",
			xRealIP:        "203.0.113.7",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "203.0.113.7",
		},
		{
			name:           "all XFF hops trusted empty real IP falls back to peer",
			peerAddress:    "10.0.0.1:12345",
			xff:            "10.0.0.2, 10.0.0.1",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "10.0.0.1",
		},
		{
			name:           "X-Real-IP with port is stripped",
			peerAddress:    "10.0.0.1:12345",
			xff:            "10.0.0.1",
			xRealIP:        "203.0.113.7:9999",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "203.0.113.7",
		},
		{
			name:        "empty peer returns empty without trusting XFF",
			peerAddress: "",
			xff:         "10.77.88.99",
			want:        "",
		},
		{
			name:           "malformed XFF hop is skipped",
			peerAddress:    "10.0.0.1:12345",
			xff:            "], 10.0.0.1",
			trustedProxies: []string{"10.0.0.0/24"},
			want:           "10.0.0.1",
		},
		{
			name:        "bare IPv6 peer preserved",
			peerAddress: "2001:db8::1",
			want:        "2001:db8::1",
		},
		{
			name:        "bracketed IPv6 peer with port stripped",
			peerAddress: "[2001:db8::1]:443",
			want:        "2001:db8::1",
		},
		{
			name:           "trusted peer single IP entry",
			peerAddress:    "10.0.0.1:12345",
			xff:            "10.0.0.2",
			trustedProxies: []string{"10.0.0.1"},
			want:           "10.0.0.2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveClientIP(tt.peerAddress, tt.xff, tt.xRealIP, tt.trustedProxies)
			if got != tt.want {
				t.Errorf("resolveClientIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSplitIPPort(t *testing.T) {
	tests := []struct {
		in       string
		wantIP   string
		wantPort bool
	}{
		{"192.168.122.156:39354", "192.168.122.156", true},
		{"192.168.122.156", "192.168.122.156", false},
		{"[2001:db8::1]:443", "2001:db8::1", true},
		{"[2001:db8::1]", "2001:db8::1", false},
		{"2001:db8::1", "2001:db8::1", false},
		{"192.168.122.156:abc", "192.168.122.156:abc", false},
		{"", "", false},
	}
	for _, tt := range tests {
		ip, hasPort := splitIPPort(tt.in)
		if ip != tt.wantIP || hasPort != tt.wantPort {
			t.Errorf("splitIPPort(%q) = (%q, %v), want (%q, %v)", tt.in, ip, hasPort, tt.wantIP, tt.wantPort)
		}
	}
}
