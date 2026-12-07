package adapter

import (
	"reflect"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

const flatXHTTPFixtureUUID = "01234567-89ab-4cde-8123-456789abcdef"

func flatXHTTPFixture() map[string]any {
	return map[string]any{
		"name": "fixture", "type": "xhttp", "server": "server.invalid", "port": 443,
		"uuid": flatXHTTPFixtureUUID, "security": "reality",
		"pbk": "CQ" + strings.Repeat("A", 41), "sid": "0123abcd",
		"sni": "tls.invalid", "fp": "chrome", "packetEncoding": "xudp",
		"path": "/fixture", "host": "http.invalid", "mode": "stream-one",
		"encryption": "none", "flow": "",
	}
}

func TestNormalizeFlatXHTTP(t *testing.T) {
	input := flatXHTTPFixture()
	want := map[string]any{
		"name": "fixture", "type": "vless", "server": "server.invalid", "port": 443,
		"uuid": flatXHTTPFixtureUUID, "network": "xhttp", "tls": true, "udp": true,
		"reality-opts": map[string]any{"public-key": input["pbk"], "short-id": "0123abcd"},
		"xhttp-opts":   map[string]any{"path": "/fixture", "host": "http.invalid", "mode": "stream-one"},
		"servername":   "tls.invalid", "client-fingerprint": "chrome", "packet-encoding": "xudp",
		"encryption": "none", "flow": "",
	}
	if got := normalizeFlatXHTTP(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("normalization = %#v; want %#v", got, want)
	}
	if !reflect.DeepEqual(input, flatXHTTPFixture()) {
		t.Fatal("normalization mutated the input")
	}
}

func TestNormalizeFlatXHTTPKeepsCanonicalOptions(t *testing.T) {
	input := flatXHTTPFixture()
	input["udp"] = false
	input["servername"] = "canonical.invalid"
	input["client-fingerprint"] = "firefox"
	input["packet-encoding"] = "packetaddr"
	input["reality-opts"] = map[string]any{"short-id": "ffeedd"}
	input["xhttp-opts"] = map[string]any{"path": "/canonical"}
	got := normalizeFlatXHTTP(input)
	for _, key := range []string{"udp", "servername", "client-fingerprint", "packet-encoding", "reality-opts", "xhttp-opts"} {
		if !reflect.DeepEqual(got[key], input[key]) {
			t.Errorf("canonical option %s was replaced", key)
		}
	}
}

func TestNormalizeFlatXHTTPLeavesOtherSchemasAlone(t *testing.T) {
	for _, tc := range []struct {
		key   string
		value any
	}{
		{"type", "vless"}, {"security", "tls"}, {"uuid", "invalid"}, {"pbk", " "},
		{"auth", nil}, {"password", ""}, {"sess", ""}, {"fake-net", nil},
		{"fake-net-tcp", ""}, {"gateway", ""}, {"gateway-server", ""}, {"gateway-port", 0},
		{"Fake_Net_TCP", ""}, {"GATEWAY_PORT", 0},
		{"cipher", "aes-128-ctr"}, {"padding-len", ""}, {"udp-over-tcp", false}, {"udp-over-tcp-version", 0},
	} {
		t.Run(tc.key, func(t *testing.T) {
			input, want := flatXHTTPFixture(), flatXHTTPFixture()
			input[tc.key], want[tc.key] = tc.value, tc.value
			if got := normalizeFlatXHTTP(input); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(input, want) {
				t.Fatal("non-legacy schema was changed")
			}
		})
	}
}

func TestParseProxyFlatXHTTP(t *testing.T) {
	for _, tc := range []struct {
		name, suffix string
		wantXUDP     bool
	}{
		{"unmarked VLESS", "", true},
		{"literal X365 marker", "#X365", false},
		{"escaped X365 marker", "%23x365", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := flatXHTTPFixture()
			input["uuid"] = flatXHTTPFixtureUUID + tc.suffix
			proxy, err := ParseProxy(input, WithProviderName("fixture-provider"))
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			// X365 reports the carrier's VLESS type but does not use VLESS XUDP.
			if info := proxy.ProxyInfo(); proxy.Type() != C.Vless || !proxy.SupportUDP() || info.XUDP != tc.wantXUDP || info.ProviderName != "fixture-provider" {
				t.Fatalf("wrong proxy dispatch: %v, UDP=%v, info=%+v", proxy.Type(), proxy.SupportUDP(), info)
			}
			want := flatXHTTPFixture()
			want["uuid"] = flatXHTTPFixtureUUID + tc.suffix
			if !reflect.DeepEqual(input, want) {
				t.Fatal("ParseProxy mutated the input")
			}
		})
	}
}

func TestParseProxyFlatXHTTPBlackstoneWins(t *testing.T) {
	input := flatXHTTPFixture()
	input["uuid"] = flatXHTTPFixtureUUID + "#x365"
	input["auth"] = "01"
	input["sess"] = strings.Repeat("00", 68)
	input["gateway"] = "gateway.invalid:8443"
	proxy, err := ParseProxy(input)
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if proxy.Type() != C.Blackstone || proxy.Addr() != "gateway.invalid:8443" {
		t.Fatalf("wrong Blackstone dispatch: %v, %s", proxy.Type(), proxy.Addr())
	}
}
