package config_test

import (
	"os"
	"testing"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	_ "github.com/metacubex/mihomo/hub/executor" // Supplies the config linkname hook.
)

func TestMGProfile(t *testing.T) {
	data, err := os.ReadFile("testdata/mg_profile.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]C.AdapterType{
		"MG-X365": C.Vless, "MG-Blackstone-Session": C.Blackstone,
		"MG-Blackstone-FakeNet": C.Blackstone, "MG-ViewTurbo": C.Shadowsocks,
		"MG-Shanlian": C.AnyTLS, "MG-Fastup": C.Trojan, "MG-Ninja": C.Ninja,
		"Stock-SS": C.Shadowsocks, "Stock-AnyTLS": C.AnyTLS,
		"Stock-Trojan": C.Trojan, "Stock-VLESS-XHTTP": C.Vless,
		"Fixture-Select": C.Selector,
	}
	for name, kind := range want {
		p := cfg.Proxies[name]
		if p == nil {
			t.Errorf("missing proxy %s", name)
			continue
		}
		if p.Type() != kind {
			t.Errorf("proxy %s has type %v, want %v", name, p.Type(), kind)
		}
	}
	if p := cfg.Proxies["MG-Ninja"]; p != nil && p.SupportUDP() {
		t.Error("Ninja advertised UDP")
	}
}
