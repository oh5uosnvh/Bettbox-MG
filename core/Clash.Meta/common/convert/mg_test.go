package convert

import (
	"encoding/base64"
	"testing"
)

func TestMGShareLinks(t *testing.T) {
	envelope := base64.RawURLEncoding.EncodeToString([]byte(`{"type":"ninja","name":"embedded","server":"relay.invalid","port":443,"network":"tcp"}`))
	ssAuth := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:sample#vt"))
	links := "vless://01234567-89ab-4cde-8123-456789abcdef#X365@fixture.invalid:443?type=xhttp#X365\n" +
		"xhttp://fixture.invalid:443?gateway=relay.invalid%3A443&cipher=aes-128-ctr&auth=c%2523#Blackstone\n" +
		"ninja://relay.invalid:443?_clash_opts=" + envelope + "#Ninja\n" +
		"trojan://auth%23FastUP@fixture.invalid:443?mpw=sample&smux=%7B%22enabled%22%3Afalse%7D#Fastup\n" +
		"ss://" + ssAuth + "@fixture.invalid:443#ViewTurbo\n" +
		"anytls://auth%23SL@fixture.invalid:443#Shanlian"
	nodes, err := ConvertsV2Ray([]byte(links))
	if err != nil || len(nodes) != 6 {
		t.Fatalf("got %d protocols, err %v", len(nodes), err)
	}
	for i, w := range []struct{ kind, key, value string }{
		{"vless", "uuid", "01234567-89ab-4cde-8123-456789abcdef#X365"},
		{"xhttp", "auth", "c%23"}, {"ninja", "name", "Ninja"},
		{"trojan", "mpw", "sample"}, {"ss", "password", "sample#vt"}, {"anytls", "password", "auth#SL"},
	} {
		if n := nodes[i]; n["type"] != w.kind || n[w.key] != w.value {
			t.Errorf("node %d did not preserve %s", i, w.key)
		}
	}
	smux, ok := nodes[3]["smux"].(map[string]any)
	if !ok || smux["enabled"] != false {
		t.Error("Fastup smux override lost")
	}
}
