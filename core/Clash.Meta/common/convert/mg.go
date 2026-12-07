package convert

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// mgEnvelope carries Clash-specific options that do not have a standard URI
// representation. Only the protocol families with a defined envelope use it.
func mgEnvelope(u *url.URL, scheme string, values []string) map[string]any {
	switch scheme {
	case "xhttp", "x365", "ninja", "trojan", "vless":
	default:
		return nil
	}
	if len(values) != 1 || len(values[0]) > 256*1024 {
		return nil
	}
	var node map[string]any
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		raw, err := enc.DecodeString(values[0])
		if err == nil {
			if json.Unmarshal(raw, &node) != nil {
				return nil
			}
			break
		}
	}
	if node["type"] != scheme {
		return nil
	}
	if scheme == "trojan" && node["mpw"] == nil && node["npw"] == nil {
		return nil
	}
	if scheme == "vless" {
		uuid, _ := node["uuid"].(string)
		if node["network"] != "xhttp" || !strings.HasSuffix(strings.ToLower(uuid), "#x365") {
			return nil
		}
	}
	if u.Fragment != "" {
		node["name"] = u.Fragment
	}
	return node
}

func blackstoneURI(u *url.URL) map[string]any {
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || u.Hostname() == "" || u.User != nil || u.Path != "" && u.Path != "/" {
		return nil
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	node := map[string]any{"name": u.Fragment, "type": "xhttp", "server": u.Hostname(), "port": int(port)}
	hey := strings.EqualFold(u.Scheme, "heysocks")
	if hey {
		node["gateway"] = net.JoinHostPort(u.Hostname(), u.Port())
	}
	fakeNet := map[string]any{}
	xhttp := map[string]any{}
	seen := map[string]bool{}
	for key, vals := range params {
		if len(vals) != 1 {
			return nil
		}
		if hey {
			key = strings.ReplaceAll(key, "_", "-")
			switch key {
			case "sni":
				key = "servername"
			case "client-fingerprint":
				key = "fp"
			case "gateway":
				return nil
			}
		}
		if seen[key] {
			return nil
		}
		seen[key] = true
		val := vals[0]
		switch key {
		case "gateway", "cipher", "password", "sess", "auth", "padding-len", "uuid", "servername", "udp-over-tcp-version":
			node[key] = val
		case "fp":
			node["client-fingerprint"] = val
		case "fake-net-tcp", "fake-net-udp":
			fakeNet[strings.TrimPrefix(key, "fake-net-")] = val
		case "host", "path", "mode":
			xhttp[key] = val
		case "tls", "udp", "udp-over-tcp":
			switch strings.ToLower(val) {
			case "true", "1":
				node[key] = true
			case "false", "0":
				node[key] = false
			default:
				return nil
			}
		default:
			return nil
		}
	}
	if len(fakeNet) > 0 {
		node["fake-net"] = fakeNet
	}
	if len(xhttp) > 0 {
		node["xhttp-opts"] = xhttp
	}
	if hey && !seen["udp"] && seen["udp-over-tcp"] {
		node["udp"] = node["udp-over-tcp"]
	}
	return node
}

// Rewrite the legacy unescaped VLESS UUID fragment only when it is the
// credential, leaving an ordinary URI's fragment alone.
func escapeX365Credential(line, body string) string {
	const uuidLength = 36
	const marker = "#x365"
	end := uuidLength + len(marker)
	if len(body) > end && body[end] == '@' && strings.EqualFold(body[uuidLength:end], marker) {
		at := len(line) - len(body) + uuidLength
		return line[:at] + "%23" + line[at+1:]
	}
	return line
}

func applyMGTrojanQuery(node map[string]any, query url.Values) bool {
	for _, key := range []string{"mpw", "npw", "smux"} {
		vals, ok := query[key]
		if !ok {
			continue
		}
		if len(vals) != 1 {
			return false
		}
		if key == "smux" {
			var smux map[string]any
			if json.Unmarshal([]byte(vals[0]), &smux) != nil || smux == nil {
				return false
			}
			node[key] = smux
		} else {
			node[key] = vals[0]
		}
	}
	return true
}
