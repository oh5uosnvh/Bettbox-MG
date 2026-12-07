package adapter

import (
	"regexp"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
)

var flatXHTTPUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:(?:#|%23)x365)?$`)

// normalizeFlatXHTTP distinguishes old backups that stored the VLESS transport
// in type from Blackstone's native type. Only the flat REALITY schema is moved.
func normalizeFlatXHTTP(mapping map[string]any) map[string]any {
	kind, _ := mapping["type"].(string)
	security, _ := mapping["security"].(string)
	if !strings.EqualFold(kind, "xhttp") || !strings.EqualFold(security, "reality") {
		return mapping
	}
	uuid, _ := mapping["uuid"].(string)
	pbk, _ := mapping["pbk"].(string)
	if !flatXHTTPUUID.MatchString(uuid) || strings.TrimSpace(pbk) == "" {
		return mapping
	}
	for key := range mapping {
		// Check presence, even for empty fields, using the decoder's spelling rules.
		switch strings.ToLower(structure.DefaultKeyReplacer.Replace(key)) {
		case "auth", "password", "sess", "fake-net", "fake-net-tcp", "gateway", "gateway-server", "gateway-port",
			"cipher", "padding-len", "udp-over-tcp", "udp-over-tcp-version":
			return mapping
		}
	}

	// Only top-level entries are changed; existing nested options are read-only.
	result := make(map[string]any, len(mapping))
	for key, value := range mapping {
		result[key] = value
	}
	result["type"] = "vless"
	result["network"] = "xhttp"
	result["tls"] = true
	if result["udp"] == nil {
		result["udp"] = true
	}
	if len(uuid) > 36 {
		// Use the existing VLESS marker dispatch for both literal and escaped forms.
		result["uuid"] = uuid[:36] + "#x365"
	}
	delete(result, "security")
	delete(result, "pbk")

	reality := map[string]any{"public-key": pbk}
	if sid, ok := result["sid"]; ok {
		reality["short-id"] = sid
		delete(result, "sid")
	}
	if result["reality-opts"] == nil {
		result["reality-opts"] = reality
	}

	xhttp := make(map[string]any, 3)
	for _, key := range [...]string{"path", "host", "mode"} {
		if value, ok := result[key]; ok {
			xhttp[key] = value
			delete(result, key)
		}
	}
	if result["xhttp-opts"] == nil {
		result["xhttp-opts"] = xhttp
	}
	for _, alias := range [...][2]string{{"sni", "servername"}, {"fp", "client-fingerprint"}, {"packetEncoding", "packet-encoding"}} {
		if value, ok := result[alias[0]]; ok {
			if value != "" && result[alias[1]] == nil {
				result[alias[1]] = value
			}
			delete(result, alias[0])
		}
	}
	return result
}
