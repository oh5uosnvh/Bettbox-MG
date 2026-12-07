package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/x365"
	M "github.com/metacubex/sing/common/metadata"
)

// X365 shares Bettbox's VLESS carrier settings but uses a distinct handshake.
type X365Option VlessOption
type X365 struct{ *Vless }

const x365Suffix = "#x365"
const x365UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

func HasX365Suffix(id string) bool { return strings.HasSuffix(strings.ToLower(id), x365Suffix) }

func prepareX365XHTTPHeaders(input map[string]string) map[string]string {
	out := make(map[string]string, len(input)+1)
	explicit := false
	for k, v := range input {
		out[k] = v
		explicit = explicit || strings.EqualFold(k, "User-Agent")
	}
	if !explicit {
		out["User-Agent"] = x365UserAgent
	}
	return out
}

func NewX365(option X365Option) (*X365, error) {
	if HasX365Suffix(option.UUID) {
		option.UUID = option.UUID[:len(option.UUID)-len(x365Suffix)]
	}
	if option.UUID == "" {
		return nil, errors.New("x365: missing UUID")
	}
	switch option.Network {
	case "", "tcp", "ws", "http", "h2", "grpc":
	case "httpupgrade":
		option.Network = "ws"
		option.WSOpts.V2rayHttpUpgrade = true
	case "xhttp":
		option.XHTTPOpts.Headers = prepareX365XHTTPHeaders(option.XHTTPOpts.Headers)
		if ds := option.XHTTPOpts.DownloadSettings; ds != nil && ds.Headers != nil {
			settings := *ds
			headers := prepareX365XHTTPHeaders(*ds.Headers)
			settings.Headers = &headers
			option.XHTTPOpts.DownloadSettings = &settings
		}
	default:
		return nil, fmt.Errorf("x365: unsupported network %q", option.Network)
	}
	// X365 owns its inner framing; VLESS flow/encryption and UDP encodings do not apply.
	option.Flow, option.Encryption, option.PacketEncoding = "", "", ""
	option.XUDP, option.PacketAddr = false, false
	carrier, err := newVless(VlessOption(option), x365.NewClient(option.UUID))
	if err != nil {
		return nil, err
	}
	return &X365{Vless: carrier}, nil
}

func (v *Vless) listenX365Packet(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if !v.SupportUDP() {
		return nil, C.ErrNotSupport
	}
	// Populate the tunnel's address mapping, but keep the original hostname
	// in the X365 request, as the fixed-target gateway expects.
	if err = v.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}
	var base net.Conn
	// X365 UDP uses TCP/TLS for WS, HTTP and H2 configurations.
	switch v.option.Network {
	case "grpc", "xhttp":
		base, err = v.dialContext(ctx)
	default:
		base, err = v.dialer.DialContext(ctx, "tcp", v.addr)
	}
	if err != nil {
		return nil, err
	}
	defer func() { safeConnClose(base, err) }()
	carrier := base
	if v.option.Network != "grpc" && v.option.Network != "xhttp" {
		carrier, err = v.streamTLSConn(ctx, carrier, false)
		if err != nil {
			return nil, err
		}
	}
	destination := M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort)
	conn, err := v.x365Client.PacketConn(carrier, destination)
	if err != nil {
		return nil, err
	}
	return NewPacketConn(N.NewThreadSafePacketConn(conn), v), nil
}
