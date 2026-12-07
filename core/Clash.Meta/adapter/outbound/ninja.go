package outbound

import (
	"context"
	"net"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/ca"
	tlsC "github.com/metacubex/mihomo/component/tls"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/transport/ninja"
	"github.com/metacubex/tls"
)

type NinjaOption struct {
	BasicOption
	Name              string `proxy:"name"`
	Server            string `proxy:"server"`
	Port              int    `proxy:"port"`
	Method            string `proxy:"method"`
	Password          string `proxy:"password"`
	NodePassword      string `proxy:"node-password"`
	Network           string `proxy:"network,omitempty"`
	TLS               bool   `proxy:"tls,omitempty"`
	ServerName        string `proxy:"servername,omitempty"`
	SkipCertVerify    bool   `proxy:"skip-cert-verify,omitempty"`
	ClientFingerprint string `proxy:"client-fingerprint,omitempty"`
	Pass              bool   `proxy:"pass,omitempty"`

	// Delay decoding nested blocks until their feature is enabled. Inactive
	// blocks are ignored even if they contain values of the wrong type.
	RawWSOpts   any             `proxy:"ws-opts,omitempty"`
	RawPassOpts any             `proxy:"pass-opts,omitempty"`
	WSOpts      NinjaWSOption   `proxy:"-"`
	PassOpts    NinjaPassOption `proxy:"-"`
}

type NinjaWSOption struct {
	Path    string            `proxy:"path,omitempty"`
	Headers map[string]string `proxy:"headers,omitempty"`
}

type NinjaPassOption struct {
	Method           string `proxy:"method,omitempty"`
	Password         string `proxy:"password,omitempty"`
	PaddingMode      string `proxy:"padding-mode,omitempty"`
	PaddingMin       int64  `proxy:"padding-min,omitempty"`
	PaddingRandomMax int64  `proxy:"padding-random-max,omitempty"`
}

type Ninja struct {
	*Base
	client      *ninja.Client
	tlsConfig   *tls.Config
	fingerprint string
	wsPath      string
	wsHost      string
	dialerProxy string
}

func decodeNinjaBlock(raw any, dst any, name string) error {
	if raw == nil {
		return nil
	}
	mapping, ok := raw.(map[string]any)
	if !ok {
		return &net.AddrError{Err: "ninja: " + name + " must be a mapping"}
	}
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	return decoder.Decode(mapping, dst)
}

func NewNinja(option NinjaOption) (*Ninja, error) {
	if option.Server == "" || option.Port <= 0 || option.Port > 65535 {
		return nil, &net.AddrError{Err: "ninja requires a server and nonzero port"}
	}
	var pass *ninja.PassOptions
	if option.Pass {
		if err := decodeNinjaBlock(option.RawPassOpts, &option.PassOpts, "pass-opts"); err != nil {
			return nil, err
		}
		pass = &ninja.PassOptions{
			Method: option.PassOpts.Method, Password: option.PassOpts.Password,
			PaddingMode: option.PassOpts.PaddingMode, PaddingMin: option.PassOpts.PaddingMin,
			PaddingRandomMax: option.PassOpts.PaddingRandomMax,
		}
	}
	client, err := ninja.NewClient(option.Method, option.Password, option.NodePassword, pass)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(option.Server, strconv.Itoa(int(option.Port)))
	n := &Ninja{
		Base: NewBase(BaseOption{
			Name: option.Name, Addr: addr, Type: C.Ninja, ProviderName: option.ProviderName,
			TFO: option.TFO, MPTCP: option.MPTCP, Interface: option.Interface,
			RoutingMark: option.RoutingMark, Prefer: option.IPVersion,
		}),
		client: client, dialerProxy: option.DialerProxy,
	}
	n.dialer = option.NewDialer(n.DialOptions())
	host := option.ServerName
	if host == "" {
		host = option.Server
	}
	if option.TLS {
		n.fingerprint = ninjaTLSFingerprint(option.ClientFingerprint)
		n.tlsConfig, err = ca.GetTLSConfig(ca.Option{TLSConfig: &tls.Config{
			ServerName: host, InsecureSkipVerify: option.SkipCertVerify,
			NextProtos: []string{"http/1.1"},
		}})
		if err != nil {
			return nil, err
		}
	}
	if strings.EqualFold(option.Network, "ws") {
		if err := decodeNinjaBlock(option.RawWSOpts, &option.WSOpts, "ws-opts"); err != nil {
			return nil, err
		}
		n.wsPath, n.wsHost = option.WSOpts.Path, host
		if n.wsPath == "" {
			n.wsPath = "/"
		}
		// Use a stable key order if the map contains multiple spellings of Host.
		var chosen string
		for k, v := range option.WSOpts.Headers {
			if strings.EqualFold(k, "Host") && v != "" && (chosen == "" || k < chosen) {
				chosen, n.wsHost = k, v
			}
		}
	}
	return n, nil
}

func ninjaTLSFingerprint(profile string) string {
	switch s := strings.ToLower(profile); s {
	case "golang":
		return "none"
	case "random", "firefox", "safari", "edge":
		return s
	default:
		return "chrome"
	}
}

func (n *Ninja) handshakeTLS(ctx context.Context, conn net.Conn) (net.Conn, error) {
	if fp, ok := tlsC.GetFingerprint(n.fingerprint); ok {
		c := tlsC.UClient(conn, tlsC.UConfig(n.tlsConfig), fp)
		if err := tlsC.BuildWebsocketHandshakeState(c); err != nil {
			return nil, err
		}
		return c, c.HandshakeContext(ctx)
	}
	c := tls.Client(conn, n.tlsConfig)
	return c, c.HandshakeContext(ctx)
}

func (n *Ninja) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata == nil || (metadata.Host == "" && !metadata.DstIP.IsValid()) || len(metadata.Host) > 255 {
		return nil, &net.AddrError{Err: "ninja: invalid destination"}
	}
	destination := serializesSocksAddr(metadata)
	raw, err := n.dialer.DialContext(ctx, "tcp", n.addr)
	if err != nil {
		return nil, err
	}
	var conn net.Conn = raw
	if n.tlsConfig != nil || n.wsPath != "" {
		ctx, cancel := context.WithTimeout(ctx, C.DefaultTLSTimeout)
		defer cancel()
		if n.tlsConfig != nil {
			conn, err = n.handshakeTLS(ctx, conn)
		}
		if err == nil && n.wsPath != "" {
			conn, err = ninja.WebSocket(ctx, conn, n.wsPath, n.wsHost)
		}
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	return NewConn(n.client.Stream(conn, destination), n), nil
}

func (n *Ninja) ProxyInfo() C.ProxyInfo {
	info := n.Base.ProxyInfo()
	info.DialerProxy = n.dialerProxy
	return info
}

var _ ProxyAdapter = (*Ninja)(nil)
