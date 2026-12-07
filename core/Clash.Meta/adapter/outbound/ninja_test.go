package outbound

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	C "github.com/metacubex/mihomo/constant"
)

func TestNinjaOptions(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	mapping := map[string]any{
		"name": "fixture", "type": "ninja", "server": "relay.example.test", "port": 443,
		"network": "TCP", "tls": true, "servername": "front.example.test", "client-fingerprint": "Golang",
		"alpn": []string{"h2"}, "udp": true, "method": "aes-128-gcm", "password": "synthetic", "node_password": "synthetic",
		"pass": true, "pass-opts": map[string]any{"password": "synthetic", "padding_mode": "min", "padding_min": 8, "padding_random_max": 32},
		"ws-opts": "ignored because network is TCP",
	}
	decode := func() NinjaOption {
		t.Helper()
		var option NinjaOption
		if err := decoder.Decode(mapping, &option); err != nil {
			t.Fatal(err)
		}
		return option
	}
	n, err := NewNinja(decode())
	if err != nil {
		t.Fatal(err)
	}
	if n.Type() != C.Ninja || n.SupportUDP() || n.SupportUOT() || n.wsPath != "" || n.fingerprint != "none" || n.tlsConfig.ServerName != "front.example.test" || strings.Join(n.tlsConfig.NextProtos, ",") != "http/1.1" {
		t.Fatal("TCP-only Ninja fixture semantics did not survive decoding")
	}
	mapping["network"] = "Ws"
	mapping["tls"] = false
	mapping["ws-opts"] = map[string]any{"path": "/ws?ed=7", "headers": map[string]any{"hOsT": "override.example.test", "Unused": "ignored"}}
	mapping["pass"] = false
	mapping["pass-opts"] = "ignored because Pass is disabled"
	n, err = NewNinja(decode())
	if err != nil {
		t.Fatal(err)
	}
	if n.wsPath != "/ws?ed=7" || n.wsHost != "override.example.test" || n.tlsConfig != nil {
		t.Fatalf("wrong plain WS settings: host=%q path=%q", n.wsHost, n.wsPath)
	}
	mapping["ws-opts"] = nil
	n, err = NewNinja(decode())
	if err != nil || n.wsPath != "/" || n.wsHost != "front.example.test" {
		t.Fatalf("WS defaults: %v", err)
	}
	mapping["pass"] = true
	if _, err = NewNinja(decode()); err == nil {
		t.Fatal("accepted invalid enabled Pass block")
	}
	mapping["pass"] = false
	mapping["port"] = 65537
	if _, err = NewNinja(decode()); err == nil {
		t.Fatal("accepted wrapping port")
	}
}

func TestNinjaTLSHello(t *testing.T) {
	const host = "front.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, profile := range []string{"golang", "chrome", "firefox", "safari", "edge", "random"} {
		t.Run(profile, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			server, portText, _ := net.SplitHostPort(ln.Addr().String())
			port, _ := strconv.Atoi(portText)
			proxy, err := NewNinja(NinjaOption{Server: server, Port: port, ServerName: host, TLS: true,
				Method: "aes-128-gcm", Password: "test-main", NodePassword: "test-node", ClientFingerprint: profile})
			if err != nil {
				t.Fatal(err)
			}
			proxy.tlsConfig.RootCAs = roots
			hello := make(chan string, 1)
			cfg := &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
				NextProtos:   []string{"h2", "http/1.1"},
				GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
					hello <- h.ServerName + ":" + strings.Join(h.SupportedProtos, ",")
					return nil, nil
				},
			}
			peerDone := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					peerDone <- err
					return
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
				peer := tls.Server(raw, cfg)
				var prefix [16]byte
				_, err = io.ReadFull(peer, prefix[:])
				if err == nil && peer.ConnectionState().NegotiatedProtocol != "http/1.1" {
					err = fmt.Errorf("unexpected negotiated protocol: %q", peer.ConnectionState().NegotiatedProtocol)
				}
				peerDone <- err
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := proxy.DialContext(ctx, &C.Metadata{Host: "dst.example.test", DstPort: 443})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := <-hello; got != host+":http/1.1" {
				t.Fatalf("unexpected SNI/ALPN: %s", got)
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err = io.WriteString(conn, "TLS upload"); err != nil {
				t.Fatal(err)
			}
			if err := <-peerDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}
