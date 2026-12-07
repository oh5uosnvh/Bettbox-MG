package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	mux "github.com/metacubex/sing-mux"
	"github.com/metacubex/sing/common/logger"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

type fastupTestDialer struct{ net.Dialer }

func (*fastupTestDialer) ListenPacket(context.Context, string, string, netip.AddrPort) (net.PacketConn, error) {
	return nil, fmt.Errorf("unexpected ListenPacket")
}

type fastupTestHandler struct{ result chan error }

func (h *fastupTestHandler) NewConnection(_ context.Context, c net.Conn, m M.Metadata) error {
	err := fastupEcho(c, m.Destination.String())
	h.result <- err
	return err
}
func (*fastupTestHandler) NewPacketConnection(context.Context, N.PacketConn, M.Metadata) error {
	return fmt.Errorf("unexpected UDP")
}
func fastupEcho(c net.Conn, destination string) error {
	if destination != "fixture.test:443" {
		return fmt.Errorf("unexpected destination: %s", destination)
	}
	var payload [4]byte
	if _, err := io.ReadFull(c, payload[:]); err != nil {
		return err
	}
	if string(payload[:]) != "ping" {
		return fmt.Errorf("unexpected payload %q", payload[:])
	}
	_, err := c.Write([]byte("pong"))
	return err
}

type fastupBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c fastupBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func TestFastUPWire(t *testing.T) {
	// Reuse the Go test server's synthetic certificate; no external endpoint.
	seed := httptest.NewTLSServer(nil)
	config := seed.TLS.Clone()
	seed.Close()
	for _, enableMux := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2mux=%v", enableMux), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			base, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer base.Close()
			_ = base.(*net.TCPListener).SetDeadline(time.Now().Add(8 * time.Second))
			l := tls.NewListener(base, config)
			result := make(chan error, 2)
			go func() {
				report := func() error {
					c, err := l.Accept()
					if err != nil {
						return err
					}
					defer c.Close()
					_ = c.SetDeadline(time.Now().Add(8 * time.Second))
					target := "\x03\x0cfixture.test\x01\xbb"
					if enableMux {
						target = "\x03\x14sp.mux.sing-box.arpa\x01\xbc"
					}
					want := []byte("36e35b7ea2a8172c64bf0fd64828b83b4dedd7e9f092c29176db81f4\r\n\x01" + target + "\r\n")
					p := make([]byte, len(want))
					if _, err := io.ReadFull(c, p); err != nil {
						return err
					}
					if !bytes.Equal(p, want) {
						return fmt.Errorf("unexpected Trojan request %x", p)
					}
					if !enableMux {
						return fastupEcho(c, "fixture.test:443")
					}
					r := bufio.NewReader(c)
					prefix, err := r.Peek(2)
					if err != nil {
						return err
					}
					if !bytes.Equal(prefix, []byte{0, 2}) {
						return fmt.Errorf("unexpected mux prefix %x", prefix)
					}
					service, err := mux.NewService(mux.ServiceOptions{Logger: logger.NOP(), Handler: &fastupTestHandler{result: result}, NewStreamContext: func(ctx context.Context, _ net.Conn) context.Context { return ctx }})
					if err != nil {
						return err
					}
					return service.NewConnection(ctx, fastupBufferedConn{Conn: c, r: r}, M.Metadata{})
				}
				result <- report()
			}()
			addr := base.Addr().(*net.TCPAddr)
			trojan, err := NewTrojan(TrojanOption{BasicOption: BasicOption{DialerForAPI: &fastupTestDialer{}}, Server: "127.0.0.1", Port: addr.Port, SNI: "localhost", SkipCertVerify: true, Password: "fixture-password#FaStUP", Mpw: "fixture-mpw-ü"})
			if err != nil {
				t.Fatal(err)
			}
			var proxy ProxyAdapter = trojan
			if enableMux {
				proxy, err = NewSingMux(SingMuxOption{Enabled: true, Protocol: "h2mux"}, trojan)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer proxy.Close()
			c, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "fixture.test", DstPort: 443})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(7 * time.Second))
			if _, err = c.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var p [4]byte
			if _, err = io.ReadFull(c, p[:]); err != nil || string(p[:]) != "pong" {
				t.Fatalf("read=%q err=%v", p[:], err)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestFastUPMarkerGate(t *testing.T) {
	for _, tc := range []struct{ password, modifier, fingerprint, digest, wantFingerprint string }{
		{"fixture-password#FastUP", "修飾", "firefox", "d0a0327b1e24049f0f2d43c1349228f3906003799f4c29464a435c3b", "firefox"},
		{"fixture-password#fastup", "", "", "", "chrome"},
		{"fixture-password", "修飾", "", "", ""},
	} {
		base, err := NewTrojan(TrojanOption{Server: "127.0.0.1", Port: 443, Password: "fixture-password"})
		if err != nil {
			t.Fatal(err)
		}
		c, err := NewTrojan(TrojanOption{Server: "127.0.0.1", Port: 443, Password: tc.password, Mpw: tc.modifier, ClientFingerprint: tc.fingerprint})
		if err != nil {
			t.Fatal(err)
		}
		want := tc.digest
		if want == "" {
			want = string(base.hexPassword[:])
		}
		if string(c.hexPassword[:]) != want || c.option.ClientFingerprint != tc.wantFingerprint {
			t.Fatal("wrong key or fingerprint")
		}
	}
}
