package anytls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/transport/vmess"
	M "github.com/metacubex/sing/common/metadata"
)

const shanlianFixture = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

type shanlianTestDialer struct{ net.Dialer }

func (d *shanlianTestDialer) DialContext(ctx context.Context, network string, addr M.Socksaddr) (net.Conn, error) {
	return d.Dialer.DialContext(ctx, network, addr.String())
}
func (d *shanlianTestDialer) ListenPacket(ctx context.Context, addr M.Socksaddr) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", addr.String())
}

func TestShanlianWire(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	cert, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, password string
		shanlian       bool
	}{
		{"shanlian", shanlianFixture + "#SL", true}, {"plain hex", shanlianFixture, false}, {"malformed", shanlianFixture[:62] + "zz#SL", false}, {"lowercase marker", shanlianFixture + "#sl", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			client := NewClient(ctx, ClientConfig{Password: tc.password, ClientMetadata: "fixture-client", DisableReuse: true, Server: M.ParseSocksaddr(l.Addr().String()), Dialer: &shanlianTestDialer{}, TLSConfig: &vmess.TLSConfig{Host: "fixture.invalid", SkipCertVerify: true}})
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				c, e := client.CreateProxy(ctx, M.ParseSocksaddr("192.0.2.4:443"))
				done <- e
				if c != nil {
					c.Close()
				}
			}()
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			var head [34]byte
			if _, err := io.ReadFull(c, head[:]); err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256([]byte(tc.password))
			want := digest[:]
			name := "fixture-client"
			if tc.shanlian {
				want, _ = hex.DecodeString(shanlianFixture)
				name = shanlianClientName
			}
			if !bytes.Equal(head[:32], want) {
				t.Fatalf("unexpected first 32 bytes %x", head[:32])
			}
			if _, err := io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(head[32:]))); err != nil {
				t.Fatal(err)
			}
			var frame [7]byte
			var settings string
			var destination []byte
			for len(destination) == 0 {
				if _, err := io.ReadFull(c, frame[:]); err != nil {
					t.Fatal(err)
				}
				p := make([]byte, binary.BigEndian.Uint16(frame[5:]))
				if _, err := io.ReadFull(c, p); err != nil {
					t.Fatal(err)
				}
				if frame[0] == 4 {
					settings = string(p)
				}
				if frame[0] == 2 {
					destination = p
				}
			}
			if !strings.Contains("\n"+settings+"\n", "\nclient="+name+"\n") || !strings.Contains("\n"+settings+"\n", "\nv=2\n") {
				t.Fatalf("unexpected settings %q", settings)
			}
			if !bytes.Equal(destination, []byte{1, 192, 0, 2, 4, 1, 187}) {
				t.Fatalf("unexpected destination %x", destination)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
