package outbound

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const blackstoneFixtureSession = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243"

func TestBlackstoneGatewayAndSessionPrecedence(t *testing.T) {
	option := XHTTPOption{Name: "fixture-fallback.invalid-8443", Server: "127.0.0.1", Port: 443, Password: "fixture-key:0101", Sess: blackstoneFixtureSession, FakeNetTCP: "unused", FakeNet: XHTTPFakeNetOption{TCP: "unused"}}
	for _, tc := range []struct {
		name, want string
		modify     func(*XHTTPOption)
	}{
		{"gateway pair", "pair.invalid:6443", func(o *XHTTPOption) { o.GatewayServer = "pair.invalid"; o.GatewayPort = 6443; o.Gateway = "unused" }},
		{"gateway string", "[2001:db8::4]:7443", func(o *XHTTPOption) { o.Gateway = "[2001:db8::4]:7443" }},
		{"name suffix", "fallback.invalid:8443", func(o *XHTTPOption) { o.Sess = ""; o.FakeNetTCP = blackstoneFixtureSession }},
		{"direct", "127.0.0.1:443", func(o *XHTTPOption) {
			o.Name = "fixture"
			o.Sess = ""
			o.FakeNetTCP = ""
			o.FakeNet.TCP = blackstoneFixtureSession
		}},
		{"bad explicit gateway", "", func(o *XHTTPOption) { o.Gateway = "no-port.invalid" }},
		{"incomplete pair", "", func(o *XHTTPOption) { o.GatewayServer = "pair.invalid" }},
		{"bad UDP version", "", func(o *XHTTPOption) { o.UDPOverTCP = true; o.UDPOverTCPVersion = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := option
			tc.modify(&o)
			c, err := NewXHTTP(o)
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted invalid options")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.Type() != C.Blackstone || c.Addr() != tc.want {
				t.Fatalf("type=%s address=%s", c.Type(), c.Addr())
			}
		})
	}
}

func TestBlackstoneUOTWire(t *testing.T) {
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			_ = l.SetDeadline(time.Now().Add(4 * time.Second))
			result := make(chan error, 1)
			go func() { result <- blackstoneUOTPeer(l, version) }()
			c, err := NewXHTTP(XHTTPOption{BasicOption: BasicOption{DialerForAPI: &fastupTestDialer{}}, Server: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, Password: "fixture-key:0101", Sess: blackstoneFixtureSession, UDP: true, UDPOverTCP: true, UDPOverTCPVersion: version, TLS: true, Network: "xhttp"})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			metadata := &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("192.0.2.4"), DstPort: 53}
			pc, err := c.ListenPacketContext(ctx, metadata)
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(4 * time.Second))
			if _, err := pc.WriteTo([]byte("ping"), metadata.UDPAddr()); err != nil {
				t.Fatal(err)
			}
			var p [32]byte
			n, from, err := pc.ReadFrom(p[:])
			peerErr := <-result
			if peerErr != nil {
				t.Fatal(peerErr)
			}
			if err != nil || string(p[:n]) != "pong" || from.String() != metadata.UDPAddr().String() {
				t.Fatalf("read=%q from=%v err=%v", p[:n], from, err)
			}
		})
	}
}

func blackstoneUOTPeer(l *net.TCPListener, version int) error {
	c, err := l.AcceptTCP()
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	prefix := make([]byte, 68+60+16+1+1+1+16)
	if _, err := io.ReadFull(c, prefix); err != nil {
		return err
	}
	sess, _ := hex.DecodeString(blackstoneFixtureSession)
	marker := md5.Sum([]byte("fixture-keydo not hack this protocol please"))
	if !bytes.Equal(prefix[:68], sess) || !bytes.Equal(prefix[128:144], marker[:]) || !bytes.Equal(prefix[144:147], []byte{1, 1, 16}) {
		return fmt.Errorf("invalid Blackstone UoT prefix")
	}
	key := md5.Sum([]byte("fixture-key"))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return err
	}
	rx := &cipher.StreamReader{S: cipher.NewCTR(block, prefix[147:]), R: c}
	target := "sp.udp-over-tcp.arpa"
	if version == 2 {
		target = "sp.v2.udp-over-tcp.arpa"
	}
	want := append([]byte{3, byte(len(target))}, []byte(target)...)
	want = append(want, 0, 0)
	if version == 2 {
		want = append(want, 0, 1, 192, 0, 2, 4, 0, 53)
	}
	want = append(want, 0, 192, 0, 2, 4, 0, 53, 0, 4)
	want = append(want, []byte("ping")...)
	p := make([]byte, len(want))
	if _, err = io.ReadFull(rx, p); err != nil {
		return err
	}
	if !bytes.Equal(p, want) {
		return fmt.Errorf("wrong UoT plaintext: got %x want %x", p, want)
	}
	iv := bytes.Repeat([]byte{0x18}, 16)
	reply := append([]byte("fixture"), marker[:]...)
	reply = append(reply, 0, 16)
	reply = append(reply, iv...)
	clear := []byte{0, 192, 0, 2, 4, 0, 53, 0, 4, 'p', 'o', 'n', 'g'}
	cipher.NewCTR(block, iv).XORKeyStream(clear, clear)
	_, err = c.Write(append(reply, clear...))
	return err
}
