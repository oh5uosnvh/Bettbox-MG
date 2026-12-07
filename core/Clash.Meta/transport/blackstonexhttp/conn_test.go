package blackstonexhttp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
)

const sessionFixture = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243"

type shortConn struct{ net.Conn }

func (c shortConn) Write(p []byte) (int, error) {
	if len(p) > 3 {
		p = p[:3]
	}
	return c.Conn.Write(p)
}

func TestBlackstoneWire(t *testing.T) {
	c, err := NewClient("fixture-key:0101", sessionFixture, "aabb")
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(4 * time.Second))
	_ = b.SetDeadline(time.Now().Add(4 * time.Second))
	conn, err := c.StreamConn(shortConn{a}, M.ParseSocksaddr("192.0.2.4:443"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("first"))
		if err == nil {
			_, err = conn.Write([]byte("second"))
		}
		done <- err
	}()
	wantSession, _ := hex.DecodeString(sessionFixture)
	wantMarker, _ := hex.DecodeString("3b54e4e478730ebb51392e224899afa5")
	wantKey, _ := hex.DecodeString("f9c639ae9781ea930eafcc42425c0e9d")
	head := make([]byte, 68+60+16+1+2+1+16)
	if _, err := io.ReadFull(b, head); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(head[:68], wantSession) || !bytes.Equal(head[128:144], wantMarker) || !bytes.Equal(head[144:148], []byte{2, 0xaa, 0xbb, 16}) {
		t.Fatalf("invalid request prefix: %x", head)
	}
	plain := []byte("\x01\xc0\x00\x02\x04\x01\xbbfirstsecond")
	got := make([]byte, len(plain))
	if _, err := io.ReadFull(b, got); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(wantKey)
	cipher.NewCTR(block, head[148:164]).XORKeyStream(got, got)
	if !bytes.Equal(got, plain) {
		t.Fatalf("request clear=%x want=%x", got, plain)
	}
	iv := bytes.Repeat([]byte{0x3f}, 16)
	encrypted := []byte("response-data")
	cipher.NewCTR(block, iv).XORKeyStream(encrypted, encrypted)
	reply := append([]byte("random-prefix"), wantMarker...)
	reply = append(reply, 1, 7, 16)
	reply = append(reply, iv...)
	reply = append(reply, encrypted...)
	go func() {
		for len(reply) > 0 {
			n := 3
			if n > len(reply) {
				n = len(reply)
			}
			if _, err := b.Write(reply[:n]); err != nil {
				return
			}
			reply = reply[n:]
		}
	}()
	for _, want := range []string{"response-", "data"} {
		p := make([]byte, len(want))
		if _, err := io.ReadFull(conn, p); err != nil || string(p) != want {
			t.Fatalf("read=%q err=%v", p, err)
		}
	}
}

func TestBlackstoneResponseMarkerBound(t *testing.T) {
	c, err := NewClient(":0101", sessionFixture, "")
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(4 * time.Second))
	_ = b.SetDeadline(time.Now().Add(4 * time.Second))
	conn, err := c.StreamConn(a, M.ParseSocksaddr("192.0.2.4:443"))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		request := make([]byte, 68+60+16+1+1+1+16+7)
		if _, err := io.ReadFull(b, request); err == nil {
			_, _ = b.Write(bytes.Repeat([]byte{0}, 65536+16))
		}
	}()
	var p [1]byte
	if _, err := conn.Read(p[:]); err == nil || !strings.Contains(err.Error(), "marker missing") {
		t.Fatalf("err=%v", err)
	}
}

func TestBlackstoneRejectInvalidCredentials(t *testing.T) {
	for _, tc := range [][3]string{{"fixture-key:02aa", sessionFixture, "ff"}, {"fixture-key:00", sessionFixture, ""}, {"fixture-key", sessionFixture, ""}, {"fixture-key:0101", "ffff", ""}, {"fixture-key:0101", sessionFixture, strings.Repeat("12", 256)}} {
		if _, err := NewClient(tc[0], tc[1], tc[2]); err == nil {
			t.Fatal("accepted invalid credentials")
		}
	}
}
