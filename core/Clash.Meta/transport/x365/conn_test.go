package x365

import (
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/metacubex/sing/common/metadata"
)

func TestX365Wire(t *testing.T) {
	for _, udp := range []bool{false, true} {
		name := "tcp"
		if udp {
			name = "udp"
		}
		t.Run(name, func(t *testing.T) {
			base, remote := net.Pipe()
			defer base.Close()
			defer remote.Close()
			_ = base.SetDeadline(time.Now().Add(3 * time.Second))
			_ = remote.SetDeadline(time.Now().Add(3 * time.Second))
			c := NewClient("01234567-89ab-4cde-8123-456789abcdef")
			var conn net.Conn
			var err error
			want, _ := hex.DecodeString("5833363501010123456789ab4cde8123456789abcdef01bb01c0000204")
			if udp {
				conn, err = c.PacketConn(base, M.ParseSocksaddr("fixture.invalid:53"))
				want, _ = hex.DecodeString("5833363501020123456789ab4cde8123456789abcdef0035020f666978747572652e696e76616c6964")
				want = append(want, 0, 4)
			} else {
				conn, err = c.StreamConn(base, M.ParseSocksaddr("192.0.2.4:443"))
			}
			if err != nil {
				t.Fatal(err)
			}
			want = append(want, []byte("ping")...)
			w := make(chan error, 1)
			go func() { _, err := conn.Write([]byte("ping")); w <- err }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(remote, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("request=%x want=%x err=%v", got, want, err)
			}
			if err := <-w; err != nil {
				t.Fatal(err)
			}
			go func() {
				response := []byte("X365\xff") // the fifth response byte is opaque
				if udp {
					response = append(response, 0, 4)
				}
				response = append(response, []byte("pong")...)
				for i := range response {
					if _, err := remote.Write(response[i : i+1]); err != nil {
						return
					}
				}
			}()
			if _, err := io.ReadFull(conn, got[:4]); err != nil || string(got[:4]) != "pong" {
				t.Fatalf("response=%q err=%v", got[:4], err)
			}
		})
	}
}

func TestX365ReadFirstRejectsInvalidMagic(t *testing.T) {
	base, remote := net.Pipe()
	defer base.Close()
	defer remote.Close()
	_ = base.SetDeadline(time.Now().Add(3 * time.Second))
	_ = remote.SetDeadline(time.Now().Add(3 * time.Second))
	c, err := NewClient("fixture").StreamConn(base, M.ParseSocksaddr("192.0.2.4:443"))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var request [29]byte
		_, err := io.ReadFull(remote, request[:])
		if err == nil {
			_, err = remote.Write([]byte("BAD!\x00"))
		}
		done <- err
	}()
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil || err.Error() != "x365: invalid response magic" {
		t.Fatalf("read err=%v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
