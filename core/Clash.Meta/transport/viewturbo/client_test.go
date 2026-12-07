package viewturbo

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMarker(t *testing.T) {
	for _, password := range []string{"token#ViewTurbo", "token#VT"} {
		got, ok, err := Token("aes-128-gcm", password)
		if got != "token" || !ok || err != nil {
			t.Fatalf("Token: (%q,%v,%v)", got, ok, err)
		}
	}
	for _, cipher := range []string{"none", "2022-blake3-aes-128-gcm", "aes-256-cfb"} {
		if _, ok, err := Token(cipher, "token#vt"); ok || err != nil {
			t.Fatalf("unexpected marker for %s", cipher)
		}
	}
	if _, _, err := Token("aes-128-gcm", "#vt"); err == nil {
		t.Fatal("empty outer token accepted")
	}
}

func TestWire(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	report := make(chan string, 1)
	go func() {
		r := bufio.NewReader(server)
		prefix, err := r.ReadString('\n')
		if err != nil || len(prefix) < 22 || len(prefix) > 62 || strings.Trim(prefix[:len(prefix)-2], letters) != "" {
			report <- "bad request prefix"
			return
		}
		end, err := r.ReadString('\n')
		if err != nil || end != "\r\n" {
			report <- "bad request terminator"
			return
		}
		auth := make([]byte, len("a:")+27)
		if _, err = io.ReadFull(r, auth); err != nil || auth[0] != 'a' || auth[1] != ^byte(':') || strings.Trim(string(auth[2:]), letters) != "" {
			report <- "bad auth packet"
			return
		}
		first := make([]byte, 4)
		if _, err = io.ReadFull(r, first); err != nil || !bytes.Equal(first, []byte{^byte(1), 2, 3, 4}) {
			report <- "bad first salt or later write"
			return
		}
		if _, err = server.Write([]byte("HTTP/1.1 200 OK\r\n\r\n\x01\x02")); err != nil {
			report <- err.Error()
			return
		}
		report <- ""
	}()
	c, err := Open(client, "a")
	if err != nil {
		t.Fatal(err)
	}
	first := []byte{1, 2}
	if _, err = c.Write(first); err != nil || first[0] != 1 {
		t.Fatalf("first write or caller buffer: %v", err)
	}
	if _, err = c.Write([]byte{3, 4}); err != nil {
		t.Fatal(err)
	}
	dest := make([]byte, 2)
	if _, err = io.ReadFull(c, dest); err != nil || !bytes.Equal(dest, []byte{1, 2}) {
		t.Fatalf("response salt %x, err %v", dest, err)
	}
	if msg := <-report; msg != "" {
		t.Fatal(msg)
	}
}

func TestResponseHeaderLimit(t *testing.T) {
	for _, size := range []int{headerLimit, headerLimit + 1} {
		client, server := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(time.Second))
		_ = server.SetDeadline(time.Now().Add(time.Second))
		go func() { _, _ = io.WriteString(server, strings.Repeat("x", size-4)+terminator+"s"); _ = server.Close() }()
		c := &conn{Conn: client, r: bufio.NewReader(client)}
		b := make([]byte, 1)
		_, err := io.ReadFull(c, b)
		_ = client.Close()
		if size == headerLimit && (err != nil || b[0] != 's') {
			t.Fatalf("limit should accept exact boundary: %v", err)
		}
		if size > headerLimit && (err == nil || !strings.Contains(err.Error(), "exceeds")) {
			t.Fatalf("limit should reject overlong header: %v", err)
		}
	}
}
