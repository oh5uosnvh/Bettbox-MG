// Package viewturbo implements the optional ViewTurbo Shadowsocks transport.
package viewturbo

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"strings"
)

const InnerPassword = "password"
const terminator = "\r\n\r\n"
const headerLimit = 8192
const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// Token reports whether the legacy AEAD password enables ViewTurbo.
func Token(cipher, password string) (string, bool, error) {
	switch strings.ToLower(cipher) {
	case "aes-128-gcm", "aes-256-gcm", "aes-128-ccm", "aes-256-ccm", "aes-128-gcm-siv", "aes-256-gcm-siv", "chacha20-ietf-poly1305", "chacha20-poly1305", "xchacha20-ietf-poly1305", "xchacha20-poly1305":
	default:
		return "", false, nil
	}
	for _, marker := range []string{"#viewTurbo", "#vt"} {
		n := len(password) - len(marker)
		if n >= 0 && strings.EqualFold(password[n:], marker) {
			if n == 0 {
				return "", false, fmt.Errorf("ViewTurbo: missing authentication token")
			}
			return password[:n], true, nil
		}
	}
	return "", false, nil
}

func appendLetters(buf []byte, n int) []byte {
	for i := 0; i < n; i++ {
		buf = append(buf, letters[rand.Intn(len(letters))])
	}
	return buf
}

// Open writes the outer authentication before any Shadowsocks record.
func Open(raw net.Conn, token string) (net.Conn, error) {
	prefix := appendLetters(nil, 20+rand.Intn(41))
	prefix = append(prefix, terminator...)
	start := len(prefix)
	request := append(prefix, token...)
	request = append(request, ':')
	request = appendLetters(request, 27)
	request[start+1] = ^request[start+1]
	n, err := raw.Write(request)
	if err != nil {
		return nil, err
	}
	if n != len(request) {
		return nil, io.ErrShortWrite
	}
	return &conn{Conn: raw, r: bufio.NewReader(raw)}, nil
}

type conn struct {
	net.Conn
	r                *bufio.Reader
	scanned, matched int
	firstSent        bool
	readErr          error
}

func (c *conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	for c.matched < len(terminator) {
		if c.scanned == headerLimit {
			c.readErr = fmt.Errorf("ViewTurbo: response header exceeds %d bytes", headerLimit)
			return 0, c.readErr
		}
		b, err := c.r.ReadByte()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
				c.readErr = err
			}
			return 0, err
		}
		c.scanned++
		switch {
		case b == terminator[c.matched]:
			c.matched++
		case b == '\r':
			c.matched = 1
		default:
			c.matched = 0
		}
	}
	return c.r.Read(p)
}

func (c *conn) Write(p []byte) (int, error) {
	if c.firstSent || len(p) == 0 {
		return c.Conn.Write(p)
	}
	// The Shadowsocks layer already derived the subkey using the original salt.
	wire := append([]byte(nil), p...)
	wire[0] = ^wire[0]
	n, err := c.Conn.Write(wire)
	if n > 0 {
		c.firstSent = true
	}
	return n, err
}

func (c *conn) CloseWrite() error {
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return c.Conn.Close()
}
