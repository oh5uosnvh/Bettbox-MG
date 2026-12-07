// Package blackstonexhttp implements Blackstone's bare TCP protocol (not HTTP).
package blackstonexhttp

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	M "github.com/metacubex/sing/common/metadata"
)

const (
	sessionSize      = 68
	randomPrefixSize = 60
	ivSize           = aes.BlockSize
	maxMarkerOffset  = 64 * 1024
	maxWrite         = 16 * 1024
	defaultKeyID     = "11cb12c8cf84e0568896a7f6bd61ab53"
	markerLabel      = "do not hack this protocol please"
)

type Client struct {
	key, marker [16]byte
	session     [sessionSize]byte
	token       []byte
}

func NewClient(password, sessionHex, authHex string) (*Client, error) {
	keyID, key2, _ := strings.Cut(password, ":")
	if keyID == "" {
		keyID = defaultKeyID
	}
	var token []byte
	if key2 != "" {
		raw, err := hex.DecodeString(strings.TrimSpace(key2))
		if err != nil {
			return nil, errors.New("xhttp: invalid key2 hex")
		}
		if len(raw) < 2 || int(raw[0]) != len(raw)-1 {
			return nil, errors.New("xhttp: invalid key2 length")
		}
		token = raw[1:]
	}
	if authHex = strings.TrimSpace(authHex); authHex != "" {
		var err error
		token, err = hex.DecodeString(authHex)
		if err != nil {
			return nil, errors.New("xhttp: invalid auth hex")
		}
	}
	if len(token) < 1 || len(token) > 255 {
		return nil, errors.New("xhttp: auth must contain 1 to 255 bytes")
	}
	session, err := hex.DecodeString(strings.TrimSpace(sessionHex))
	if err != nil || len(session) != sessionSize {
		return nil, fmt.Errorf("xhttp: session must contain %d bytes of hex", sessionSize)
	}
	client := &Client{key: md5.Sum([]byte(keyID)), marker: md5.Sum([]byte(keyID + markerLabel)), token: token}
	copy(client.session[:], session)
	return client, nil
}

func (c *Client) StreamConn(base net.Conn, destination M.Socksaddr) (net.Conn, error) {
	var addr bytes.Buffer
	if err := M.SocksaddrSerializer.WriteAddrPort(&addr, destination); err != nil {
		return nil, err
	}
	return &Conn{Conn: base, client: c, destination: addr.Bytes(), reader: bufio.NewReader(base)}, nil
}

type Conn struct {
	net.Conn
	client              *Client
	destination         []byte
	reader              *bufio.Reader
	started             atomic.Bool
	writeMu, readMu     sync.Mutex
	encrypt, decrypt    cipher.Stream
	writeErr, headerErr error
}

// The wrapper stays in the read/write path after handshake: CTR state is
// carried across subsequent payloads in both directions.
func (c *Conn) NeedHandshake() bool { return !c.started.Load() }

func (c *Conn) ctr(iv []byte) cipher.Stream {
	block, _ := aes.NewCipher(c.client.key[:]) // fixed-length AES-128 key
	return cipher.NewCTR(block, iv)
}

func writeFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// stageFirstWrite is called under writeMu. The first encrypted bytes are the
// SOCKS destination followed by the caller's payload, in the same CTR stream.
func (c *Conn) stageFirstWrite(payload []byte) error {
	var rnd [randomPrefixSize + ivSize]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	iv := rnd[randomPrefixSize:]
	wire := make([]byte, 0, sessionSize+len(rnd)+len(c.client.marker)+2+len(c.client.token)+len(c.destination)+len(payload))
	wire = append(wire, c.client.session[:]...)
	wire = append(wire, rnd[:randomPrefixSize]...)
	wire = append(wire, c.client.marker[:]...)
	wire = append(wire, byte(len(c.client.token)))
	wire = append(wire, c.client.token...)
	wire = append(wire, ivSize)
	wire = append(wire, iv...)
	start := len(wire)
	wire = append(wire, c.destination...)
	wire = append(wire, payload...)
	c.encrypt = c.ctr(iv)
	c.encrypt.XORKeyStream(wire[start:], wire[start:])
	if err := writeFull(c.Conn, wire); err != nil {
		return err
	}
	c.destination = nil
	c.started.Store(true)
	return nil
}

func (c *Conn) Write(payload []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	n := 0
	if !c.started.Load() {
		n = len(payload)
		if n > maxWrite {
			n = maxWrite
		}
		c.writeErr = c.stageFirstWrite(payload[:n])
		if c.writeErr != nil {
			return 0, c.writeErr
		}
	}
	if n < len(payload) {
		scratchSize := len(payload) - n
		if scratchSize > maxWrite {
			scratchSize = maxWrite
		}
		scratch := make([]byte, scratchSize)
		for n < len(payload) {
			part := len(payload) - n
			if part > len(scratch) {
				part = len(scratch)
			}
			c.encrypt.XORKeyStream(scratch[:part], payload[n:n+part])
			c.writeErr = writeFull(c.Conn, scratch[:part])
			if c.writeErr != nil {
				return n, c.writeErr
			}
			n += part
		}
	}
	return n, nil
}

func (c *Conn) readHeader() error {
	for i := 0; i <= maxMarkerOffset; i++ {
		next, err := c.reader.Peek(len(c.client.marker))
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if bytes.Equal(next, c.client.marker[:]) {
			_, _ = c.reader.Discard(len(c.client.marker))
			tokenLength, err := c.reader.ReadByte()
			if err != nil {
				return err
			}
			if _, err = c.reader.Discard(int(tokenLength)); err != nil {
				return err
			}
			ivLength, err := c.reader.ReadByte()
			if err != nil {
				return err
			}
			if ivLength != ivSize {
				return fmt.Errorf("xhttp: unexpected response IV length %d", ivLength)
			}
			var iv [ivSize]byte
			if _, err = io.ReadFull(c.reader, iv[:]); err != nil {
				return err
			}
			c.decrypt = c.ctr(iv[:])
			return nil
		}
		_, _ = c.reader.Discard(1)
	}
	return errors.New("xhttp: response marker missing within 64 KiB")
}

func (c *Conn) startOnRead() error {
	if c.started.Load() {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil || c.started.Load() {
		return c.writeErr
	}
	c.writeErr = c.stageFirstWrite(nil)
	return c.writeErr
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.headerErr != nil {
		return 0, c.headerErr
	}
	if c.decrypt == nil {
		c.headerErr = c.startOnRead()
		if c.headerErr == nil {
			c.headerErr = c.readHeader()
		}
		if c.headerErr != nil {
			return 0, c.headerErr
		}
	}
	n, err := c.reader.Read(p)
	c.decrypt.XORKeyStream(p[:n], p[:n])
	return n, err
}
