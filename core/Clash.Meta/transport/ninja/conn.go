// Package ninja implements the client side of the MG Ninja TCP stream.
package ninja

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tagSize            = 16
	maxBody            = 65535
	chunkHeaderSize    = 4
	requestHeaderSize  = 12
	responseHeaderSize = 1 + tokenSize + 8 + 4
	passPrefixSize     = tokenSize + 1
	maxFirstPayload    = maxBody - 64
	maxChunkPayload    = 0x3fff
)

func invalid(s string) error { return errors.New("ninja: " + s) }

// PassOptions configure the optional outer record layer.
type PassOptions struct {
	Method, Password, PaddingMode string
	PaddingMin, PaddingRandomMax  int64
}

// Client holds immutable key material shared by connections.
type Client struct {
	core coreKeys
	pass *passKeys
	pad  padding
}

func NewClient(methodName, password, nodePassword string, pass *PassOptions) (*Client, error) {
	if password == "" {
		return nil, invalid("requires nonempty password")
	}
	if nodePassword == "" {
		return nil, invalid("requires nonempty node-password")
	}
	m, err := parseMethod(methodName)
	if err != nil {
		return nil, err
	}
	c := &Client{core: newCoreKeys(m, password, nodePassword)}
	if pass == nil {
		return c, nil
	}
	if pass.Password == "" {
		return nil, invalid("requires nonempty pass-opts.password")
	}
	if pass.Method != "" {
		m, err = parseMethod(pass.Method)
		if err != nil {
			return nil, err
		}
	}
	c.pass, err = newPassKeys(m, pass.Password)
	if err != nil {
		return nil, err
	}
	c.pad = padding{mode: pass.PaddingMode, max: 128}
	if pass.PaddingMin > 0 {
		c.pad.min = uint64(pass.PaddingMin)
	}
	if pass.PaddingRandomMax > 0 {
		c.pad.max = uint64(pass.PaddingRandomMax)
	}
	return c, nil
}

type padding struct {
	mode     string
	min, max uint64
}

func (p padding) amount(room int) (int, error) {
	var n uint64
	if p.mode != "random" {
		n = p.min
	}
	if n >= uint64(room) {
		return room, nil
	}
	if p.mode != "min" && p.max != 0 {
		x, err := rand.Int(rand.Reader, new(big.Int).SetUint64(p.max+1))
		if err != nil {
			return 0, err
		}
		n += x.Uint64()
	}
	if n > uint64(room) {
		return room, nil
	}
	return int(n), nil
}

// Conn is a lazy Ninja stream. Its first write coalesces the destination and
// payload. A read before any write sends a destination-only request.
type Conn struct {
	net.Conn
	reader            *recordReader
	writer            requestWriter
	rmu, wmu, firstMu sync.Mutex
	started           atomic.Bool
	werr              error // protected by wmu
	firstErr          error // protected by firstMu
	writeClosed       bool  // protected by firstMu
}

// Stream wraps conn using a SOCKS-encoded destination. The caller transfers
// ownership of conn to the returned stream.
func (c *Client) Stream(conn net.Conn, destination []byte) *Conn {
	var source io.Reader = conn
	if c.pass != nil {
		source = &recordReader{source: conn, pass: c.pass}
	}
	return &Conn{
		Conn:   conn,
		reader: &recordReader{source: source, core: &c.core},
		writer: requestWriter{client: c, destination: append([]byte(nil), destination...)},
	}
}

func (c *Conn) NeedHandshake() bool { return !c.started.Load() }

func writeFull(w io.Writer, b []byte) error {
	for len(b) != 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func (c *Conn) frame(p []byte) (int, error) {
	b, take, err := c.writer.encode(p)
	if err == nil {
		err = writeFull(c.Conn, b)
	}
	if err != nil {
		return 0, err
	}
	return take, nil
}

func (c *Conn) first(p []byte) (int, error) {
	c.firstMu.Lock()
	defer c.firstMu.Unlock()
	if c.started.Load() {
		return 0, nil
	}
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}
	if c.firstErr != nil {
		return 0, c.firstErr
	}
	n, err := c.frame(p)
	if err != nil {
		c.firstErr = err
		return 0, err
	}
	c.started.Store(true)
	return n, nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !c.started.Load() {
		if _, err := c.first(nil); err != nil {
			return 0, err
		}
	}
	c.rmu.Lock()
	defer c.rmu.Unlock()
	return c.reader.Read(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.werr != nil {
		return 0, c.werr
	}
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}
	n, err := c.first(p)
	for n < len(p) && err == nil {
		var written int
		written, err = c.frame(p[n:])
		n += written
	}
	if err != nil {
		// A partial ciphertext write cannot safely be retried with plaintext.
		c.werr = err
	}
	return n, err
}

func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.firstMu.Lock()
	defer c.firstMu.Unlock()
	if c.writeClosed {
		return nil
	}
	c.writeClosed = true
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return c.Conn.Close()
}

type requestWriter struct {
	client      *Client
	destination []byte
	core        *session
	pass        *passSession
	buf         []byte
}

func (w *requestWriter) encode(p []byte) ([]byte, int, error) {
	first := w.core == nil
	wireOverhead := chunkHeaderSize + 2*tagSize
	payloadLimit := maxChunkPayload
	coreBodyOverhead := 0
	if first {
		coreBodyOverhead = len(w.destination) + 2
		wireOverhead = w.client.core.method.keySize + tokenSize + requestHeaderSize + 2*tagSize + coreBodyOverhead
		payloadLimit = maxFirstPayload
	}
	corePad, err := (padding{min: 64, max: 256}).amount(maxBody)
	if err != nil {
		return nil, 0, err
	}
	capacity := maxBody - coreBodyOverhead - corePad
	withPass := w.client.pass != nil
	firstPass := withPass && w.pass == nil
	passPrefix := 0
	if withPass {
		if firstPass {
			passPrefix = passPrefixSize
		}
		capacity = maxBody - passPrefix - wireOverhead - corePad
	}
	if capacity <= 0 {
		return nil, 0, invalid("request overhead exceeds capacity")
	}
	n := len(p)
	if n > capacity {
		n = capacity
	}
	if n > payloadLimit {
		n = payloadLimit
	}
	p = p[:n]
	b := w.buf[:0]
	var passBody, passPad int
	if withPass {
		content := passPrefix + wireOverhead + corePad + n
		passPad, err = w.client.pad.amount(maxBody - content)
		if err != nil {
			return nil, 0, err
		}
		if firstPass {
			var salt [passSaltSize]byte
			if _, err = rand.Read(salt[:]); err != nil {
				return nil, 0, err
			}
			w.pass, err = w.client.pass.session(salt)
			if err != nil {
				return nil, 0, err
			}
			b = append(b, salt[:]...)
		}
		head := len(b)
		b = appendHeader(b, content, passPad)
		w.pass.maskHeader(b[head:])
		b, err = w.pass.seal(b, head)
		if err != nil {
			return nil, 0, err
		}
		passBody = len(b)
		if firstPass {
			b = append(b, w.client.pass.token[:]...)
			b = append(b, 1)
		}
	}
	b, err = w.coreRecord(b, p, corePad)
	if err == nil && withPass {
		b, err = addPadding(b, passPad)
		if err == nil {
			b, err = w.pass.seal(b, passBody)
		}
	}
	if err != nil {
		return nil, 0, err
	}
	w.buf = b
	return b, n, nil
}

func (w *requestWriter) coreRecord(b, p []byte, pad int) ([]byte, error) {
	first := w.core == nil
	if first {
		var saltBuf [32]byte
		salt := saltBuf[:w.client.core.method.keySize]
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		var err error
		w.core, err = w.client.core.session(salt)
		if err != nil {
			return nil, err
		}
		token, err := w.client.core.token(salt)
		if err != nil {
			return nil, err
		}
		b = append(b, salt...)
		b = append(b, token[:]...)
	}
	head := len(b)
	if first {
		b = append(b, 0, 1)
		// The request timestamp is unsigned milliseconds since Unix epoch.
		ms := time.Now().UnixMilli()
		if ms < 0 {
			ms = 0
		}
		b = binary.BigEndian.AppendUint64(b, uint64(ms))
		b = binary.BigEndian.AppendUint16(b, uint16(len(w.destination)+2+len(p)+pad))
	} else {
		b = appendHeader(b, len(p)+pad, pad)
	}
	b, err := w.core.seal(b, head)
	if err != nil {
		return nil, err
	}
	body := len(b)
	if first {
		b = append(b, w.destination...)
		b = binary.BigEndian.AppendUint16(b, uint16(pad))
		b, err = addPadding(b, pad)
		b = append(b, p...)
	} else {
		b = append(b, p...)
		b, err = addPadding(b, pad)
	}
	if err != nil {
		return nil, err
	}
	return w.core.seal(b, body)
}

func appendHeader(b []byte, n, pad int) []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, uint16(n)), uint16(pad))
}

func addPadding(b []byte, pad int) ([]byte, error) {
	start := len(b)
	b = append(b, make([]byte, pad)...)
	_, err := rand.Read(b[start:])
	return b, err
}
