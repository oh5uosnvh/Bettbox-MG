// Package x365 implements the X365 stream handshake and fixed-target datagrams.
package x365

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/gofrs/uuid/v5"
	vmess "github.com/metacubex/sing-vmess"
	M "github.com/metacubex/sing/common/metadata"
)

const (
	magic      = "X365"
	version    = 1
	commandTCP = 1
	commandUDP = 2
	maxPacket  = 65535
)

type Client struct{ key uuid.UUID }

func NewClient(userID string) *Client {
	key, err := uuid.FromString(userID)
	if err != nil {
		key = uuid.NewV5(uuid.Nil, userID)
	}
	return &Client{key: key}
}

func (c *Client) newConn(conn net.Conn, command byte, dst M.Socksaddr) (*Conn, error) {
	var head bytes.Buffer
	head.WriteString(magic)
	head.WriteByte(version)
	head.WriteByte(command)
	head.Write(c.key[:])
	if err := vmess.AddressSerializer.WriteAddrPort(&head, dst); err != nil {
		return nil, err
	}
	return &Conn{Conn: conn, request: head.Bytes()}, nil
}

func (c *Client) StreamConn(conn net.Conn, dst M.Socksaddr) (net.Conn, error) {
	return c.newConn(conn, commandTCP, dst)
}

func (c *Client) PacketConn(conn net.Conn, dst M.Socksaddr) (*PacketConn, error) {
	stream, err := c.newConn(conn, commandUDP, dst)
	if err != nil {
		return nil, err
	}
	var addr net.Addr = dst
	if !dst.IsFqdn() {
		addr = dst.UDPAddr()
	}
	return &PacketConn{Conn: stream, addr: addr}, nil
}

type Conn struct {
	net.Conn
	request  []byte
	sent     atomic.Bool
	writeMu  sync.Mutex
	writeErr error
	readOnce sync.Once
	readErr  error
}

func (c *Conn) NeedHandshake() bool { return !c.sent.Load() }

// firstWrite runs under writeMu, combines the request and first data, and
// never retries an indeterminate partial handshake on a live carrier.
func (c *Conn) firstWrite(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	frame := append(c.request[:len(c.request):len(c.request)], p...)
	c.writeErr = writeFull(c.Conn, frame)
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	c.sent.Store(true)
	c.request = nil
	return len(p), nil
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

func (c *Conn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.sent.Load() {
		return c.firstWrite(p)
	}
	return c.Conn.Write(p)
}

func (c *Conn) startOnRead() error {
	if c.sent.Load() {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.sent.Load() {
		return nil
	}
	_, err := c.firstWrite(nil)
	return err
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.readOnce.Do(func() {
		if c.readErr = c.startOnRead(); c.readErr != nil {
			return
		}
		var head [5]byte
		if _, c.readErr = io.ReadFull(c.Conn, head[:]); c.readErr == nil && string(head[:4]) != magic {
			c.readErr = errors.New("x365: invalid response magic")
		}
	})
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.Conn.Read(p)
}

// PacketConn carries one fixed destination and length-prefixed datagrams.
// A Write with an empty payload is a datagram, not a handshake-only write.
type PacketConn struct {
	*Conn
	addr      net.Addr
	readMu    sync.Mutex
	packetErr error
}

func (c *PacketConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var head [2]byte
	if _, err := io.ReadFull(c.Conn, head[:]); err != nil {
		return 0, err
	}
	size := int(binary.BigEndian.Uint16(head[:]))
	if size > len(p) {
		// Consume the remainder so a subsequent read is on a datagram boundary.
		if _, err := io.CopyN(io.Discard, c.Conn, int64(size)); err != nil {
			return 0, err
		}
		return 0, io.ErrShortBuffer
	}
	return io.ReadFull(c.Conn, p[:size])
}

func (c *PacketConn) Write(p []byte) (int, error) {
	if len(p) > maxPacket {
		return 0, fmt.Errorf("x365: datagram exceeds %d bytes", maxPacket)
	}
	frame := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(frame, uint16(len(p)))
	copy(frame[2:], p)
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.sent.Load() {
		if _, err := c.firstWrite(frame); err != nil {
			return 0, err
		}
	} else {
		if c.packetErr != nil {
			return 0, c.packetErr
		}
		if c.packetErr = writeFull(c.Conn.Conn, frame); c.packetErr != nil {
			return 0, c.packetErr
		}
	}
	return len(p), nil
}

func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Read(p)
	if err != nil {
		return n, nil, err
	}
	return n, c.addr, nil
}

func (c *PacketConn) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Write(p) }
func (c *PacketConn) NeedAdditionalReadDeadline() bool          { return true }
