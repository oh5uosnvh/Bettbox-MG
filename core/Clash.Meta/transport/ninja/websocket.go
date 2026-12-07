package ninja

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
const maxUpgradeHead = 16 * 1024

func websocketRequest(path, host, nonce string) (string, error) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "#") || !asciiVisible(path) {
		return "", invalid("invalid WS path")
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is6() && ip.Zone() == "" {
		host = "[" + host + "]"
	}
	if !validAuthority(host) {
		return "", invalid("invalid WS host")
	}
	return "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + nonce + "\r\n\r\n", nil
}

func asciiVisible(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validAuthority(host string) bool {
	if host == "" || !asciiVisible(host) || strings.ContainsAny(host, "/?#@\\") {
		return false
	}
	// Host is an HTTP authority, not the socket address. The port, if any,
	// is supplied verbatim and is never inferred from the server port.
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return false
		}
		ip, err := netip.ParseAddr(host[1:end])
		return err == nil && ip.Is6() && ip.Zone() == "" && validAuthorityPort(host[end+1:])
	}
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort && !validAuthorityPort(":"+port) {
		return false
	}
	if name == "" {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~!$&'()*+,;=", c)) {
			return false
		}
	}
	return true
}

func validAuthorityPort(s string) bool {
	if s == "" {
		return true
	}
	if s[0] != ':' {
		return false
	}
	for _, c := range s[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hasToken(values []string, token string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func websocketUpgrade(r *bufio.Reader, nonce string) error {
	var head []byte
	for {
		line, err := r.ReadSlice('\n')
		if len(head)+len(line) > maxUpgradeHead || err == bufio.ErrBufferFull {
			return invalid("WS upgrade headers too large")
		}
		if err != nil {
			return err
		}
		head = append(head, line...)
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(head)), nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols ||
		!hasToken(resp.Header.Values("Upgrade"), "websocket") || !hasToken(resp.Header.Values("Connection"), "upgrade") {
		return invalid("invalid WS upgrade")
	}
	sum := sha1.Sum([]byte(nonce + wsGUID))
	values := resp.Header.Values("Sec-WebSocket-Accept")
	if len(values) != 1 || values[0] != base64.StdEncoding.EncodeToString(sum[:]) {
		return invalid("invalid WS accept key")
	}
	return nil
}

// WebSocket upgrades an already-open TCP or TLS connection. Ninja sends no
// early data, subprotocol, or arbitrary request headers. On error the caller
// still owns conn and must close it.
func WebSocket(ctx context.Context, conn net.Conn, path, host string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rawNonce [16]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		return nil, err
	}
	nonce := base64.StdEncoding.EncodeToString(rawNonce[:])
	request, err := websocketRequest(path, host, nonce)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		// Interrupt either half of the HTTP exchange. The caller closes the
		// connection on error; sending TLS close_notify here could block.
		_ = conn.SetDeadline(time.Now())
		close(finished)
	})
	r := bufio.NewReaderSize(conn, maxUpgradeHead)
	if err = writeFull(conn, []byte(request)); err == nil {
		err = websocketUpgrade(r, nonce)
	}
	if !stop() {
		<-finished
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	c := &wsConn{Conn: conn, reader: wsutil.NewClientSideReader(r)}
	c.reader.OnIntermediate = c.control
	return c, nil
}

type wsConn struct {
	net.Conn
	reader    *wsutil.Reader // reads are serialized by Conn
	gotClose  bool           // only accessed by the reader
	wmu       sync.Mutex
	sentClose bool
}

func (c *wsConn) control(h ws.Header, r io.Reader) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	// wsutil validates that control frames are at most 125 bytes.
	var body [125]byte
	payload := body[:int(h.Length)]
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	switch h.OpCode {
	case ws.OpPing:
		if !c.sentClose {
			return c.writeFrame(ws.OpPong, payload)
		}
	case ws.OpClose:
		if len(payload) == 1 {
			return invalid("invalid WS close data")
		}
		if len(payload) >= 2 {
			code, reason := ws.ParseCloseFrameData(payload)
			if err := ws.CheckCloseFrameData(code, reason); err != nil {
				return err
			}
		}
		c.gotClose = true
		if !c.sentClose {
			c.sentClose = true
			if err := c.writeFrame(ws.OpClose, payload); err != nil {
				return err
			}
		}
		return io.EOF
	}
	return nil
}

func (c *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.gotClose {
		return 0, io.EOF
	}
	for {
		n, err := c.reader.Read(p)
		if err == wsutil.ErrNoFrameAdvance {
			h, err := c.reader.NextFrame()
			if err != nil {
				return 0, err
			}
			if h.OpCode.IsControl() {
				if err := c.control(h, c.reader); err != nil {
					return 0, err
				}
			} else if h.OpCode == ws.OpText {
				return 0, invalid("unexpected WS text frame")
			}
			continue
		}
		if err == io.EOF && !c.gotClose {
			// wsutil reports logical message boundaries as EOF.
			err = nil
		}
		if n != 0 || err != nil {
			return n, err
		}
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return 0, io.ErrClosedPipe
	}
	if err := c.writeFrame(ws.OpBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeFrame is called under wmu. Use independent crypto-random RFC 6455
// masks, and complete short writes without injecting another frame header.
func (c *wsConn) writeFrame(op ws.OpCode, payload []byte) error {
	h := ws.Header{Fin: true, OpCode: op, Masked: true, Length: int64(len(payload))}
	if _, err := rand.Read(h.Mask[:]); err != nil {
		return err
	}
	var frame bytes.Buffer
	frame.Grow(ws.HeaderSize(h) + len(payload))
	if err := ws.WriteHeader(&frame, h); err != nil {
		return err
	}
	offset := frame.Len()
	_, _ = frame.Write(payload)
	ws.Cipher(frame.Bytes()[offset:], h.Mask, 0)
	return writeFull(c.Conn, frame.Bytes())
}

func (c *wsConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.sentClose {
		return nil
	}
	c.sentClose = true
	return c.writeFrame(ws.OpClose, ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
}
