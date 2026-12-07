package ninja

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

var testDestination = append(append([]byte{3, 16}, "dst.example.test"...), 1, 187)

func testClient(t *testing.T, method string, withPass bool) *Client {
	t.Helper()
	var pass *PassOptions
	if withPass {
		pass = &PassOptions{Password: "test-pass", PaddingMode: "min", PaddingMin: 5}
	}
	c, err := NewClient(method, "test-main", "test-node", pass)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wireVector(t *testing.T) (request, response []byte) {
	t.Helper()
	file, err := os.ReadFile("testdata/ninja-go-aes128-pass.hex")
	if err != nil {
		t.Fatal(err)
	}
	var records [][]byte
	for _, line := range strings.Split(strings.TrimSpace(string(file)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		b, err := hex.DecodeString(line)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, b)
	}
	if len(records) != 2 {
		t.Fatalf("expected two vector directions, got %d", len(records))
	}
	return records[0], records[1]
}

// A test-only peer decodes uploads; it never dials the encoded destination.
func readUpload(c *Client, r io.Reader, limit int) (payload []byte, frames int, err error) {
	if c.pass != nil {
		passReader := &recordReader{source: r, pass: c.pass}
		prefix := make([]byte, passPrefixSize)
		if _, err := io.ReadFull(passReader, prefix); err != nil {
			return nil, 0, err
		}
		if !bytes.Equal(prefix[:tokenSize], c.pass.token[:]) || prefix[tokenSize] != 1 {
			return nil, 0, errors.New("bad Pass upload prefix")
		}
		r = passReader
	}
	salt := make([]byte, c.core.method.keySize)
	if _, err := io.ReadFull(r, salt); err != nil {
		return nil, 0, err
	}
	var token [tokenSize]byte
	if _, err := io.ReadFull(r, token[:]); err != nil {
		return nil, 0, err
	}
	if want, err := c.core.token(salt); err != nil || token != want {
		return nil, 0, errors.New("bad core upload token")
	}
	s, err := c.core.session(salt)
	if err != nil {
		return nil, 0, err
	}
	open := func(size int) ([]byte, error) {
		b := make([]byte, size+tagSize)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		return s.open(b, "bad upload AEAD")
	}
	meta, err := open(requestHeaderSize)
	if err != nil {
		return nil, 0, err
	}
	if meta[0] != 0 || meta[1] != 1 || binary.BigEndian.Uint64(meta[2:10]) == 0 {
		return nil, 0, errors.New("bad upload metadata")
	}
	first, err := open(int(binary.BigEndian.Uint16(meta[10:12])))
	if err != nil {
		return nil, 0, err
	}
	if !bytes.HasPrefix(first, testDestination) || len(first) < len(testDestination)+2 {
		return nil, 0, errors.New("bad SOCKS destination")
	}
	first = first[len(testDestination):]
	pad := int(binary.BigEndian.Uint16(first))
	if pad < 64 || pad > 320 || len(first) < 2+pad {
		return nil, 0, errors.New("bad core upload padding")
	}
	payload = append(payload, first[2+pad:]...)
	for frames = 1; limit == 0 || frames < limit; frames++ {
		hdr, err := open(4)
		if err == io.EOF {
			return payload, frames, nil
		}
		if err != nil {
			return nil, 0, err
		}
		total, pad := int(binary.BigEndian.Uint16(hdr)), int(binary.BigEndian.Uint16(hdr[2:]))
		if pad < 64 || pad > 320 || total < pad || total-pad > 0x3fff {
			return nil, 0, errors.New("bad upload chunk lengths")
		}
		body, err := open(total)
		if err != nil {
			return nil, 0, err
		}
		payload = append(payload, body[:total-pad]...)
	}
	return payload, frames, nil
}

func TestNinjaOriginalWireVector(t *testing.T) {
	request, response := wireVector(t)
	c := testClient(t, "aes-128-gcm", true)
	upload, frames, err := readUpload(c, bytes.NewReader(request), 0)
	if err != nil || frames != 2 || string(upload) != "go up then up" {
		t.Fatalf("original upload: %q, %d records, %v", upload, frames, err)
	}
	stream := c.Stream(nil, testDestination) // read the response layer without a socket
	down, err := io.ReadAll(stream.readerWithSource(bytes.NewReader(response)))
	if err != nil || string(down) != "go down then down" {
		t.Fatalf("original response: %q, %v", down, err)
	}
}

func (c *Conn) readerWithSource(r io.Reader) io.Reader {
	if p, ok := c.reader.source.(*recordReader); ok {
		p.source = r
	} else {
		c.reader.source = r
	}
	return c.reader
}

func TestNinjaLoopbackPassHalfClose(t *testing.T) {
	_, response := wireVector(t)
	c := testClient(t, "aes-128-gcm", true)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	data := bytes.Repeat([]byte("Ninja payload\x00"), 10000)
	peerResult := make(chan error, 1)
	go func() {
		peer, err := listener.Accept()
		if err != nil {
			peerResult <- err
			return
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
		got, frames, err := readUpload(c, peer, 0)
		if err != nil || frames < 5 || !bytes.Equal(got, data) {
			peerResult <- fmt.Errorf("upload %d bytes, %d frames, %v", len(got), frames, err)
			return
		}
		for i := 0; i < len(response); i += 3 {
			end := i + 3
			if end > len(response) {
				end = len(response)
			}
			if err := writeFull(peer, response[i:end]); err != nil {
				peerResult <- err
				return
			}
		}
		peerResult <- nil
	}()
	raw, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	stream := c.Stream(raw, testDestination)
	if !stream.NeedHandshake() {
		t.Fatal("request was not lazy")
	}
	if n, err := stream.Write(data); err != nil || n != len(data) || stream.NeedHandshake() {
		t.Fatalf("stream write %d/%d: %v", n, len(data), err)
	}
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	if peerErr := <-peerResult; peerErr != nil {
		t.Fatal(peerErr)
	}
	if err != nil || string(got) != "go down then down" {
		t.Fatalf("response %q: %v", got, err)
	}
}

func testResponse(c *Client, total, pad int, payload []byte) []byte {
	salt := bytes.Repeat([]byte{0xf6}, c.core.method.keySize)
	s, _ := c.core.session(salt)
	// Authenticated but deliberately unlike request metadata.
	b := append(salt, bytes.Repeat([]byte{0xfe}, responseHeaderSize-4)...)
	b = appendHeader(b, total, pad)
	b, _ = s.seal(b, len(salt))
	start := len(b)
	b = append(b, payload...)
	b, _ = s.seal(b, start)
	return b
}

func TestNinjaReadFirstAllMethods(t *testing.T) {
	for _, method := range []string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"} {
		t.Run(method, func(t *testing.T) {
			c := testClient(t, method, false)
			raw, peer := net.Pipe()
			defer raw.Close()
			defer peer.Close()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
			result := make(chan error, 1)
			go func() {
				defer peer.Close()
				data, _, err := readUpload(c, peer, 1)
				if err != nil || len(data) != 0 {
					result <- fmt.Errorf("read-first upload %q: %v", data, err)
					return
				}
				result <- writeFull(peer, testResponse(c, 5, 1, []byte("pong!")))
			}()
			got, err := io.ReadAll(c.Stream(raw, testDestination))
			if peerErr := <-result; peerErr != nil {
				t.Fatal(peerErr)
			}
			if err != nil || string(got) != "pong" {
				t.Fatalf("read-first response %q: %v", got, err)
			}
		})
	}
}

func TestNinjaRejectsTruncationOrInvalidAEAD(t *testing.T) {
	c := testClient(t, "aes-128-gcm", false)
	valid := testResponse(c, 4, 0, []byte("pong"))
	bad := append([]byte(nil), valid...)
	bad[len(bad)-1] ^= 1
	for _, tc := range []struct {
		b    []byte
		want string
	}{
		{nil, "before response salt"}, {valid[:7], "truncated response salt"},
		{valid[:len(valid)-1], "truncated record body"},
		{bad, "body authentication failed"}, {testResponse(c, 4, 5, nil), "invalid record lengths"},
	} {
		r := &recordReader{source: bytes.NewReader(tc.b), core: &c.core}
		got, err := io.ReadAll(r)
		if err == nil || !strings.Contains(err.Error(), tc.want) || len(got) != 0 {
			t.Fatalf("want %q; got data=%q, err=%v", tc.want, got, err)
		}
		if _, again := r.Read(make([]byte, 1)); again != err {
			t.Fatalf("reader resumed after terminal error: %v", again)
		}
	}
}
