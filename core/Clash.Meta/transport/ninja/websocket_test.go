package ninja

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gobwas/ws"
)

func TestNinjaWebSocketUpgradeValidation(t *testing.T) {
	const nonce = "dGhlIHNhbXBsZSBub25jZQ=="
	const valid = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{valid, true},
		{strings.Replace(valid, "101", "200", 1), false},
		{strings.Replace(valid, "Upgrade: websocket\r\n", "", 1), false},
		{strings.Replace(valid, "keep-alive, Upgrade", "keep-alive", 1), false},
		{strings.Replace(valid, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "wrong", 1), false},
		{strings.Replace(valid, "\r\n\r\n", "\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", 1), false},
		{"HTTP/1.1 101\r\nX: " + strings.Repeat("a", maxUpgradeHead) + "\r\n\r\n", false},
	} {
		err := websocketUpgrade(bufio.NewReaderSize(strings.NewReader(tc.raw), maxUpgradeHead), nonce)
		if (err == nil) != tc.valid {
			t.Fatalf("upgrade validity mismatch: %v", err)
		}
	}
	for _, args := range [][2]string{{"a", "ok"}, {"/a#x", "ok"}, {"/a\r\nx: b", "ok"}, {"/a", "u@host"}, {"/a", "host\r\nx: b"}} {
		if _, err := websocketRequest(args[0], args[1], nonce); err == nil {
			t.Fatalf("accepted invalid path/host: %q", args)
		}
	}
	request, err := websocketRequest("/chat?ed=2&x=%2f", "2001:db8::1", "nonce")
	const want = "GET /chat?ed=2&x=%2f HTTP/1.1\r\nHost: [2001:db8::1]\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: nonce\r\n\r\n"
	if err != nil || request != want {
		t.Fatalf("unexpected exact request %q: %v", request, err)
	}
}

func TestNinjaWebSocketLoopback(t *testing.T) {
	_, response := wireVector(t)
	client := testClient(t, "aes-128-gcm", true)
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
	const path = "/chat?ed=7&raw=%2f"
	const host = "front.test:8080"
	result := make(chan error, 1)
	go func() {
		defer peer.Close()
		r := bufio.NewReader(peer)
		req, err := http.ReadRequest(r)
		if err != nil {
			result <- err
			return
		}
		if req.Method != "GET" || req.RequestURI != path || req.Host != host || len(req.Header) != 4 {
			result <- fmt.Errorf("unexpected upgrade request: %s %s host=%s headers=%v", req.Method, req.RequestURI, req.Host, req.Header)
			return
		}
		nonce, err := base64.StdEncoding.DecodeString(req.Header.Get("Sec-WebSocket-Key"))
		if err != nil || len(nonce) != 16 {
			result <- errors.New("bad upgrade nonce")
			return
		}
		proof := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + wsGUID))
		head := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(proof[:]))
		// Prefix an empty frame in the same write as the upgrade response.
		b := append([]byte(head), 0x82, 0x00)
		if err := writeFull(peer, b); err != nil {
			result <- err
			return
		}
		frame, err := ws.ReadFrame(r)
		if err != nil {
			result <- err
			return
		}
		if !frame.Header.Masked || frame.Header.OpCode != ws.OpBinary {
			result <- errors.New("upload is not masked binary")
			return
		}
		ws.Cipher(frame.Payload, frame.Header.Mask, 0)
		got, _, err := readUpload(client, bytes.NewReader(frame.Payload), 1)
		if err != nil || string(got) != "WS upload" {
			result <- fmt.Errorf("upload %q: %v", got, err)
			return
		}
		if err := ws.WriteFrame(peer, ws.NewFrame(ws.OpBinary, false, response[:9])); err != nil {
			result <- err
			return
		}
		if err := ws.WriteFrame(peer, ws.NewPingFrame([]byte("ping"))); err != nil {
			result <- err
			return
		}
		pong, err := ws.ReadFrame(r)
		if err != nil {
			result <- err
			return
		}
		ws.Cipher(pong.Payload, pong.Header.Mask, 0)
		if !pong.Header.Masked || pong.Header.OpCode != ws.OpPong || string(pong.Payload) != "ping" {
			result <- errors.New("bad Pong")
			return
		}
		result <- ws.WriteFrame(peer, ws.NewFrame(ws.OpContinuation, true, response[9:]))
	}()
	wsStream, err := WebSocket(ctx, raw, path, host)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	stream := client.Stream(wsStream, testDestination)
	if _, err := io.WriteString(stream, "WS upload"); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	if peerErr := <-result; peerErr != nil {
		t.Fatal(peerErr)
	}
	if err != nil || string(got) != "go down then down" {
		t.Fatalf("WS response %q: %v", got, err)
	}
}

func TestNinjaWebSocketCancellation(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := WebSocket(ctx, raw, "/", "example.test")
		done <- err
	}()
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := http.ReadRequest(bufio.NewReader(peer)); err != nil {
		cancel()
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context cancellation", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not interrupt the upgrade")
	}
}
