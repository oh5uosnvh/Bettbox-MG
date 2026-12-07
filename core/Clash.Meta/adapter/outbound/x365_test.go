package outbound

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

func TestX365XHTTPStreamOneWire(t *testing.T) {
	result := make(chan error, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := func() error {
			if r.Method != "POST" || r.URL.Path != "/fixture/" || r.Host != "fixture.invalid" || r.UserAgent() != x365UserAgent {
				return fmt.Errorf("unexpected request %s %s host=%s user-agent=%q", r.Method, r.URL.Path, r.Host, r.UserAgent())
			}
			want, _ := hex.DecodeString("5833363501010123456789ab4cde8123456789abcdef01bb01c0000204")
			want = append(want, []byte("ping")...)
			p := make([]byte, len(want))
			if _, err := io.ReadFull(r.Body, p); err != nil {
				return err
			}
			if !bytes.Equal(p, want) {
				return fmt.Errorf("unexpected X365 request %x", p)
			}
			_, err := w.Write([]byte("X365\x00pong"))
			return err
		}()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
		}
		result <- err
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	proxy, err := NewX365(X365Option{BasicOption: BasicOption{DialerForAPI: &fastupTestDialer{}}, Name: "x365", Server: "127.0.0.1", Port: port, UUID: "01234567-89ab-4cde-8123-456789abcdef#X365", Network: "xhttp", TLS: true, SkipCertVerify: true, ALPN: []string{"h2"}, XHTTPOpts: XHTTPOptions{Path: "/fixture", Mode: "stream-one", Host: "fixture.invalid", MaxReceiveBufferPerStream: 256 * 1024}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "192.0.2.4", DstPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	timer := time.AfterFunc(5*time.Second, func() { c.Close() })
	defer timer.Stop()
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var p [4]byte
	_, err = io.ReadFull(c, p[:])
	select {
	case serverErr := <-result:
		if serverErr != nil {
			t.Fatal(serverErr)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err != nil || string(p[:]) != "pong" {
		t.Fatalf("read=%q err=%v", p[:], err)
	}
}

func TestX365PreservesExplicitXHTTPAgents(t *testing.T) {
	shared := map[string]string{"user-agent": "explicit"}
	download := &XHTTPDownloadSettings{Headers: &shared}
	proxy, err := NewX365(X365Option{Server: "127.0.0.1", Port: 443, UUID: "fixture", Network: "xhttp", XHTTPOpts: XHTTPOptions{DownloadSettings: download}})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if len(shared) != 1 || shared["user-agent"] != "explicit" || proxy.option.XHTTPOpts.Headers["User-Agent"] != x365UserAgent {
		t.Fatal("wrong default or source map changed")
	}
	headers := *proxy.option.XHTTPOpts.DownloadSettings.Headers
	if len(headers) != 1 || headers["user-agent"] != "explicit" {
		t.Fatalf("download headers=%v", headers)
	}
	headers["user-agent"] = "new"
	if shared["user-agent"] != "explicit" {
		t.Fatal("download header map was shared")
	}
}
