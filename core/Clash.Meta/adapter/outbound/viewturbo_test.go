package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"golang.org/x/crypto/hkdf"
)

func viewTurboFixtureCipher(salt []byte) (cipher.AEAD, error) {
	master := md5.Sum([]byte("password"))
	key := make([]byte, 16)
	if _, err := io.ReadFull(hkdf.New(sha1.New, master[:], salt, []byte("ss-subkey")), key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func TestViewTurboShadowsocksWire(t *testing.T) {
	fixture, err := NewShadowSocks(ShadowSocksOption{
		Name: "viewturbo-fixture", Server: "127.0.0.1", Port: 443, Cipher: "aes-128-gcm", Password: "fixture-token#VT",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fixture.Close()
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	_ = local.SetDeadline(time.Now().Add(4 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(4 * time.Second))
	result := make(chan error, 1)
	go func() {
		defer peer.Close()
		result <- func() error {
			r := bufio.NewReader(peer)
			prefix, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			end, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if len(prefix) < 22 || len(prefix) > 62 || !strings.HasSuffix(prefix, "\r\n") || end != "\r\n" {
				return fmt.Errorf("invalid prefix")
			}
			auth := make([]byte, len("fixture-token:")+27)
			if _, err = io.ReadFull(r, auth); err != nil {
				return err
			}
			auth[1] = ^auth[1]
			if !bytes.HasPrefix(auth, []byte("fixture-token:")) {
				return fmt.Errorf("invalid outer auth")
			}
			salt := make([]byte, 16)
			if _, err = io.ReadFull(r, salt); err != nil {
				return err
			}
			salt[0] = ^salt[0]
			aead, err := viewTurboFixtureCipher(salt)
			if err != nil {
				return err
			}
			nonce := make([]byte, aead.NonceSize())
			readRecord := func() (data []byte, err error) {
				nbuf := make([]byte, 2+aead.Overhead())
				if _, err = io.ReadFull(r, nbuf); err != nil {
					return nil, err
				}
				length, err := aead.Open(nil, nonce, nbuf, nil)
				if err != nil {
					return nil, err
				}
				nonce[0]++
				chunk := make([]byte, int(binary.BigEndian.Uint16(length))+aead.Overhead())
				if _, err = io.ReadFull(r, chunk); err != nil {
					return nil, err
				}
				data, err = aead.Open(nil, nonce, chunk, nil)
				nonce[0]++
				return data, err
			}
			dest, err := readRecord()
			if err != nil {
				return err
			}
			want := append([]byte{3, 15}, []byte("fixture.invalid")...)
			want = append(want, 1, 187)
			if !bytes.Equal(dest, want) {
				return fmt.Errorf("unexpected encrypted destination: %x", dest)
			}
			data, err := readRecord()
			if err != nil {
				return err
			}
			if string(data) != "ping" {
				return fmt.Errorf("unexpected request body")
			}
			salt = bytes.Repeat([]byte{0xb3}, 16)
			aead, err = viewTurboFixtureCipher(salt)
			if err != nil {
				return err
			}
			nonce = make([]byte, aead.NonceSize())
			response := append([]byte("HTTP/1.1 200 OK\r\n\r\n"), salt...)
			response = aead.Seal(response, nonce, []byte{0, 4}, nil)
			nonce[0]++
			response = aead.Seal(response, nonce, []byte("pong"), nil)
			_, err = peer.Write(response)
			return err
		}()
	}()
	c, err := fixture.StreamConnContext(context.Background(), local, &C.Metadata{Host: "fixture.invalid", DstPort: 443, NetWork: C.TCP})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 4)
	if _, err = io.ReadFull(c, b); err != nil {
		select {
		case detail := <-result:
			t.Fatalf("response: %v; peer: %v", err, detail)
		default:
			t.Fatal(err)
		}
	}
	if string(b) != "pong" {
		t.Fatal("wrong response payload")
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
}
