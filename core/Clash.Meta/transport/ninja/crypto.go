package ninja

import (
	"crypto/aes"
	"crypto/cipher"
	"io"

	"github.com/metacubex/blake3"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

const (
	pskContext    = "de6dbaddc4e0dbaaeb65778b44e6fdac"
	subkeyContext = "52386811679ea908c4a2b02f367c472c"
	tokenContext  = "e14d197ae519bdd2d9a75ae94df7e208"
	passContext   = "\xd8\xb8\xc0\x66\xc1\x0e\x8b\x0d\x1b\x1b\xa3\xad\x1f\x7d\xe1\x52\x56\x25\xd0\x3f\x9d\x9f\x68\x2f\x1b\xd6\x09\x7b\x13\xa2\x2b\x38"
	tokenSize     = 16
	passSaltSize  = 12
)

type method struct {
	keySize int
	chacha  bool
}

func parseMethod(s string) (method, error) {
	switch s {
	case "aes-128-gcm":
		return method{16, false}, nil
	case "aes-192-gcm":
		return method{24, false}, nil
	case "aes-256-gcm":
		return method{32, false}, nil
	case "chacha20-ietf-poly1305":
		return method{32, true}, nil
	default:
		return method{}, invalid("unsupported AEAD method")
	}
}

type session struct {
	aead          cipher.AEAD
	nonce, origin [12]byte
	exhausted     bool
}

func (m method) session(key []byte, origin [12]byte) (*session, error) {
	var a cipher.AEAD
	var err error
	if m.chacha {
		a, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		block, err = aes.NewCipher(key)
		if err == nil {
			a, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return nil, err
	}
	return &session{aead: a, nonce: origin, origin: origin}, nil
}

func (s *session) advance() {
	for i := range s.nonce {
		s.nonce[i]++
		if s.nonce[i] != 0 {
			break
		}
	}
	s.exhausted = s.nonce == s.origin
}

func (s *session) seal(b []byte, start int) ([]byte, error) {
	if s.exhausted {
		return nil, invalid("nonce exhausted")
	}
	out := s.aead.Seal(b[:start], s.nonce[:], b[start:], nil)
	s.advance()
	return out, nil
}

func (s *session) open(b []byte, authError string) ([]byte, error) {
	if s.exhausted {
		return nil, invalid("nonce exhausted")
	}
	out, err := s.aead.Open(b[:0], s.nonce[:], b, nil)
	s.advance()
	if err != nil {
		return nil, invalid(authError)
	}
	return out, nil
}

type coreKeys struct {
	method       method
	psk, nodePSK [32]byte
}

func newCoreKeys(m method, password, nodePassword string) coreKeys {
	k := coreKeys{method: m}
	blake3.DeriveKey(k.psk[:], pskContext, []byte(password))
	blake3.DeriveKey(k.nodePSK[:], pskContext, []byte(nodePassword))
	return k
}

func deriveCore(context string, psk, salt []byte) [32]byte {
	var material [64]byte
	n := copy(material[:], psk)
	n += copy(material[n:], salt)
	var derived [32]byte
	blake3.DeriveKey(derived[:], context, material[:n])
	return derived
}

func (k *coreKeys) session(salt []byte) (*session, error) {
	n := k.method.keySize
	key := deriveCore(subkeyContext, k.psk[:n], salt)
	return k.method.session(key[:n], [12]byte{})
}

func (k *coreKeys) token(salt []byte) ([tokenSize]byte, error) {
	n := k.method.keySize
	key := deriveCore(tokenContext, k.nodePSK[:n], salt)
	digest := blake3.Sum256(k.psk[:n])
	var token [tokenSize]byte
	block, err := aes.NewCipher(key[:n])
	if err == nil {
		block.Encrypt(token[:], digest[:tokenSize])
	}
	return token, err
}

type passKeys struct {
	method method
	psk    [64]byte
	token  [tokenSize]byte
}

func newPassKeys(m method, password string) (*passKeys, error) {
	k := &passKeys{method: m, psk: sha3.Sum512([]byte(password))}
	_, err := io.ReadFull(hkdf.New(sha3.New512, k.psk[:m.keySize], []byte(passContext), []byte(password)), k.token[:])
	return k, err
}

type passSession struct {
	*session
	mask sha3.ShakeHash
}

func (k *passKeys) session(salt [passSaltSize]byte) (*passSession, error) {
	key := make([]byte, k.method.keySize)
	if _, err := io.ReadFull(hkdf.New(sha3.New512, k.psk[:k.method.keySize], salt[:], []byte(passContext)), key); err != nil {
		return nil, err
	}
	s, err := k.method.session(key, salt)
	if err != nil {
		return nil, err
	}
	mask := sha3.NewShake128()
	_, _ = mask.Write(salt[:])
	_, _ = mask.Write(key)
	return &passSession{s, mask}, nil
}

func (s *passSession) maskHeader(hdr []byte) {
	var mask [chunkHeaderSize]byte
	_, _ = s.mask.Read(mask[:])
	for i := range mask {
		hdr[i] ^= mask[i]
	}
}
