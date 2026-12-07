package ninja

import (
	"encoding/binary"
	"fmt"
	"io"
)

// A reader validates each authenticated header before allocating for its body.
// A Pass record reader may be used as the byte source for a core reader; their
// record boundaries are not required to line up on the receive side.
type recordReader struct {
	source       io.Reader
	core         *coreKeys
	pass         *passKeys
	session      *session
	passSession  *passSession
	firstDone    bool
	buf, payload []byte
	err          error
}

func (r *recordReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.payload) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if err := r.load(); err != nil {
			r.err = err
			return 0, err
		}
	}
	n := copy(p, r.payload)
	r.payload = r.payload[n:]
	return n, nil
}

func (r *recordReader) layer() string {
	if r.pass != nil {
		return "Pass"
	}
	return "core"
}

func (r *recordReader) exact(n int, detail string, allowEOF bool) ([]byte, error) {
	if cap(r.buf) < n {
		r.buf = make([]byte, n)
	}
	b := r.buf[:n]
	read, err := io.ReadFull(r.source, b)
	if err == io.EOF && allowEOF {
		return nil, io.EOF
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		if detail == "response salt" && read == 0 {
			return nil, fmt.Errorf("ninja: %s peer closed before response salt: %w", r.layer(), io.ErrUnexpectedEOF)
		}
		return nil, fmt.Errorf("ninja: %s truncated %s: %w", r.layer(), detail, io.ErrUnexpectedEOF)
	}
	return b, err
}

func (r *recordReader) start() error {
	n := passSaltSize
	if r.pass == nil {
		n = r.core.method.keySize
	}
	salt, err := r.exact(n, "response salt", false)
	if err != nil {
		return err
	}
	if r.pass == nil {
		r.session, err = r.core.session(salt)
	} else {
		var s [passSaltSize]byte
		copy(s[:], salt)
		r.passSession, err = r.pass.session(s)
		if err == nil {
			r.session = r.passSession.session
		}
	}
	return err
}

func (r *recordReader) load() error {
	if r.session == nil {
		if err := r.start(); err != nil {
			return err
		}
	}
	n := chunkHeaderSize
	if !r.firstDone && r.pass == nil {
		n = responseHeaderSize
	}
	b, err := r.exact(n+tagSize, "record header", r.firstDone)
	if err != nil {
		return err
	}
	authError := "core chunk header authentication failed"
	if n == responseHeaderSize {
		authError = "core response header authentication failed"
	} else if r.pass != nil {
		authError = "Pass header authentication failed"
	}
	b, err = r.session.open(b, authError)
	if err != nil {
		return err
	}
	if r.pass != nil {
		r.passSession.maskHeader(b)
	}
	// The AEAD authenticates the vendor response metadata. Only the trailing
	// lengths govern the response; request token rules apply only on upload.
	b = b[n-chunkHeaderSize:]
	total := int(binary.BigEndian.Uint16(b))
	pad := int(binary.BigEndian.Uint16(b[2:]))
	if r.pass != nil {
		total += pad // Pass uses content length where core uses total length.
	}
	if total > maxBody || pad > total {
		return invalid("invalid record lengths")
	}
	b, err = r.exact(total+tagSize, "record body", false)
	if err != nil {
		return err
	}
	authError = "core record body authentication failed"
	if r.pass != nil {
		authError = "Pass body authentication failed"
	}
	b, err = r.session.open(b, authError)
	if err != nil {
		return err
	}
	r.firstDone = true
	r.payload = b[:total-pad]
	return nil
}
