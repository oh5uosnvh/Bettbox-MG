package anytls

import (
	"encoding/hex"
	"strings"
)

const shanlianClientName = "sing-anytls/0.0.11"
const shanlianMarker = "#SL"

func decodeShanlianPassword(password string) ([32]byte, bool) {
	var credential [32]byte
	if len(password) != hex.EncodedLen(len(credential))+len(shanlianMarker) || !strings.HasSuffix(password, shanlianMarker) {
		return credential, false
	}
	_, err := hex.Decode(credential[:], []byte(password[:len(password)-len(shanlianMarker)]))
	return credential, err == nil
}

// IsShanlianPassword checks for the exact marked 32-byte hexadecimal form.
func IsShanlianPassword(password string) bool {
	_, ok := decodeShanlianPassword(password)
	return ok
}
