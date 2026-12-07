package outbound

import (
	"crypto/md5"
	"encoding/hex"
	"strings"
)

const fastupSuffix = "#fastup"

// HasFastUPSuffix reports whether this password selects FastUP Trojan.
func HasFastUPSuffix(password string) bool {
	return len(password) >= len(fastupSuffix) && strings.ToLower(password[len(password)-len(fastupSuffix):]) == fastupSuffix
}

// FastUPKey returns the effective password (before Trojan's SHA-224).
// password must not include the routing marker.
func FastUPKey(password, mpw string) string {
	if mpw == "" {
		return password
	}
	digest := md5.Sum([]byte(password + mpw))
	return hex.EncodeToString(digest[:])
}
