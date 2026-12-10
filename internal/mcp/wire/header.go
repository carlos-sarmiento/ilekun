package wire

import (
	"encoding/base64"
	"strings"
)

const (
	sentinelPrefix = "=?base64?"
	sentinelSuffix = "?="
)

// EncodeHeaderValue returns s as an HTTP header value, using the
// =?base64?…?= sentinel when s isn't plain visible ASCII, has leading or
// trailing whitespace, or itself looks like a sentinel.
func EncodeHeaderValue(s string) string {
	if needsEncoding(s) {
		return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(s)) + sentinelSuffix
	}
	return s
}

func needsEncoding(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == ' ' || s[0] == '\t' || s[len(s)-1] == ' ' || s[len(s)-1] == '\t' {
		return true
	}
	if strings.HasPrefix(s, sentinelPrefix) && strings.HasSuffix(s, sentinelSuffix) {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\t' || (c >= 0x20 && c <= 0x7e) {
			continue
		}
		return true
	}
	return false
}

// DecodeHeaderValue decodes a header value that may use the sentinel
// encoding. ok is false when the sentinel is present but malformed, or the
// plain value has invalid characters.
func DecodeHeaderValue(v string) (string, bool) {
	if strings.HasPrefix(v, sentinelPrefix) && strings.HasSuffix(v, sentinelSuffix) && len(v) >= len(sentinelPrefix)+len(sentinelSuffix) {
		inner := v[len(sentinelPrefix) : len(v)-len(sentinelSuffix)]
		b, err := base64.StdEncoding.DecodeString(inner)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(inner)
			if err != nil {
				return "", false
			}
		}
		return string(b), true
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '\t' || (c >= 0x20 && c <= 0x7e) {
			continue
		}
		return "", false
	}
	return v, true
}
