// Package totp implements RFC 6238 TOTP verification, matching the custom
// HMAC-SHA1 implementation in server/routes/auth.ts (verifyTOTP). The secret
// is expected to be base64-encoded, as stored by the Node enrollment flow.
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"time"
)

// Verify returns true if code (6-digit string) is valid for the base64-encoded
// secret within ±window time steps of 30 s each.
func Verify(secret, code string, window int) bool {
	if len(code) != 6 {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	counter := now / 30
	for i := -int64(window); i <= int64(window); i++ {
		if hotp(key, counter+i) == code {
			return true
		}
	}
	return false
}

// hotp computes an HMAC-SHA1 HOTP value for the given counter, returning
// a zero-padded 6-digit string — matching the Node implementation verbatim.
func hotp(key []byte, counter int64) string {
	msg := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		msg[i] = byte(counter & 0xff)
		counter >>= 8
	}
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	d := mac.Sum(nil)

	offset := d[len(d)-1] & 0x0f
	otp := (int(d[offset]&0x7f)<<24 |
		int(d[offset+1]&0xff)<<16 |
		int(d[offset+2]&0xff)<<8 |
		int(d[offset+3]&0xff)) % 1_000_000

	result := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		result[i] = byte('0' + otp%10)
		otp /= 10
	}
	return string(result)
}
