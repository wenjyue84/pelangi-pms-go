// Package password mirrors server/lib/password.ts — bcrypt verify/hash plus
// the isHashed check used for auto-migrating legacy plaintext passwords.
package password

import (
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// IsHashed returns true when pw is a bcrypt hash (prefix $2a/$2b/$2y).
func IsHashed(pw string) bool { return strings.HasPrefix(pw, "$2") }

// Verify returns (true, nil) when plain matches stored. If stored is not a
// bcrypt hash it falls back to a direct comparison (legacy plaintext path).
// Any other bcrypt error is returned as (false, err).
func Verify(plain, stored string) (bool, error) {
	if !IsHashed(stored) {
		return plain == stored, nil
	}
	err := bcrypt.CompareHashAndPassword([]byte(stored), []byte(plain))
	if err == bcrypt.ErrMismatchedHashAndPassword {
		return false, nil
	}
	return err == nil, err
}

// Hash returns a bcrypt hash of plain at the default cost.
func Hash(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	return string(b), err
}
