// Package encryption ports server/utils/encryption.ts — AES-256-GCM field-level
// encryption and decryption of guest PII stored as "iv_hex:tag_hex:ciphertext_hex".
package encryption

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"strings"
)

const (
	ivBytes  = 12 // 96-bit nonce
	tagBytes = 16 // 128-bit GCM auth tag
	keyLen   = 32 // AES-256
)

// Decrypt decrypts a ciphertext produced by encryptAES256 in Node.
// Format: "iv_hex:auth_tag_hex:ciphertext_hex"
//
// If the value is not in that three-part format (legacy plaintext stored before
// encryption was added), it is returned as-is — matching Node's fallback.
// Returns ("", err) when the key is wrong or the data is tampered.
func Decrypt(ciphertext, hexKey string) (string, error) {
	parts := strings.SplitN(ciphertext, ":", 3)
	if len(parts) != 3 {
		return ciphertext, nil // legacy plaintext
	}

	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != keyLen {
		return "", err
	}

	iv, err := hex.DecodeString(parts[0])
	if err != nil || len(iv) != ivBytes {
		return ciphertext, nil // not our encoding
	}

	tag, err := hex.DecodeString(parts[1])
	if err != nil || len(tag) != tagBytes {
		return ciphertext, nil
	}

	enc, err := hex.DecodeString(parts[2])
	if err != nil {
		return ciphertext, nil
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// cipher.GCM.Open expects ciphertext || authTag
	combined := make([]byte, len(enc)+len(tag))
	copy(combined, enc)
	copy(combined[len(enc):], tag)

	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", err // auth tag mismatch (wrong key or tampered)
	}
	return string(plain), nil
}

// Encrypt encrypts plaintext using AES-256-GCM and returns the Node-compatible
// format "iv_hex:tag_hex:ciphertext_hex". Mirrors encryptAES256 in encryption.ts.
func Encrypt(plaintext, hexKey string) (string, error) {
	key, err := hex.DecodeString(hexKey)
	if err != nil || len(key) != keyLen {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, ivBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	// Seal appends tag to ciphertext: combined = ciphertext || tag
	combined := gcm.Seal(nil, iv, []byte(plaintext), nil)
	ciphertext := combined[:len(combined)-tagBytes]
	tag := combined[len(combined)-tagBytes:]
	return hex.EncodeToString(iv) + ":" + hex.EncodeToString(tag) + ":" + hex.EncodeToString(ciphertext), nil
}

// EncryptField encrypts a plaintext string using DATABASE_ENCRYPTION_KEY.
// When the key is not set, returns the value unchanged (encryption disabled).
// Returns the original value on any error (matches Node's fallback behaviour).
func EncryptField(value string) string {
	key := os.Getenv("DATABASE_ENCRYPTION_KEY")
	if key == "" {
		return value
	}
	encrypted, err := Encrypt(value, key)
	if err != nil {
		return value
	}
	return encrypted
}

// EncryptNullableField encrypts a nullable string.
// Returns nil input unchanged; empty string is stored as empty string unencrypted.
func EncryptNullableField(value *string) *string {
	if value == nil {
		return nil
	}
	encrypted := EncryptField(*value)
	return &encrypted
}

// DecryptField decrypts a nullable string field using DATABASE_ENCRYPTION_KEY.
// Returns nil when the input is nil. When the key is not set, returns the value
// as-is (pass-through — encryption disabled). Returns nil on decrypt failure,
// matching Node's null-on-error behaviour.
func DecryptField(value *string) *string {
	if value == nil {
		return nil
	}
	key := os.Getenv("DATABASE_ENCRYPTION_KEY")
	if key == "" {
		return value
	}
	plain, err := Decrypt(*value, key)
	if err != nil {
		return nil
	}
	return &plain
}

// CurrentProperty mirrors server/lib/propertyUtils.ts getCurrentProperty():
// returns 'southern' when BUSINESS_NAME contains "southern", else 'pelangi'.
func CurrentProperty() string {
	if strings.Contains(strings.ToLower(os.Getenv("BUSINESS_NAME")), "southern") {
		return "southern"
	}
	return "pelangi"
}
