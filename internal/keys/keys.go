// Package keys generates protocol key material (WireGuard, REALITY x25519,
// Shadowsocks 2022, UUIDs).
package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// X25519 returns a new private/public key pair as raw 32 byte slices.
func X25519() (priv, pub []byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

// X25519Public derives the public key from a private key.
func X25519Public(priv []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return k.PublicKey().Bytes(), nil
}

// WireGuardPair returns base64 (std) encoded private and public keys.
func WireGuardPair() (priv, pub string) {
	p, q := X25519()
	return base64.StdEncoding.EncodeToString(p), base64.StdEncoding.EncodeToString(q)
}

// WireGuardPublic derives a WireGuard public key from a base64 private key.
func WireGuardPublic(priv string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(priv)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid wireguard private key")
	}
	q, err := X25519Public(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(q), nil
}

// RealityPair returns REALITY keys in xray's raw URL base64 encoding.
func RealityPair() (priv, pub string) {
	p, q := X25519()
	return base64.RawURLEncoding.EncodeToString(p), base64.RawURLEncoding.EncodeToString(q)
}

// RealityPublic derives the REALITY public key (pbk) from the private key.
func RealityPublic(priv string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(priv)
	if err != nil || len(b) != 32 {
		return "", errors.New("invalid reality private key")
	}
	q, err := X25519Public(b)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(q), nil
}

// ShortID returns a random REALITY short id of n bytes (hex, 2n chars).
func ShortID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// UUID returns a random RFC 4122 v4 UUID.
func UUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// SS2022KeyLen returns the key length for a Shadowsocks 2022 method, 0 for classic methods.
func SS2022KeyLen(method string) int {
	switch method {
	case "2022-blake3-aes-128-gcm":
		return 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		return 32
	}
	return 0
}

// SSKey returns a base64 key of n random bytes.
func SSKey(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// DeriveSS2022UserKey deterministically derives a per-user SS2022 key of the
// right length from the user's secret so resets propagate automatically.
func DeriveSS2022UserKey(secret string, n int) string {
	h := sha256Sum([]byte("vaslid-ss2022:" + secret))
	return base64.StdEncoding.EncodeToString(h[:n])
}
