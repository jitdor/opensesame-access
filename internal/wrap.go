package internal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
)

// A planned rotation hands the next epoch's secret to peers in band, sealed
// under the secret they still hold. The wrapping key is derived from that
// secret together with the purpose, the chamber and the new epoch, so a wrapped
// value is only ever useful to the peer it was made for, and only once.
//
// This is for planned rotations only: a secret that has leaked unwraps the next
// one just as well, which is why a revocation never sends one.

func wrapKey(secret []byte, purpose, chamber string, epoch uint32) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("wrap:" + purpose + ":" + chamber + ":" + strconv.FormatUint(uint64(epoch), 10)))
	return mac.Sum(nil)
}

// Wrap seals next under the current secret for one purpose, chamber and epoch.
func Wrap(current []byte, purpose, chamber string, epoch uint32, next []byte) (string, error) {
	block, err := aes.NewCipher(wrapKey(current, purpose, chamber, epoch))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, next, nil)
	return base64.StdEncoding.EncodeToString(sealed), nil
}

// Unwrap opens a value sealed by Wrap.
func Unwrap(current []byte, purpose, chamber string, epoch uint32, wrapped string) ([]byte, error) {
	sealed, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil {
		return nil, errors.New("wrapped secret is not base64")
	}
	block, err := aes.NewCipher(wrapKey(current, purpose, chamber, epoch))
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("wrapped secret is too short")
	}
	next, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("wrapped secret did not open under this credential")
	}
	return next, nil
}
