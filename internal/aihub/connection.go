package aihub

import (
	"crypto/rand"
)

func (s Store) sealCredential(id, key string) ([]byte, error) {
	a, err := s.aead(true)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, a.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	return a.Seal(nonce, nonce, []byte(key), []byte(id)), nil
}
