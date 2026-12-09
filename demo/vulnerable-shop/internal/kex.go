// Service-to-service key agreement (partly migrated demo code)
package internal

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

func LegacyKey() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func NewKey() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
