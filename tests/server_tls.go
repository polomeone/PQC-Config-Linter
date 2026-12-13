package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func initKeys() {
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
}
