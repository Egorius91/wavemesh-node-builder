package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"golang.org/x/crypto/bcrypt"
)

// Credentials never leave the inherited private file descriptor. This helper
// accepts public admission bindings only, never a password in argv/stdin/env.
type Credentials struct {
	Schema    int    `json:"schema"`
	Operation string `json:"operationSha256"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Bcrypt    string `json:"bcrypt"`
}

type PrivateProtocol struct {
	Schema    int    `json:"schema"`
	Operation string `json:"operationSha256"`
	Username  string `json:"username"`
	Bcrypt    string `json:"bcrypt"`
}

func validDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == value
}

func generate(operation string, entropy io.Reader) (Credentials, error) {
	if !validDigest(operation) {
		return Credentials{}, errors.New("public binding rejected")
	}
	var random [48]byte
	if _, err := io.ReadFull(entropy, random[:]); err != nil {
		return Credentials{}, errors.New("entropy unavailable")
	}
	defer clear(random[:])
	user := "wm-edis-" + base64.RawURLEncoding.EncodeToString(random[:16])
	password := base64.RawURLEncoding.EncodeToString(random[16:])
	// Same primitive and cost as the pinned panel internal/util/crypto/crypto.go.
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return Credentials{}, errors.New("credential generation failed")
	}
	return Credentials{Schema: 1, Operation: operation, Username: user, Password: password, Bcrypt: string(hashed)}, nil
}

func protocol(credential Credentials) ([]byte, error) {
	// Deliberate typed projection: no plaintext password on the parent protocol.
	return json.Marshal(PrivateProtocol{Schema: credential.Schema, Operation: credential.Operation,
		Username: credential.Username, Bcrypt: credential.Bcrypt})
}
