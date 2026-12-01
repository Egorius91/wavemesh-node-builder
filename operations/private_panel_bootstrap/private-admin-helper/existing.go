package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Reconcile only the original private record. No entropy, generation or writes.
// Plaintext never appears in the returned typed projection or any error text.
func existingProtocol(raw []byte, operation string) ([]byte, error) {
	refused := errors.New("original private record refused")
	if len(raw) == 0 || len(raw) > 2048 || !validDigest(operation) { return nil, refused }
	allowed := map[string]bool{"schema":true,"operationSha256":true,"username":true,"password":true,"bcrypt":true}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') { return nil, refused }
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || seen[key] { return nil, refused }
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil { return nil, refused }
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || len(seen) != len(allowed) { return nil, refused }
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF { return nil, refused }
	var credential Credentials
	if json.Unmarshal(raw, &credential) != nil || credential.Schema != 1 || credential.Operation != operation { return nil, refused }
	if !strings.HasPrefix(credential.Username,"wm-edis-") { return nil, refused }
	user, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(credential.Username,"wm-edis-"))
	if err != nil || len(user) != 16 || "wm-edis-"+base64.RawURLEncoding.EncodeToString(user) != credential.Username { return nil, refused }
	password, err := base64.RawURLEncoding.DecodeString(credential.Password)
	if err != nil || len(password) != 32 || base64.RawURLEncoding.EncodeToString(password) != credential.Password { return nil, refused }
	clear(password)
	cost, err := bcrypt.Cost([]byte(credential.Bcrypt))
	if err != nil || cost != bcrypt.DefaultCost || !strings.HasPrefix(credential.Bcrypt,"$2a$10$") { return nil, refused }
	if bcrypt.CompareHashAndPassword([]byte(credential.Bcrypt),[]byte(credential.Password)) != nil { return nil, refused }
	return protocol(credential)
}
