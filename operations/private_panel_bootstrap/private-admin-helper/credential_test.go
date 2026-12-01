package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

const binding = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

func TestGeneratedCredentialUsesPanelBcryptAndCost(t *testing.T) {
	value, err := generate(binding, rand.Reader)
	if err != nil { t.Fatal("generation failed") }
	if bcrypt.CompareHashAndPassword([]byte(value.Bcrypt), []byte(value.Password)) != nil { t.Fatal("panel primitive rejected credential") }
	cost, err := bcrypt.Cost([]byte(value.Bcrypt))
	if err != nil || cost != bcrypt.DefaultCost { t.Fatal("unexpected cost") }
	if bcrypt.CompareHashAndPassword([]byte(value.Bcrypt), []byte(value.Password + "x")) == nil { t.Fatal("wrong password accepted") }
}

func TestPrivateProtocolNeverContainsPlaintextPassword(t *testing.T) {
	value, err := generate(binding, rand.Reader)
	if err != nil { t.Fatal("generation failed") }
	encoded, err := protocol(value)
	if err != nil || bytes.Contains(encoded, []byte(value.Password)) || bytes.Contains(encoded, []byte(`"password"`)) { t.Fatal("password reached parent protocol") }
	var result PrivateProtocol
	if json.Unmarshal(encoded, &result) != nil || result.Username != value.Username || result.Bcrypt != value.Bcrypt || result.Operation != binding { t.Fatal("private protocol mismatch") }
}

func TestStoredPrivateFileContainsRecoverableMatchedPair(t *testing.T) {
	value, err := generate(binding, rand.Reader)
	if err != nil { t.Fatal("generation failed") }
	encoded, _ := json.Marshal(value)
	var restored Credentials
	if json.Unmarshal(encoded, &restored) != nil || restored.Operation != binding || restored.Schema != 1 { t.Fatal("private record invalid") }
	if bcrypt.CompareHashAndPassword([]byte(restored.Bcrypt), []byte(restored.Password)) != nil { t.Fatal("reconciliation pair invalid") }
}

func TestInvalidBindingRejectsBeforeEntropyUse(t *testing.T) {
	for _, value := range []string{"", strings.Repeat("a",63), strings.Repeat("A",64), strings.Repeat("z",64)} {
		reader := bytes.NewReader(bytes.Repeat([]byte{1},48))
		if _, err := generate(value, reader); err == nil || reader.Len() != 48 { t.Fatal("invalid binding consumed entropy") }
	}
}

func TestEntropyFailureReturnsNoPartialCredential(t *testing.T) {
	value, err := generate(binding, bytes.NewReader([]byte{1,2}))
	if err == nil || value != (Credentials{}) { t.Fatal("partial credential escaped") }
}

func TestFreshOperationsCreateDistinctPairsWithinBcryptLimit(t *testing.T) {
	first, err := generate(binding, rand.Reader)
	if err != nil { t.Fatal("generation failed") }
	second, err := generate(binding, rand.Reader)
	if err != nil { t.Fatal("generation failed") }
	if first.Password == second.Password || first.Username == second.Username || first.Bcrypt == second.Bcrypt { t.Fatal("duplicate credential") }
	if len(first.Password) != 43 || len(first.Password) > 72 || !strings.HasPrefix(first.Username, "wm-edis-") { t.Fatal("credential shape") }
}
