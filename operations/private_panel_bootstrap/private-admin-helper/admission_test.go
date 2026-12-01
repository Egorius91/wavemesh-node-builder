package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func goodAdmission() map[string]interface{} {
	return map[string]interface{}{"operationSha256":binding,"machineSha256":binding,
		"hostnameSha256":edisHostnameSHA256,"mode":"edis-component","credentialFd":3,"protocolFd":4}
}

func TestCompletePinnedAdmissionAccepted(t *testing.T) {
	raw, _ := json.Marshal(goodAdmission())
	value, err := parseAdmission(raw)
	if err != nil || value.Hostname != edisHostnameSHA256 || value.Mode != "edis-component" { t.Fatal("complete public admission rejected") }
}

func TestMissingFieldsNeverSelectImplicitRealMode(t *testing.T) {
	for name := range goodAdmission() {
		value := goodAdmission()
		delete(value, name)
		raw, _ := json.Marshal(value)
		if _, err := parseAdmission(raw); err == nil { t.Fatal("missing field accepted") }
	}
}

func TestUnknownAndPasswordFieldsRejected(t *testing.T) {
	for _, name := range []string{"password","synthetic","other"} {
		value := goodAdmission()
		value[name] = "SYNTHETIC_PRIVATE_INPUT_MUST_NOT_BE_ACCEPTED"
		raw, _ := json.Marshal(value)
		_, err := parseAdmission(raw)
		if err == nil || strings.Contains(err.Error(), "SYNTHETIC_PRIVATE_INPUT") { t.Fatal("unknown private field accepted or disclosed") }
	}
}

func TestDuplicateFieldsRejected(t *testing.T) {
	raw, _ := json.Marshal(goodAdmission())
	duplicate := append([]byte(`{"mode":"synthetic-offline",`), raw[1:]...)
	if _, err := parseAdmission(duplicate); err == nil { t.Fatal("duplicate field accepted") }
}

func TestForeignRealHostAndUnsafeDescriptorsRejected(t *testing.T) {
	for _, pair := range []struct{key string; value interface{}}{
		{"hostnameSha256",binding},{"credentialFd",0},{"protocolFd",3},{"credentialFd",4097},
		{"mode",""},{"mode","production"},{"protocolFd",4.5},
	} {
		value := goodAdmission(); value[pair.key] = pair.value
		raw, _ := json.Marshal(value)
		if _, err := parseAdmission(raw); err == nil { t.Fatal("unsafe public admission accepted") }
	}
}

func TestTrailingOrOversizedInputRejected(t *testing.T) {
	raw, _ := json.Marshal(goodAdmission())
	for _, input := range [][]byte{append(raw, []byte("{}")...), []byte(strings.Repeat(" ",2049)), []byte("[]")} {
		if _, err := parseAdmission(input); err == nil { t.Fatal("invalid envelope accepted") }
	}
}
