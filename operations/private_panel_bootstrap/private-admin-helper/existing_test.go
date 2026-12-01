package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

func storedSynthetic(t *testing.T) (Credentials, []byte) {
	t.Helper()
	value, err := generate(binding,rand.Reader)
	if err != nil { t.Fatal("synthetic generation failed") }
	raw, err := json.Marshal(value)
	if err != nil { t.Fatal("synthetic marshal failed") }
	return value,raw
}

func TestExistingRecordReturnsOnlyOriginalPrivateProjection(t *testing.T) {
	value,raw := storedSynthetic(t)
	before := append([]byte(nil),raw...)
	result,err := existingProtocol(raw,binding)
	expected,_ := protocol(value)
	if err != nil || !bytes.Equal(result,expected) || !bytes.Equal(raw,before) { t.Fatal("original private projection changed") }
	if bytes.Contains(result,[]byte(value.Password)) || bytes.Contains(result,[]byte(`"password"`)) { t.Fatal("password reached parent protocol") }
	second,err := existingProtocol(raw,binding)
	if err != nil || !bytes.Equal(result,second) { t.Fatal("reader generated a replacement") }
}

func TestExistingRecordRejectsDifferentOperation(t *testing.T) {
	_,raw := storedSynthetic(t)
	for _, operation := range []string{strings.Repeat("a",64),"",strings.Repeat("A",64)} {
		result,err := existingProtocol(raw,operation)
		if err == nil || result != nil { t.Fatal("foreign operation admitted") }
	}
}

func TestExistingRecordRequiresMatchingPanelBcryptPair(t *testing.T) {
	value,_ := storedSynthetic(t)
	other,_ := storedSynthetic(t)
	for _, change := range []func(*Credentials){
		func(c *Credentials){ c.Password=other.Password },
		func(c *Credentials){ c.Bcrypt="$2a$11$"+c.Bcrypt[7:] },
		func(c *Credentials){ c.Username="foreign" },
		func(c *Credentials){ c.Schema=2 },
		func(c *Credentials){ c.Password="invalid" },
	} {
		altered := value; change(&altered); raw,_ := json.Marshal(altered)
		result,err := existingProtocol(raw,binding)
		if err == nil || result != nil { t.Fatal("changed or mismatched private record admitted") }
	}
}

func TestExistingRecordRejectsDuplicatesUnknownFieldsAndTrailingData(t *testing.T) {
	_,raw := storedSynthetic(t)
	for _, candidate := range [][]byte{
		append(append([]byte(nil),raw[:len(raw)-1]...),[]byte(`,"schema":1}`)...),
		append(append([]byte(nil),raw[:len(raw)-1]...),[]byte(`,"extra":"synthetic"}`)...),
		append(append([]byte(nil),raw...),[]byte(`{}`)...),
		[]byte(`{"schema":1}`), []byte(`null`), []byte(`[]`),
	} {
		result,err := existingProtocol(candidate,binding)
		if err == nil || result != nil { t.Fatal("malformed private record admitted") }
	}
}

func TestExistingRecordBoundsAndErrorsDoNotDisclosePayload(t *testing.T) {
	value,raw := storedSynthetic(t)
	for _, candidate := range [][]byte{nil,bytes.Repeat([]byte("x"),2049),[]byte(`{"password":"synthetic sensitive value"}`)} {
		result,err := existingProtocol(candidate,binding)
		if err == nil || result != nil || err.Error() != "original private record refused" { t.Fatal("unexpected private diagnostic") }
	}
	result,err := existingProtocol(raw,strings.Repeat("f",64))
	if result != nil || err == nil || strings.Contains(err.Error(),value.Password) { t.Fatal("private value reached error") }
}
