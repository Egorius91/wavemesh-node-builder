package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const edisHostnameSHA256 = "7ff038818d1468d0c94ab26af54097e1e965744c0be3af7b31bbf69eed4e043d"

type Admission struct {
	Operation    string `json:"operationSha256"`
	Machine      string `json:"machineSha256"`
	Hostname     string `json:"hostnameSha256"`
	Mode         string `json:"mode"`
	CredentialFD int    `json:"credentialFd"`
	ProtocolFD   int    `json:"protocolFd"`
}

func parseAdmission(raw []byte) (Admission, error) {
	refused := errors.New("public admission refused")
	if len(raw) > 2048 { return Admission{}, refused }
	allowed := map[string]bool{"operationSha256":true,"machineSha256":true,"hostnameSha256":true,
		"mode":true,"credentialFd":true,"protocolFd":true}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') { return Admission{}, refused }
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] || seen[key] { return Admission{}, refused }
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil { return Admission{}, refused }
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || len(seen) != len(allowed) { return Admission{}, refused }
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF { return Admission{}, refused }
	var admission Admission
	if json.Unmarshal(raw, &admission) != nil { return Admission{}, refused }
	if !validDigest(admission.Operation) || !validDigest(admission.Machine) || !validDigest(admission.Hostname) { return Admission{}, refused }
	if admission.Mode != "synthetic-offline" && admission.Mode != "edis-component" { return Admission{}, refused }
	if admission.Mode == "edis-component" && admission.Hostname != edisHostnameSHA256 { return Admission{}, refused }
	if admission.CredentialFD < 3 || admission.CredentialFD > 4096 || admission.ProtocolFD < 3 ||
		admission.ProtocolFD > 4096 || admission.CredentialFD == admission.ProtocolFD { return Admission{}, refused }
	return admission, nil
}
