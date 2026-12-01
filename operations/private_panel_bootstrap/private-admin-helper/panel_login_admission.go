package main

import (
	"bytes"
	"encoding/json"
	"io"
)

type PanelLoginAdmission struct {
	Schema       int             `json:"schema"`
	Operation    string          `json:"operationSha256"`
	Machine      string          `json:"machineSha256"`
	Hostname     string          `json:"hostnameSha256"`
	Mode         string          `json:"mode"`
	CredentialFD int             `json:"credentialFd"`
	ChallengeFD  int             `json:"challengeFd"`
	ApprovalFD   int             `json:"approvalFd"`
	LockFD       int             `json:"lockFd"`
	ParentPID    int             `json:"parentPid"`
	Port         int             `json:"port"`
	Expected     PrivateProtocol `json:"expectedProjection"`
}

func uniquePanelObject(raw []byte, keys []string) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, panelHTTPRefused()
	}
	allowed := make(map[string]bool)
	for _, key := range keys {
		allowed[key] = true
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, panelHTTPRefused()
	}
	values := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || !allowed[key] {
			return nil, panelHTTPRefused()
		}
		if _, present := values[key]; present {
			return nil, panelHTTPRefused()
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, panelHTTPRefused()
		}
		values[key] = value
	}
	last, err := d.Token()
	if err != nil || last != json.Delim('}') || len(values) != len(keys) {
		return nil, panelHTTPRefused()
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return nil, panelHTTPRefused()
	}
	return values, nil
}

func parsePanelLoginAdmission(raw []byte) (PanelLoginAdmission, error) {
	values, err := uniquePanelObject(raw, []string{"schema", "operationSha256", "machineSha256", "hostnameSha256", "mode",
		"credentialFd", "challengeFd", "approvalFd", "lockFd", "parentPid", "port", "expectedProjection"})
	if err != nil {
		return PanelLoginAdmission{}, panelHTTPRefused()
	}
	if _, err := uniquePanelObject(values["expectedProjection"], []string{"schema", "operationSha256", "username", "bcrypt"}); err != nil {
		return PanelLoginAdmission{}, panelHTTPRefused()
	}
	var a PanelLoginAdmission
	if json.Unmarshal(raw, &a) != nil || a.Schema != 1 || !validDigest(a.Operation) || !validDigest(a.Machine) || !validDigest(a.Hostname) ||
		(a.Mode != "synthetic-offline" && a.Mode != "edis-component") || a.Mode == "edis-component" && a.Hostname != edisHostnameSHA256 ||
		a.Expected.Schema != 1 || a.Expected.Operation != a.Operation || len(a.Expected.Username) > 64 || len(a.Expected.Bcrypt) != 60 ||
		a.ParentPID <= 0 || a.Port < 1024 || a.Port > 65535 {
		return PanelLoginAdmission{}, panelHTTPRefused()
	}
	seen := make(map[int]bool)
	for _, fd := range []int{a.CredentialFD, a.ChallengeFD, a.ApprovalFD, a.LockFD} {
		if fd < 3 || fd > 4096 || seen[fd] {
			return PanelLoginAdmission{}, panelHTTPRefused()
		}
		seen[fd] = true
	}
	return a, nil
}
