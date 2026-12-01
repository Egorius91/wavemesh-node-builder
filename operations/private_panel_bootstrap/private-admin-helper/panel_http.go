package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The native caller must supply a dialer that proves the established server
// socket belongs to the admitted panel PID BEFORE returning the connection.
// There is deliberately no default dialer. The native CLI uses private parent
// approvals; its including owner must enforce the actual Linux peer proof.
type privatePeerDialer func(context.Context, string, string) (net.Conn, error)

type PrivateLoginProof struct {
	Status           string `json:"status"`
	Requests         int    `json:"requests"`
	LoginPosts       int    `json:"loginPosts"`
	CredentialWrites int    `json:"credentialWrites"`
}

func panelHTTPRefused() error { return errors.New("private panel HTTP verification refused") }

// Fixed public phase only. Never include a response, token, cookie, URL error or
// credential value. Distinguishes native failures without exporting private logs.
type panelHTTPStageError struct{ stage int }

func (e panelHTTPStageError) Error() string { return "private panel HTTP verification refused" }

func strictPanelMessage(raw []byte) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 65536 {
		return nil, panelHTTPRefused()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return nil, panelHTTPRefused()
	}
	result := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || (key != "success" && key != "obj" && key != "msg") {
			return nil, panelHTTPRefused()
		}
		if _, present := result[key]; present {
			return nil, panelHTTPRefused()
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, panelHTTPRefused()
		}
		result[key] = value
	}
	last, err := d.Token()
	if err != nil || last != json.Delim('}') {
		return nil, panelHTTPRefused()
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return nil, panelHTTPRefused()
	}
	if !bytes.Equal(bytes.TrimSpace(result["success"]), []byte("true")) {
		return nil, panelHTTPRefused()
	}
	if msg, present := result["msg"]; present {
		var text string
		if bytes.Equal(bytes.TrimSpace(msg), []byte("null")) || json.Unmarshal(msg, &text) != nil {
			return nil, panelHTTPRefused()
		}
	}
	return result, nil
}

func originalForPanelLogin(raw []byte, expected PrivateProtocol) (Credentials, error) {
	projection, err := existingProtocol(raw, expected.Operation)
	if err != nil {
		return Credentials{}, panelHTTPRefused()
	}
	want, err := json.Marshal(expected)
	if err != nil || !bytes.Equal(projection, want) {
		return Credentials{}, panelHTTPRefused()
	}
	var credential Credentials
	if json.Unmarshal(raw, &credential) != nil {
		return Credentials{}, panelHTTPRefused()
	}
	return credential, nil
}

// The raw credential and all cookie/token/response contents stay in this helper's
// memory. Only the fixed public proof escapes. No redirect, proxy, DNS, raw error,
// reused connection, idempotency key or POST replay is permitted.
func loginOriginalPanel(ctx context.Context, raw []byte, expected PrivateProtocol, port int, dial privatePeerDialer) (PrivateLoginProof, error) {
	credential, err := originalForPanelLogin(raw, expected)
	if err != nil || port < 1024 || port > 65535 || dial == nil {
		return PrivateLoginProof{}, panelHTTPRefused()
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	origin := "http://" + address
	jar, err := cookiejar.New(nil)
	if err != nil {
		return PrivateLoginProof{}, panelHTTPRefused()
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(c context.Context, network, target string) (net.Conn, error) {
			if network != "tcp" || target != address {
				return nil, panelHTTPRefused()
			}
			conn, err := dial(c, "tcp4", address)
			if err != nil {
				return nil, panelHTTPRefused()
			}
			return conn, nil
		}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request := func(method, path, form, token string) (map[string]json.RawMessage, error) {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader(form)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, body)
		if err != nil {
			return nil, panelHTTPRefused()
		}
		req.GetBody = nil
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cache-Control", "no-store")
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-CSRF-Token", token)
		}
		response, err := client.Do(req)
		if err != nil {
			return nil, panelHTTPRefused()
		}
		defer response.Body.Close()
		contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if response.StatusCode != http.StatusOK || err != nil || contentType != "application/json" || response.Header.Get("Content-Encoding") != "" {
			return nil, panelHTTPRefused()
		}
		data, err := io.ReadAll(io.LimitReader(response.Body, 65537))
		defer clear(data)
		if err != nil {
			return nil, panelHTTPRefused()
		}
		return strictPanelMessage(data)
	}
	csrf, err := request(http.MethodGet, "/csrf-token", "", "")
	if err != nil {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 74}
	}
	var token string
	if json.Unmarshal(csrf["obj"], &token) != nil {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 74}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 74}
	}
	clear(decoded)
	form := url.Values{"username": {credential.Username}, "password": {credential.Password}}.Encode()
	_, err = request(http.MethodPost, "/login", form, token)
	if err != nil {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 75}
	}
	list, err := request(http.MethodGet, "/panel/api/inbounds/list", "", "")
	if err != nil {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 76}
	}
	if !bytes.Equal(bytes.TrimSpace(list["obj"]), []byte("[]")) {
		return PrivateLoginProof{}, panelHTTPStageError{stage: 76}
	}
	return PrivateLoginProof{Status: "PRIVATE_PANEL_CSRF_LOGIN_EMPTY_INBOUNDS_VERIFIED", Requests: 3, LoginPosts: 1, CredentialWrites: 0}, nil
}
