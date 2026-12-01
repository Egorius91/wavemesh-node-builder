package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Windows loopback HTTP contract only. This dialer supplies NO Linux PID proof.
// Native CLI/parent-pipe wiring is a separate contract; no native proof here.
type panelFixture struct {
	mu           sync.Mutex
	paths        []string
	posts        int
	credential   Credentials
	csrfReply    string
	loginReply   string
	listReply    string
	redirect     bool
	html         bool
	drop         bool
	validRequest bool
}

func panelCredential(t *testing.T) ([]byte, PrivateProtocol, Credentials) {
	t.Helper()
	credential, err := generate(strings.Repeat("a", 64), bytes.NewReader(bytes.Repeat([]byte{7}, 48)))
	if err != nil {
		t.Fatal("synthetic generation refused")
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		t.Fatal("synthetic encoding refused")
	}
	return raw, PrivateProtocol{Schema: 1, Operation: credential.Operation, Username: credential.Username, Bcrypt: credential.Bcrypt}, credential
}

func requirePanelFailureStage(t *testing.T, err error, want int) {
	t.Helper()
	var stage panelHTTPStageError
	if !errors.As(err, &stage) || stage.stage != want {
		t.Fatal("fixed public HTTP failure stage missing")
	}
}

func (f *panelFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, r.URL.Path)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))
	switch r.URL.Path {
	case "/csrf-token":
		http.SetCookie(w, &http.Cookie{Name: "synthetic-session", Value: "csrf", Path: "/", HttpOnly: true})
		if f.redirect {
			w.Header().Set("Location", "/must-not-follow")
			w.WriteHeader(http.StatusFound)
			return
		}
		if f.html {
			w.Header().Set("Content-Type", "text/html")
		}
		reply := f.csrfReply
		if reply == "" {
			reply = `{"success":true,"obj":"` + token + `"}`
		}
		w.Write([]byte(reply))
	case "/login":
		f.posts++
		cookie, err := r.Cookie("synthetic-session")
		parse := r.ParseForm()
		f.validRequest = r.Method == http.MethodPost && err == nil && cookie.Value == "csrf" && parse == nil &&
			r.Header.Get("X-CSRF-Token") == token && r.Form.Get("username") == f.credential.Username &&
			r.Form.Get("password") == f.credential.Password && len(r.Form) == 2 && r.Header.Get("Idempotency-Key") == ""
		if f.drop {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		if !f.validRequest {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "synthetic-session", Value: "logged-in", Path: "/", HttpOnly: true})
		reply := f.loginReply
		if reply == "" {
			reply = `{"success":true,"msg":"synthetic success","obj":null}`
		}
		w.Write([]byte(reply))
	case "/panel/api/inbounds/list":
		cookie, err := r.Cookie("synthetic-session")
		if err != nil || cookie.Value != "logged-in" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		reply := f.listReply
		if reply == "" {
			reply = `{"success":true,"obj":[]}`
		}
		w.Write([]byte(reply))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func startPanelFixture(t *testing.T, f *panelFixture) (int, privatePeerDialer) {
	t.Helper()
	server := httptest.NewUnstartedServer(f)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("synthetic listener unavailable")
	}
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	port := listener.Addr().(*net.TCPAddr).Port
	return port, func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp4" || address != net.JoinHostPort("127.0.0.1", strconv.Itoa(port)) {
			return nil, errors.New("synthetic address refused")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
}

func TestPanelHTTPPrivateCSRFLoginAndSessionList(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential}
	port, dial := startPanelFixture(t, f)
	proof, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
	if err != nil || proof.Status != "PRIVATE_PANEL_CSRF_LOGIN_EMPTY_INBOUNDS_VERIFIED" || proof.Requests != 3 || proof.LoginPosts != 1 || proof.CredentialWrites != 0 {
		t.Fatal("private synthetic HTTP sequence not accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.paths, ",") != "/csrf-token,/login,/panel/api/inbounds/list" || f.posts != 1 || !f.validRequest {
		t.Fatal("unexpected private HTTP request sequence")
	}
	encoded, _ := json.Marshal(proof)
	for _, private := range []string{credential.Username, credential.Password, credential.Bcrypt, "synthetic-session", "logged-in"} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Fatal("private value escaped public proof")
		}
	}
}

func TestPanelHTTPOriginalProjectionMismatchStopsBeforeNetwork(t *testing.T) {
	raw, expected, _ := panelCredential(t)
	defer clear(raw)
	expected.Bcrypt = strings.Repeat("x", 60)
	calls := 0
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("must not dial")
	}
	if _, err := loginOriginalPanel(context.Background(), raw, expected, 2053, dial); err == nil || calls != 0 {
		t.Fatal("foreign private record reached network")
	}
}

func TestPanelHTTPMissingPeerAdmissionOrInvalidPortStopsBeforeNetwork(t *testing.T) {
	raw, expected, _ := panelCredential(t)
	defer clear(raw)
	for _, port := range []int{0, 80, 65536} {
		calls := 0
		dial := func(context.Context, string, string) (net.Conn, error) {
			calls++
			return nil, errors.New("must not dial")
		}
		if _, err := loginOriginalPanel(context.Background(), raw, expected, port, dial); err == nil || calls != 0 {
			t.Fatal("bad port reached network")
		}
	}
	if _, err := loginOriginalPanel(context.Background(), raw, expected, 2053, nil); err == nil {
		t.Fatal("missing private peer dialer accepted")
	}
}

func TestPanelHTTPRejectsInvalidCSRFBeforeCredentialPOST(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	for _, reply := range []string{`{"success":false}`, `{"success":true,"obj":"bad"}`, `{"success":true,"obj":{"token":"bad"}}`,
		`{"success":true,"success":true,"obj":"bad"}`, `{"success":true,"obj":null}`, `{"success":true} {}`, `<html>private sentinel</html>`} {
		f := &panelFixture{credential: credential, csrfReply: reply}
		port, dial := startPanelFixture(t, f)
		_, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
		if err == nil {
			t.Fatal("invalid CSRF response accepted")
		}
		requirePanelFailureStage(t, err, 74)
		f.mu.Lock()
		posts := f.posts
		requests := len(f.paths)
		f.mu.Unlock()
		if posts != 0 || requests != 1 {
			t.Fatal("credential POST followed invalid CSRF")
		}
	}
}

func TestPanelHTTPRedirectIsNeverFollowed(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential, redirect: true}
	port, dial := startPanelFixture(t, f)
	if _, err := loginOriginalPanel(context.Background(), raw, expected, port, dial); err == nil {
		t.Fatal("redirect accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paths) != 1 || f.posts != 0 {
		t.Fatal("redirect triggered another request")
	}
}

func TestPanelHTTPHTMLRefusesBeforeCredentialPOST(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential, html: true}
	port, dial := startPanelFixture(t, f)
	if _, err := loginOriginalPanel(context.Background(), raw, expected, port, dial); err == nil {
		t.Fatal("HTML response accepted")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 0 {
		t.Fatal("HTML response reached credential POST")
	}
}

func TestPanelHTTPLoginFailureHasNoRetryOrProtectedGET(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential, loginReply: `{"success":false,"msg":"synthetic private failure"}`}
	port, dial := startPanelFixture(t, f)
	_, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
	if err == nil || strings.Contains(err.Error(), "synthetic private failure") {
		t.Fatal("private failure escaped or was accepted")
	}
	requirePanelFailureStage(t, err, 75)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 1 || len(f.paths) != 2 {
		t.Fatal("login failure was retried")
	}
}

func TestPanelHTTPLostPOSTReplyIsNeverAutomaticallyReplayed(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential, drop: true}
	port, dial := startPanelFixture(t, f)
	_, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
	if err == nil {
		t.Fatal("lost POST reply accepted")
	}
	requirePanelFailureStage(t, err, 75)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 1 || len(f.paths) != 2 {
		t.Fatal("lost POST was replayed")
	}
}

func TestPanelHTTPProtectedListMustBeEmptyArray(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	for _, reply := range []string{`{"success":false}`, `{"success":true,"obj":null}`, `{"success":true,"obj":[{"id":1}]}`, `{"success":true,"obj":{}}`} {
		f := &panelFixture{credential: credential, listReply: reply}
		port, dial := startPanelFixture(t, f)
		_, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
		if err == nil {
			t.Fatal("nonempty or invalid protected list accepted")
		}
		requirePanelFailureStage(t, err, 76)
		f.mu.Lock()
		posts := f.posts
		requests := len(f.paths)
		f.mu.Unlock()
		if posts != 1 || requests != 3 {
			t.Fatal("protected GET failure changed login count")
		}
	}
}

func TestPanelHTTPPrivatePeerRefusalDoesNotSendRequest(t *testing.T) {
	raw, expected, credential := panelCredential(t)
	defer clear(raw)
	f := &panelFixture{credential: credential}
	port, _ := startPanelFixture(t, f)
	calls := 0
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("synthetic private kernel details")
	}
	_, err := loginOriginalPanel(context.Background(), raw, expected, port, dial)
	if err == nil || strings.Contains(err.Error(), "kernel details") || calls != 1 {
		t.Fatal("peer refusal leaked or was retried")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.paths) != 0 {
		t.Fatal("request sent before private peer proof")
	}
}

func TestPanelHTTPResponseParserRejectsDuplicateUnknownAndOversizedFields(t *testing.T) {
	for _, raw := range []string{`{"success":true,"success":true}`, `{"success":true,"password":"synthetic"}`, `{"success":1}`,
		`{"success":true,"msg":null}`, `[]`, `{"success":true}` + strings.Repeat(" ", 65536)} {
		if _, err := strictPanelMessage([]byte(raw)); err == nil {
			t.Fatal("unsafe response envelope accepted")
		}
	}
}
