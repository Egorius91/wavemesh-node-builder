package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type peerConn struct {
	local, remote  *net.TCPAddr
	writes, closes int
}

func (c *peerConn) Read(p []byte) (int, error)       { return 0, io.EOF }
func (c *peerConn) Write(p []byte) (int, error)      { c.writes++; return len(p), nil }
func (c *peerConn) Close() error                     { c.closes++; return nil }
func (c *peerConn) LocalAddr() net.Addr              { return c.local }
func (c *peerConn) RemoteAddr() net.Addr             { return c.remote }
func (c *peerConn) SetDeadline(time.Time) error      { return nil }
func (c *peerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *peerConn) SetWriteDeadline(time.Time) error { return nil }
func peerConnection() *peerConn {
	return &peerConn{local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 49877}, remote: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 21553}}
}

type approvalCheck struct {
	t         *testing.T
	challenge *bytes.Buffer
	conn      *peerConn
}

func (a *approvalCheck) Read(p []byte) (int, error) {
	a.t.Helper()
	if a.challenge.Len() == 0 || a.conn.writes != 0 {
		a.t.Error("private peer not challenged before request")
	}
	p[0] = 'G'
	return 1, nil
}

type shortChallenge struct{}

func (shortChallenge) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestPanelPeerChallengePrecedesAllHTTPBytes(t *testing.T) {
	conn := peerConnection()
	var challenge bytes.Buffer
	approval := &approvalCheck{t: t, challenge: &challenge, conn: conn}
	dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	got, err := parentGatedPanelDialer(21553, &challenge, approval, dial)(context.Background(), "tcp4", "127.0.0.1:21553")
	if err != nil || got != conn || conn.closes != 0 || conn.writes != 0 {
		t.Fatal("private peer handshake failed")
	}
	var proof PrivatePeerChallenge
	if json.Unmarshal(bytes.TrimSpace(challenge.Bytes()), &proof) != nil || proof != (PrivatePeerChallenge{Schema: 1, Ordinal: 1, ClientPort: 49877, ServerPort: 21553}) {
		t.Fatal("unexpected public peer challenge")
	}
	got.Close()
}

func TestPanelPeerWrongApprovalOrEOFClosesSilentConnection(t *testing.T) {
	for _, answer := range []string{"", "X"} {
		conn := peerConnection()
		var challenge bytes.Buffer
		dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
		if _, err := parentGatedPanelDialer(21553, &challenge, strings.NewReader(answer), dial)(context.Background(), "tcp4", "127.0.0.1:21553"); err == nil || conn.closes != 1 || conn.writes != 0 {
			t.Fatal("unapproved connection was not closed silently")
		}
	}
}

func TestPanelPeerFixedIPv4TupleAndAddressRequired(t *testing.T) {
	for _, change := range []func(*peerConn){func(c *peerConn) { c.local.IP = net.IPv4(0, 0, 0, 0) }, func(c *peerConn) { c.local.Port = 0 },
		func(c *peerConn) { c.remote.IP = net.IPv4(127, 0, 0, 2) }, func(c *peerConn) { c.remote.Port++ }} {
		conn := peerConnection()
		change(conn)
		var challenge bytes.Buffer
		dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
		if _, err := parentGatedPanelDialer(21553, &challenge, strings.NewReader("G"), dial)(context.Background(), "tcp4", "127.0.0.1:21553"); err == nil || conn.closes != 1 || challenge.Len() != 0 {
			t.Fatal("foreign connection reached approval")
		}
	}
	calls := 0
	dial := func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, errors.New("must not dial")
	}
	for _, target := range []string{"localhost:21553", "127.0.0.1:21554", "127.0.0.2:21553"} {
		var challenge bytes.Buffer
		if _, err := parentGatedPanelDialer(21553, &challenge, strings.NewReader("G"), dial)(context.Background(), "tcp4", target); err == nil {
			t.Fatal("foreign address accepted")
		}
	}
	if calls != 0 {
		t.Fatal("foreign address reached dial")
	}
}

func TestPanelPeerChallengeWriteLossClosesBeforeHTTP(t *testing.T) {
	conn := peerConnection()
	dial := func(context.Context, string, string) (net.Conn, error) { return conn, nil }
	if _, err := parentGatedPanelDialer(21553, shortChallenge{}, strings.NewReader("G"), dial)(context.Background(), "tcp4", "127.0.0.1:21553"); err == nil || conn.closes != 1 || conn.writes != 0 {
		t.Fatal("partial challenge reached HTTP")
	}
}

func TestPanelPeerAtMostThreeIndividuallyApprovedConnections(t *testing.T) {
	var challenge bytes.Buffer
	calls := 0
	dial := func(context.Context, string, string) (net.Conn, error) { calls++; return peerConnection(), nil }
	gate := parentGatedPanelDialer(21553, &challenge, strings.NewReader("GGG"), dial)
	for i := 0; i < 3; i++ {
		conn, err := gate(context.Background(), "tcp4", "127.0.0.1:21553")
		if err != nil {
			t.Fatal("approved connection refused")
		}
		conn.Close()
	}
	if _, err := gate(context.Background(), "tcp4", "127.0.0.1:21553"); err == nil || calls != 3 {
		t.Fatal("fourth connection was attempted")
	}
	decoder := json.NewDecoder(&challenge)
	for i := 1; i <= 3; i++ {
		var v PrivatePeerChallenge
		if decoder.Decode(&v) != nil || v.Ordinal != i {
			t.Fatal("nonsequential challenge")
		}
	}
}

func TestPanelPeerCancelledContextCannotDial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var challenge bytes.Buffer
	calls := 0
	dial := func(context.Context, string, string) (net.Conn, error) { calls++; return peerConnection(), nil }
	if _, err := parentGatedPanelDialer(21553, &challenge, strings.NewReader("G"), dial)(ctx, "tcp4", "127.0.0.1:21553"); err == nil || calls != 0 {
		t.Fatal("cancelled peer dial was attempted")
	}
}

func TestPanelLoginAdmissionStrictPrivateProjectionAndDescriptors(t *testing.T) {
	_, projection, _ := panelCredential(t)
	a := PanelLoginAdmission{Schema: 1, Operation: projection.Operation, Machine: strings.Repeat("b", 64), Hostname: strings.Repeat("c", 64),
		Mode: "synthetic-offline", CredentialFD: 3, ChallengeFD: 4, ApprovalFD: 5, LockFD: 6, ParentPID: 123, Port: 21553, Expected: projection}
	raw, _ := json.Marshal(a)
	if _, err := parsePanelLoginAdmission(raw); err != nil {
		t.Fatal("valid private login admission refused")
	}
	for _, alter := range []func(*PanelLoginAdmission){func(v *PanelLoginAdmission) { v.LockFD = v.CredentialFD }, func(v *PanelLoginAdmission) { v.ApprovalFD = 0 },
		func(v *PanelLoginAdmission) { v.ParentPID = 0 }, func(v *PanelLoginAdmission) { v.Expected.Operation = strings.Repeat("f", 64) },
		func(v *PanelLoginAdmission) { v.Port = 80 }, func(v *PanelLoginAdmission) { v.Mode = "edis-component" }} {
		bad := a
		alter(&bad)
		encoded, _ := json.Marshal(bad)
		if _, err := parsePanelLoginAdmission(encoded); err == nil {
			t.Fatal("foreign or ambiguous login admission accepted")
		}
	}
}

func TestPanelLoginAdmissionDuplicateUnknownAndMissingFieldsRefused(t *testing.T) {
	_, projection, _ := panelCredential(t)
	a := PanelLoginAdmission{Schema: 1, Operation: projection.Operation, Machine: strings.Repeat("b", 64), Hostname: strings.Repeat("c", 64),
		Mode: "synthetic-offline", CredentialFD: 3, ChallengeFD: 4, ApprovalFD: 5, LockFD: 6, ParentPID: 123, Port: 21553, Expected: projection}
	raw, _ := json.Marshal(a)
	for _, bad := range []string{string(raw[:len(raw)-1]) + `,"schema":1}`, string(raw[:len(raw)-1]) + `,"password":"synthetic"}`,
		strings.Replace(string(raw), `"parentPid":123,`, "", 1), strings.Replace(string(raw), `"bcrypt":`, `"schema":1,"bcrypt":`, 1)} {
		if _, err := parsePanelLoginAdmission([]byte(bad)); err == nil {
			t.Fatal("ambiguous private input accepted")
		}
	}
}
