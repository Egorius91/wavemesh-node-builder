package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
)

type PrivatePeerChallenge struct {
	Schema     int `json:"schema"`
	Ordinal    int `json:"ordinal"`
	ClientPort int `json:"clientPort"`
	ServerPort int `json:"serverPort"`
}

// Every fresh TCP connection remains silent until the retained native Python
// owner proves its accepted server FD/4-tuple belongs to the expected panel PID.
// The parent supplies one G byte on a private anonymous pipe for that connection.
// A public JSON challenge is metadata, never evidence of kernel ownership itself.
func parentGatedPanelDialer(port int, challenge io.Writer, approval io.Reader, dial privatePeerDialer) privatePeerDialer {
	ordinal := 0
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	return func(ctx context.Context, network, target string) (net.Conn, error) {
		if ctx.Err() != nil || port < 1024 || port > 65535 || network != "tcp4" || target != address || ordinal >= 3 || challenge == nil || approval == nil || dial == nil {
			return nil, panelHTTPRefused()
		}
		ordinal++
		conn, err := dial(ctx, "tcp4", address)
		if err != nil {
			return nil, panelHTTPRefused()
		}
		accepted := false
		defer func() {
			if !accepted {
				conn.Close()
			}
		}()
		local, ok := conn.LocalAddr().(*net.TCPAddr)
		if !ok || !local.IP.Equal(net.IPv4(127, 0, 0, 1)) || local.Port <= 0 || local.Port > 65535 {
			return nil, panelHTTPRefused()
		}
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || !remote.IP.Equal(net.IPv4(127, 0, 0, 1)) || remote.Port != port {
			return nil, panelHTTPRefused()
		}
		value, err := json.Marshal(PrivatePeerChallenge{Schema: 1, Ordinal: ordinal, ClientPort: local.Port, ServerPort: port})
		if err != nil {
			return nil, panelHTTPRefused()
		}
		value = append(value, '\n')
		if n, err := challenge.Write(value); err != nil || n != len(value) {
			return nil, panelHTTPRefused()
		}
		answer := make(chan bool, 1)
		go func() {
			var token [1]byte
			n, err := io.ReadFull(approval, token[:])
			answer <- err == nil && n == 1 && token[0] == 'G'
		}()
		select {
		case ok := <-answer:
			if !ok {
				return nil, panelHTTPRefused()
			}
		case <-ctx.Done():
			return nil, panelHTTPRefused()
		}
		if ctx.Err() != nil {
			return nil, panelHTTPRefused()
		}
		accepted = true
		return conn, nil
	}
}
