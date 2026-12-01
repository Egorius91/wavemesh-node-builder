//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func digest(raw []byte) string {
	value := sha256.Sum256(raw)
	return hex.EncodeToString(value[:])
}

func privateDescriptor(file *os.File, regular bool) bool {
	info, err := file.Stat()
	if err != nil { return false }
	value, ok := info.Sys().(*syscall.Stat_t)
	if !ok || value.Uid != 0 || value.Gid != 0 { return false }
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || (flags & syscall.O_ACCMODE != syscall.O_WRONLY && flags & syscall.O_ACCMODE != syscall.O_RDWR) { return false }
	if regular {
		return flags & syscall.O_APPEND == 0 &&
			info.Mode().IsRegular() && info.Mode().Perm() == 0600 && value.Nlink == 1 && info.Size() == 0
	}
	return info.Mode() & os.ModeNamedPipe != 0 && info.Mode().Perm() == 0600
}

func ownedPath(path string, synthetic bool, operation string) bool {
	var expected string
	if synthetic {
		expected = "/tmp/wm-edis-private-seed-" + operation + "/admin.json"
	} else {
		expected = "/etc/wavemesh/x-ui/admin.json"
	}
	if path != expected || filepath.Clean(path) != path { return false }
	parent := filepath.Dir(path)
	for current := parent; current != "/"; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil || !info.IsDir() || info.Mode() & os.ModeSymlink != 0 { return false }
		value, ok := info.Sys().(*syscall.Stat_t)
		if !ok || value.Uid != 0 || value.Gid != 0 || info.Mode().Perm() & 0022 != 0 { return false }
		if current == parent && info.Mode().Perm() != 0700 { return false }
		// /tmp is the conventional shared parent of an isolated synthetic fixture.
		if synthetic && filepath.Dir(current) == "/tmp" { break }
	}
	return true
}

func execute() int {
	if os.Geteuid() != 0 { return 64 }
	limited := io.LimitReader(os.Stdin, 2049)
	raw, err := io.ReadAll(limited)
	if err != nil || len(raw) > 2048 { return 64 }
	admission, err := parseAdmission(raw)
	if err != nil { return 64 }
	synthetic := admission.Mode == "synthetic-offline"
	machine, err := os.ReadFile("/etc/machine-id")
	if err != nil || digest([]byte(strings.TrimSpace(string(machine)))) != admission.Machine { return 64 }
	hostname, err := os.Hostname()
	if err != nil || digest([]byte(hostname)) != admission.Hostname { return 64 }
	if synthetic && hostname != "wm-local-test" { return 64 }
	if !synthetic && hostname == "wm-local-test" { return 64 }
	// Outer operator owns the new admission/intent and O_EXCL allocation. A reused
	// or partially written descriptor is STOP; this worker never regenerates it.
	credentialFile := os.NewFile(uintptr(admission.CredentialFD), "private-credential")
	privatePipe := os.NewFile(uintptr(admission.ProtocolFD), "private-protocol")
	if credentialFile == nil || privatePipe == nil { return 64 }
	defer credentialFile.Close()
	defer privatePipe.Close()
	if !privateDescriptor(credentialFile, true) || !privateDescriptor(privatePipe, false) { return 64 }
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(admission.CredentialFD))
	if err != nil || !ownedPath(path, synthetic, admission.Operation) { return 64 }
	credential, err := generate(admission.Operation, rand.Reader)
	if err != nil { return 70 }
	encoded, err := json.Marshal(credential)
	if err != nil { return 70 }
	encoded = append(encoded, '\n')
	if count, err := credentialFile.Write(encoded); err != nil || count != len(encoded) { return 75 }
	if credentialFile.Sync() != nil { return 75 }
	// Durable parent entry and unchanged pathname custody precede any success.
	parent, err := os.OpenFile(filepath.Dir(path), syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW, 0)
	if err != nil { return 75 }
	if err := parent.Sync(); err != nil { parent.Close(); return 75 }
	if parent.Close() != nil { return 75 }
	before, err := credentialFile.Stat()
	if err != nil { return 75 }
	statAfter, ok := before.Sys().(*syscall.Stat_t)
	if !ok || statAfter.Uid != 0 || statAfter.Gid != 0 || statAfter.Nlink != 1 ||
		!before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() != int64(len(encoded)) { return 75 }
	after, err := os.Lstat(path)
	if err != nil || after.Mode() & os.ModeSymlink != 0 || !os.SameFile(before, after) { return 75 }
	encodedProtocol, err := protocol(credential)
	if err != nil { return 75 }
	encodedProtocol = append(encodedProtocol, '\n')
	if count, err := privatePipe.Write(encodedProtocol); err != nil || count != len(encodedProtocol) { return 75 }
	return 0
}
