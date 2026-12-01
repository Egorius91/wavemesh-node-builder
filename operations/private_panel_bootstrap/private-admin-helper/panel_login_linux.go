//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func privateLoginReadPipe(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	value, ok := info.Sys().(*syscall.Stat_t)
	if !ok || value.Uid != 0 || value.Gid != 0 || info.Mode()&os.ModeNamedPipe == 0 || info.Mode().Perm() != 0600 {
		return false
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFL, 0)
	return errno == 0 && flags&syscall.O_ACCMODE == syscall.O_RDONLY
}

func executePanelLogin() int {
	if os.Geteuid() != 0 || !privateLoginReadPipe(os.Stdin) {
		return 64
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	if err != nil || len(input) > 4096 {
		return 64
	}
	defer clear(input)
	a, err := parsePanelLoginAdmission(input)
	if err != nil || a.ParentPID != os.Getppid() {
		return 64
	}
	machine, err := os.ReadFile("/etc/machine-id")
	if err != nil || digest([]byte(strings.TrimSpace(string(machine)))) != a.Machine {
		return 64
	}
	hostname, err := os.Hostname()
	if err != nil || digest([]byte(hostname)) != a.Hostname {
		return 64
	}
	synthetic := a.Mode == "synthetic-offline"
	if synthetic && hostname != "wm-local-test" || !synthetic && hostname == "wm-local-test" {
		return 64
	}
	credential := os.NewFile(uintptr(a.CredentialFD), "private-original-record")
	challenge := os.NewFile(uintptr(a.ChallengeFD), "public-peer-challenges")
	approval := os.NewFile(uintptr(a.ApprovalFD), "private-peer-approval")
	lock := os.NewFile(uintptr(a.LockFD), "original-operator-lock")
	if credential == nil || challenge == nil || approval == nil || lock == nil {
		return 64
	}
	defer credential.Close()
	defer challenge.Close()
	defer approval.Close()
	defer lock.Close()
	if !privateDescriptor(challenge, false) || !privateLoginReadPipe(approval) {
		return 64
	}
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(a.CredentialFD))
	if err != nil || !ownedPath(path, synthetic, a.Operation) {
		return 64
	}
	before, err := credential.Stat()
	if err != nil {
		return 64
	}
	info, ok := before.Sys().(*syscall.Stat_t)
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, credential.Fd(), syscall.F_GETFL, 0)
	if !ok || errno != 0 || flags&syscall.O_ACCMODE != syscall.O_RDONLY || info.Uid != 0 || info.Gid != 0 || info.Nlink != 1 ||
		!before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() <= 0 || before.Size() > 2048 {
		return 64
	}
	offset, err := credential.Seek(0, io.SeekCurrent)
	if err != nil || offset != 0 {
		return 64
	}
	lockPath := filepath.Join(filepath.Dir(path), "operator.lock")
	actualLockPath, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(a.LockFD))
	if err != nil || actualLockPath != lockPath {
		return 64
	}
	lockInfo, err := lock.Stat()
	if err != nil {
		return 64
	}
	lockStat, ok := lockInfo.Sys().(*syscall.Stat_t)
	namedLock, err := os.Lstat(lockPath)
	if err != nil || !ok || lockStat.Uid != 0 || lockStat.Gid != 0 || lockStat.Nlink != 1 || !lockInfo.Mode().IsRegular() ||
		lockInfo.Mode().Perm() != 0600 || lockInfo.Size() != 0 || !os.SameFile(lockInfo, namedLock) ||
		syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return 64
	}
	record, err := io.ReadAll(io.LimitReader(credential, 2049))
	if err != nil || len(record) > 2048 {
		return 64
	}
	defer clear(record)
	if _, err := originalForPanelLogin(record, a.Expected); err != nil {
		return 64
	}
	// Recheck the retained record before any HTTP request. The parent separately
	// revalidates the original panel and every accepted server socket/4-tuple.
	unchanged := func() bool {
		after, err := credential.Stat()
		if err != nil {
			return false
		}
		v, ok := after.Sys().(*syscall.Stat_t)
		named, err := os.Lstat(path)
		return err == nil && ok && v.Dev == info.Dev && v.Ino == info.Ino && v.Uid == info.Uid && v.Gid == info.Gid &&
			v.Mode == info.Mode && v.Nlink == info.Nlink && v.Size == info.Size && v.Mtim == info.Mtim && v.Ctim == info.Ctim &&
			named.Mode()&os.ModeSymlink == 0 && os.SameFile(before, named) && a.ParentPID == os.Getppid()
	}
	if !unchanged() {
		return 64
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	_, err = loginOriginalPanel(context.Background(), record, a.Expected, a.Port, parentGatedPanelDialer(a.Port, challenge, approval, dial))
	if err != nil {
		var stage panelHTTPStageError
		if errors.As(err, &stage) {
			return stage.stage
		}
		return 75
	}
	if !unchanged() {
		return 75
	}
	return 0
}
