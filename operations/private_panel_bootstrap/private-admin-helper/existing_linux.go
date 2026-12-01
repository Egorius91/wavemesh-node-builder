//go:build linux

package main

import (
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func executeRead() int {
	if os.Geteuid() != 0 { return 64 }
	raw, err := io.ReadAll(io.LimitReader(os.Stdin,2049))
	if err != nil || len(raw)>2048 { return 64 }
	admission, err := parseAdmission(raw)
	if err != nil { return 64 }
	machine,err := os.ReadFile("/etc/machine-id")
	if err != nil || digest([]byte(strings.TrimSpace(string(machine)))) != admission.Machine { return 64 }
	hostname,err := os.Hostname()
	if err != nil || digest([]byte(hostname)) != admission.Hostname { return 64 }
	synthetic := admission.Mode=="synthetic-offline"
	if synthetic && hostname!="wm-local-test" || !synthetic && hostname=="wm-local-test" { return 64 }
	credentialFile := os.NewFile(uintptr(admission.CredentialFD),"original-private-credential")
	privatePipe := os.NewFile(uintptr(admission.ProtocolFD),"original-private-protocol")
	if credentialFile==nil || privatePipe==nil { return 64 }
	defer credentialFile.Close(); defer privatePipe.Close()
	if !privateDescriptor(privatePipe,false) { return 64 }
	before,err := credentialFile.Stat()
	if err != nil { return 64 }
	value,ok := before.Sys().(*syscall.Stat_t)
	if !ok || value.Uid!=0 || value.Gid!=0 || value.Nlink!=1 || !before.Mode().IsRegular() ||
		before.Mode().Perm()!=0600 || before.Size()<=0 || before.Size()>2048 { return 64 }
	flags,_,errno := syscall.Syscall(syscall.SYS_FCNTL,credentialFile.Fd(),syscall.F_GETFL,0)
	if errno!=0 || flags & syscall.O_ACCMODE != syscall.O_RDONLY { return 64 }
	path,err := os.Readlink("/proc/self/fd/"+strconv.Itoa(admission.CredentialFD))
	if err != nil || !ownedPath(path,synthetic,admission.Operation) { return 64 }
	record,err := io.ReadAll(io.LimitReader(credentialFile,2049))
	if err != nil { return 64 }
	defer clear(record)
	projection,err := existingProtocol(record,admission.Operation)
	if err != nil { return 64 }
	// An original settled writer and operator flock are required by the caller.
	// Refuse any observed inode/content-metadata drift before releasing the result.
	after,err := credentialFile.Stat()
	if err != nil { return 64 }
	valueAfter,ok := after.Sys().(*syscall.Stat_t)
	if !ok || valueAfter.Dev!=value.Dev || valueAfter.Ino!=value.Ino || valueAfter.Uid!=value.Uid ||
		valueAfter.Gid!=value.Gid || valueAfter.Mode!=value.Mode || valueAfter.Nlink!=value.Nlink ||
		valueAfter.Size!=value.Size || valueAfter.Mtim!=value.Mtim || valueAfter.Ctim!=value.Ctim { return 64 }
	pathname,err := os.Lstat(path)
	if err!=nil || pathname.Mode() & os.ModeSymlink != 0 || !os.SameFile(before,pathname) { return 64 }
	var typed PrivateProtocol
	if json.Unmarshal(projection,&typed)!=nil { return 64 }
	projection=append(projection,'\n')
	if count,err := privatePipe.Write(projection); err!=nil || count!=len(projection) { return 75 }
	return 0
}
