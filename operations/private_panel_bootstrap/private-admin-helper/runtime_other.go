//go:build !linux

package main

// Source/crypto tests are portable; the operational writer is Linux/root only.
func execute() int           { return 64 }
func executeRead() int       { return 64 }
func executePanelLogin() int { return 64 }
