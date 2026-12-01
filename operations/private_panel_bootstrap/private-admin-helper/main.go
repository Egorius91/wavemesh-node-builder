package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) != 2 || (os.Args[1] != "--create-private-credential" && os.Args[1] != "--read-existing-private-protocol" && os.Args[1] != "--login-original-private-panel") {
		fmt.Fprintln(os.Stderr, "PRIVATE_ADMIN_INPUT_REFUSED")
		os.Exit(64)
	}
	status := 64
	reading := os.Args[1] == "--read-existing-private-protocol"
	login := os.Args[1] == "--login-original-private-panel"
	if login {
		status = executePanelLogin()
	} else if reading {
		status = executeRead()
	} else {
		status = execute()
	}
	if status != 0 {
		// Fixed diagnostics only. Never format errors, private input, or credentials.
		fmt.Fprintln(os.Stderr, "PRIVATE_ADMIN_STOP_RECONCILE_ORIGINAL_OPERATION")
		os.Exit(status)
	}
	if login {
		fmt.Println(`{"status":"PRIVATE_PANEL_CSRF_LOGIN_EMPTY_INBOUNDS_VERIFIED","requests":3,"loginPosts":1,"credentialWrites":0}`)
	} else if reading {
		fmt.Println(`{"status":"EXISTING_PRIVATE_PROTOCOL_WRITTEN_READ_ONLY"}`)
	} else {
		fmt.Println(`{"status":"PRIVATE_CREDENTIAL_SYNCED_PRIVATE_PROTOCOL_WRITTEN"}`)
	}
}
