//go:build e2e || metal

package e2e

// panePush is the program a silo runs to push panes (ADR 0014). Nothing of Kevaso's.
// pane-push FILE posts that file to the host's local endpoint.
// pane-push --bundle FILE puts the file as a bundle, named by its sha256.
// It prints the status and the body, and exits 0 only on a 2xx answer.
const panePush = `#!/usr/bin/env python3
import hashlib, sys, urllib.error, urllib.request

def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--bundle":
        path, bundle = sys.argv[2], True
    elif len(sys.argv) == 2:
        path, bundle = sys.argv[1], False
    else:
        print("usage: pane-push FILE | pane-push --bundle FILE")
        return 1
    try:
        data = open(path, "rb").read()
    except OSError as e:
        print(e)
        return 1
    if bundle:
        digest = hashlib.sha256(data).hexdigest()
        req = urllib.request.Request(
            "http://169.254.42.1/v1/panes/bundles/sha256:" + digest,
            data=data, method="PUT",
            headers={"Kevaso-Local": "1", "Content-Type": "application/octet-stream"})
    else:
        req = urllib.request.Request(
            "http://169.254.42.1/v1/panes", data=data, method="POST",
            headers={"Kevaso-Local": "1", "Content-Type": "application/json"})
    try:
        resp = urllib.request.urlopen(req, timeout=10)
    except urllib.error.HTTPError as e:
        print(e.code, e.read().decode())
        return 1
    except Exception as e:
        print(e)
        return 2
    print(resp.status, resp.read().decode())
    return 0 if 200 <= resp.status < 300 else 1

if __name__ == "__main__":
    sys.exit(main())
`

// sandboxPanePushGo is panePush for an OpenShell silo: a static program (OpenShell's image has
// neither python3 nor curl) that pushes to the sandbox endpoint, through OpenShell's proxy, with
// the token's placeholder from $KEVASO_TOKEN. Same arguments, output and exit code as panePush.
const sandboxPanePushGo = `package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func main() {
	file, method, path, ctype := os.Args[len(os.Args)-1], "POST", "/v1/panes", "application/json"
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
	if len(os.Args) == 3 && os.Args[1] == "--bundle" {
		method, path, ctype = "PUT", fmt.Sprintf("/v1/panes/bundles/sha256:%x", sha256.Sum256(data)), "application/octet-stream"
	}
	req, err := http.NewRequest(method, "https://10.66.0.1:15443"+path, bytes.NewReader(data))
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(2)
	}
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("Kevaso-Local", "1")
	req.Header.Set("Kevaso-Token", os.Getenv("KEVASO_TOKEN"))
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		fmt.Println("refused:", err)
		os.Exit(1)
	}
	b, _ := io.ReadAll(resp.Body)
	fmt.Println(resp.StatusCode, string(b))
	if resp.StatusCode/100 != 2 {
		os.Exit(1)
	}
}
`
