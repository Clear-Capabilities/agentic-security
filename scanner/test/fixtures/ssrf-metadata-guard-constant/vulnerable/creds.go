package creds

import (
	"io"
	"net/http"
)

// A request value shapes the metadata URL: the caller chooses which credential document the server fetches.
// (A constant metadata URL is the instance reading its own identity, and is not reported.)
func InstanceRole(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get("http://169.254.169.254/latest/meta-data/" + r.URL.Query().Get("path"))
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}
