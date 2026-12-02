// SYNTHETIC TEST FIXTURE - intentionally vulnerable Go service. Never deploy.
package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"

	"golang.org/x/text/language"
)

const dbPassword = "hunter2-not-real"

func handler(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")

	// Command injection.
	out, _ := exec.Command("sh", "-c", "echo "+name).Output()

	// SQL injection.
	db, _ := sql.Open("postgres", "postgres://app:"+dbPassword+"@db/app")
	_, _ = db.Query("SELECT * FROM users WHERE name = '" + name + "'")

	// Weak hash.
	sum := md5.Sum([]byte(name))

	// Reaches a known-vulnerable function in golang.org/x/text.
	tag, _ := language.Parse(r.Header.Get("Accept-Language"))

	fmt.Fprintf(w, "%s %x %s", out, sum, tag)
}

func main() {
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	_ = client
	http.HandleFunc("/", handler)
	_ = http.ListenAndServe(":8080", nil)
}
