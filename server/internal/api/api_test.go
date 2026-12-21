//go:build unix

package api

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRegistrationReusesAddressWithoutLoggingKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("STATE", filepath.Join(dir, "peer"))
	// No sockets or real WireGuard commands. Fail a duplicate set, and have
	// the simulated save failure return output that must not reach logs.
	for name, script := range map[string]string{
		"wg": `case "$1" in
show) if test -f "$STATE"; then read -r peer < "$STATE"; echo "$peer"; fi ;;
set) test ! -f "$STATE" && test "$6" = 10.0.0.2/32 && echo "$4 $6" > "$STATE" || exit 1 ;;
*) exit 2 ;;
esac`,
		"wg-quick": "echo sensitive-output >&2; exit 1",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	defer log.SetOutput(log.Writer())
	log.SetOutput(&logs)
	key := strings.Repeat("A", 43) + "="
	body, err := json.Marshal(RegisterRequest{PublicKey: key})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		handleRegister(w, httptest.NewRequest(http.MethodPost, "/api/register", bytes.NewReader(body)))
		var reply RegisterResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &reply) != nil ||
			!reply.Success || reply.ClientIP != "10.0.0.2" {
			t.Fatalf("unexpected registration response on attempt %d", i+1)
		}
	}
	if strings.Contains(logs.String(), key[:8]) || strings.Contains(logs.String(), "sensitive-output") {
		t.Fatal("registration logged key material or command output")
	}
}
