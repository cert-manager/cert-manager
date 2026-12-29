/*
Copyright 2020 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package accounts

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

func TestOrderRetryPolicies(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var attempts, writes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/directory":
			w.Header().Set("Replay-Nonce", "directory-nonce")
			_, _ = fmt.Fprintf(w, `{"newAccount":"http://%[1]s/new-account","newOrder":"http://%[1]s/new-order","newNonce":"http://%[1]s/nonce"}`, r.Host)
		case r.Method == http.MethodPost && r.URL.Path == "/new-account":
			w.Header().Set("Location", "http://"+r.Host+"/account")
			w.Header().Set("Replay-Nonce", "account-nonce")
			_, _ = fmt.Fprint(w, `{"status":"valid"}`)
		case r.Method == http.MethodHead && r.URL.Path == "/nonce":
			w.Header().Set("Replay-Nonce", "retry-nonce")
		case r.Method == http.MethodPost && r.URL.Path == "/new-order":
			// The first newOrder call gets a nonstandard 405 badNonce. The
			// next call gets a standard 400 badNonce, then succeeds on retry.
			switch writes.Add(1) {
			case 1:
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusMethodNotAllowed)
			case 2:
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
			default:
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprint(w, `{"status":"pending"}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:badNonce"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/order":
			if attempts.Add(1) == 1 {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusMethodNotAllowed)
				_, _ = fmt.Fprint(w, "<html>405 Not Allowed</html>")
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"pending"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := newClientFromHTTPClient(server.Client(), "test", NewClientOptions{
		PrivateKey: key,
		Server:     server.URL + "/directory",
	})
	order, err := client.GetOrder(t.Context(), server.URL+"/order")
	if err != nil {
		t.Fatal(err)
	}
	if order.Status != acmeapi.StatusPending || attempts.Load() != 2 {
		t.Errorf("order status = %q, attempts = %d; want pending after two attempts", order.Status, attempts.Load())
	}

	identifiers := []acmeapi.AuthzID{{Type: "dns", Value: "example.test"}}
	_, err = client.AuthorizeOrder(t.Context(), identifiers)
	ae, ok := errors.AsType[*acmeapi.Error](err)
	if !ok || ae.StatusCode != http.StatusMethodNotAllowed || writes.Load() != 1 {
		t.Errorf("newOrder with a 405 badNonce made %d attempts, want one and the original 405, got %v", writes.Load(), err)
	}

	order, err = client.AuthorizeOrder(t.Context(), identifiers)
	if err != nil || order.Status != acmeapi.StatusPending || writes.Load() != 3 {
		t.Errorf("newOrder after 400 badNonce: order = %v, err = %v, total writes = %d; want pending after three total writes", order, err, writes.Load())
	}
}
