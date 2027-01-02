/*
Copyright 2024 The cert-manager Authors.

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

package dns

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/issuer/acme/dns/acmedns"
)

func newTestHTTPSServer(t *testing.T) (*httptest.Server, []byte) {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return srv, caPEM
}

func TestAcmeDNSProviderEndToEndWithCustomCA(t *testing.T) {
	srv, caPEM := newTestHTTPSServer(t)

	httpClient, err := buildHTTPClientFromCABundle(caPEM)
	if err != nil {
		t.Fatalf("buildHTTPClientFromCABundle: %v", err)
	}
	if httpClient == nil {
		t.Fatal("expected non-nil http.Client")
	}

	accountJSON := []byte(`{
		"example.com": {
			"fulldomain": "test.auth.example.com",
			"subdomain": "test",
			"username": "testuser",
			"password": "testpass"
		}
	}`)

	t.Run("acmeDNS provider with custom CA httpClient — TLS to private-CA server succeeds", func(t *testing.T) {
		provider, err := acmedns.NewDNSProviderFromOptions(t.Context(),
			acmedns.Host(srv.URL),
			acmedns.AccountJSON(accountJSON),
			acmedns.HTTPClient{Client: httpClient})
		if err != nil {
			t.Fatalf("NewDNSProviderFromOptions: %v", err)
		}

		err = provider.Present(t.Context(), "example.com", "example.com.", "LG3tptA6W7T1vw4ujbmDxH2lLu6r8TUIqLZD3pzPmgE")
		if err != nil {
			t.Fatalf("Present with custom CA httpClient failed: %v", err)
		}
	})

	t.Run("acmeDNS provider without custom CA httpClient — TLS to private-CA server fails", func(t *testing.T) {
		provider, err := acmedns.NewDNSProviderFromOptions(t.Context(),
			acmedns.Host(srv.URL),
			acmedns.AccountJSON(accountJSON))
		if err != nil {
			t.Fatalf("NewDNSProviderFromOptions: %v", err)
		}

		err = provider.Present(t.Context(), "example.com", "example.com.", "LG3tptA6W7T1vw4ujbmDxH2lLu6r8TUIqLZD3pzPmgE")
		if err == nil {
			t.Fatal("expected TLS error when using default system trust against private CA, got nil")
		}
	})

	t.Run("acmeDNS provider with wrong CA httpClient — TLS to private-CA server fails", func(t *testing.T) {
		wrongClient, err := buildHTTPClientFromCABundle(mustGenerateCAPEM(t))
		if err != nil {
			t.Fatalf("buildHTTPClientFromCABundle(wrongCA): %v", err)
		}

		provider, err := acmedns.NewDNSProviderFromOptions(t.Context(),
			acmedns.Host(srv.URL),
			acmedns.AccountJSON(accountJSON),
			acmedns.HTTPClient{Client: wrongClient})
		if err != nil {
			t.Fatalf("NewDNSProviderFromOptions: %v", err)
		}

		err = provider.Present(t.Context(), "example.com", "example.com.", "LG3tptA6W7T1vw4ujbmDxH2lLu6r8TUIqLZD3pzPmgE")
		if err == nil {
			t.Fatal("expected TLS error when using wrong CA, got nil")
		}
	})
}
