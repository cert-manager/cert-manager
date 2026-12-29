/*
Copyright 2026 The cert-manager Authors.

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

package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/test/unit/gen"
)

const markerBody = "admin panel: INTERNAL-SERVICE-SECRET-MARKER-7f3a path=/admin/config"

func TestSafeErrorMessage(t *testing.T) {
	tests := map[string]struct {
		err      error
		contains string
		omits    string
	}{
		"tpp verify token body is omitted": {
			err:      fmt.Errorf("failed to parse verify token response: invalid character 'a' looking for beginning of value, body: %s", markerBody),
			contains: "failed to parse verify token response",
			omits:    "INTERNAL-SERVICE-SECRET-MARKER-7f3a",
		},
		"tpp reset Body is omitted": {
			err:      fmt.Errorf("while resetting. Status: 403 Forbidden, Body: %s", markerBody),
			contains: "Status: 403 Forbidden",
			omits:    "INTERNAL-SERVICE-SECRET-MARKER-7f3a",
		},
		"plain errors pass through": {
			err:      errors.New("credentials not configured"),
			contains: "credentials not configured",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := SafeErrorMessage(tc.err)
			if !strings.Contains(got, tc.contains) {
				t.Errorf("SafeErrorMessage = %q, want it to contain %q", got, tc.contains)
			}
			if tc.omits != "" && strings.Contains(got, tc.omits) {
				t.Errorf("SafeErrorMessage = %q, must not contain the response body marker %q", got, tc.omits)
			}
		})
	}
}

func TestSanitizeError(t *testing.T) {
	raw := fmt.Errorf("tppClient.VerifyAccessToken: failed to parse verify token response: x, body: %s", markerBody)
	authErr := AuthFailedError{Err: fmt.Errorf("wrapped: %v", sanitizeError(raw))}

	sanitized := sanitizeError(authErr)
	if strings.Contains(sanitized.Error(), "INTERNAL-SERVICE-SECRET-MARKER-7f3a") {
		t.Errorf("sanitized error leaks the marker: %q", sanitized.Error())
	}
	// The AuthFailedError type must survive sanitisation: Setup matches on
	// it with errors.AsType to choose the AuthFailed condition.
	if _, ok := errors.AsType[AuthFailedError](sanitized); !ok {
		t.Errorf("sanitized error no longer matches AuthFailedError")
	}
	// The logs keep the full detail: the sanitized form of the raw SDK
	// error unwraps to the original.
	if !strings.Contains(LoggableErrorMessage(sanitizeError(raw)), "INTERNAL-SERVICE-SECRET-MARKER-7f3a") {
		t.Errorf("LoggableErrorMessage lost the full error detail")
	}
	// An error with nothing to withhold is returned untouched.
	plain := errors.New("no body here")
	if sanitizeError(plain) != plain {
		t.Errorf("sanitizeError changed an error with nothing to withhold")
	}
	if sanitizeError(nil) != nil {
		t.Errorf("sanitizeError(nil) != nil")
	}
}

func TestBodyRedactingRoundTripper(t *testing.T) {
	tests := map[string]struct {
		body        string
		contentType string
		wantOmitted bool
	}{
		"plain text body is omitted":   {body: markerBody, contentType: "text/plain", wantOmitted: true},
		"html body is omitted":         {body: "<html>" + markerBody + "</html>", contentType: "text/html", wantOmitted: true},
		"json body passes through":     {body: `{"error":"invalid_token"}`, contentType: "application/json", wantOmitted: false},
		"pem body passes through":      {body: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", contentType: "application/x-pem-file", wantOmitted: false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()

			client := httpClientForVcert(&httpClientForVcertOptions{})
			resp, err := client.Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantOmitted && strings.Contains(string(got), "INTERNAL-SERVICE-SECRET-MARKER-7f3a") {
				t.Errorf("redacting transport passed the marker body through: %q", got)
			}
			if !tc.wantOmitted && string(got) != tc.body {
				t.Errorf("transport changed a protocol body: got %q, want %q", got, tc.body)
			}
		})
	}
}

// TestVenafiSetupOracle: a tenant TPP endpoint redirects the
// token-verify request to a plain-HTTP internal service, and
// that service's marker body must not appear in the returned
// error, while the failure itself is still reported.
func TestVenafiSetupOracle(t *testing.T) {
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, markerBody)
	}))
	defer internal.Close()

	// Self-signed CA certificate doubling as the tenant server's
	// certificate, with a SAN for 127.0.0.1.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tenant-tpp"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	tenant := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/admin/config", http.StatusFound)
	}))
	tenant.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	tenant.StartTLS()
	defer tenant.Close()

	issuer := gen.Issuer("venafi-tpp",
		gen.SetIssuerNamespace("test-ns"),
		gen.SetIssuerVenafi(cmapi.VenafiIssuer{
			Zone: zone,
			TPP: &cmapi.VenafiTPP{
				URL:      tenant.URL + "/vedsdk",
				CABundle: certPEM,
			},
		}),
	)
	lister := generateSecretLister(&corev1.Secret{
		Data: map[string][]byte{tppAccessTokenKey: []byte(accessToken)},
	}, nil)

	_, err = New("test-ns", lister, issuer, nil, logr.Discard(), "test-agent")
	if err == nil {
		t.Fatal("expected New to fail verifying credentials against the redirecting endpoint")
	}
	if strings.Contains(err.Error(), "INTERNAL-SERVICE-SECRET-MARKER-7f3a") {
		t.Errorf("error returned to Setup carries the internal service's body: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "OAuth token request failed") {
		t.Errorf("error lost its recognisable shape: %q", err.Error())
	}
}
