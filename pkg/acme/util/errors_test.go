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

package util

import (
	"fmt"
	"strings"
	"testing"

	cmerrors "github.com/cert-manager/cert-manager/pkg/util/errors"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

func TestSafeErrorMessage(t *testing.T) {
	// secret stands in for content which the ACME server is able to reflect back
	// to us but which the reader of a resource status must not be able to see.
	const secret = "AKIAIOSFODNN7EXAMPLE"

	tests := map[string]struct {
		err error
		// want is the exact message expected, and is only checked when set.
		want string
		// wantContains is checked when want is empty.
		wantContains string
	}{
		"a locally raised error is reported unchanged": {
			err:  fmt.Errorf("failed to build ACME client"),
			want: "failed to build ACME client",
		},
		"a conformant problem document is reported in full": {
			err: &acmeapi.Error{
				StatusCode:  400,
				ProblemType: "urn:ietf:params:acme:error:rateLimited",
				Detail:      "too many registrations for this IP",
			},
			want: "400 urn:ietf:params:acme:error:rateLimited: too many registrations for this IP",
		},
		"a conformant problem document is recognised regardless of casing": {
			err: &acmeapi.Error{
				StatusCode:  400,
				ProblemType: "URN:IETF:PARAMS:ACME:ERROR:badCSR",
				Detail:      "unsupported key type",
			},
			wantContains: "unsupported key type",
		},
		"a problem document in the pre-RFC 8555 namespace is reported in full": {
			err: &acmeapi.Error{
				StatusCode:  400,
				ProblemType: "urn:acme:error:badNonce",
				Detail:      "JWS has an invalid anti-replay nonce",
			},
			want: "400 urn:acme:error:badNonce: JWS has an invalid anti-replay nonce",
		},
		"a wrapped ACME error is still sanitised": {
			err: fmt.Errorf("registering account: %w", &acmeapi.Error{
				StatusCode: 403,
				Detail:     secret,
			}),
			want: fmt.Sprintf(messageTemplateNonACMEErrorResponse, 403),
		},
		"a reflected response body is omitted": {
			err: &acmeapi.Error{
				StatusCode: 403,
				Detail:     fmt.Sprintf("<html><body>%s</body></html>", secret),
			},
			want: fmt.Sprintf(messageTemplateNonACMEErrorResponse, 403),
		},
		"a problem document from a service which is not an ACME server is omitted": {
			err: &acmeapi.Error{
				StatusCode:  500,
				ProblemType: "https://internal.example.com/errors/database",
				Detail:      fmt.Sprintf("connection string: %s", secret),
			},
			want: fmt.Sprintf(messageTemplateNonACMEErrorResponse, 500),
		},
		"a URN outside the ACME error namespace is omitted": {
			err: &acmeapi.Error{
				StatusCode:  500,
				ProblemType: "urn:ietf:params:acme:notanerror:" + secret,
				Detail:      secret,
			},
			want: fmt.Sprintf(messageTemplateNonACMEErrorResponse, 500),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got := SafeErrorMessage(test.err)

			if strings.Contains(got, secret) {
				t.Errorf("message leaks server controlled content: %q", got)
			}
			if len(got) > maxACMEErrorMessageLength {
				t.Errorf("message is %d bytes, want at most %d", len(got), maxACMEErrorMessageLength)
			}

			switch {
			case test.want != "":
				if got != test.want {
					t.Errorf("SafeErrorMessage() = %q, want %q", got, test.want)
				}
			case test.wantContains != "":
				if !strings.Contains(got, test.wantContains) {
					t.Errorf("SafeErrorMessage() = %q, want it to contain %q", got, test.wantContains)
				}
			}
		})
	}
}

func TestSafeErrorMessageBoundsLength(t *testing.T) {
	// Even a conformant ACME server must not be able to fill a resource status,
	// which is persisted to the API server.
	err := &acmeapi.Error{
		StatusCode:  400,
		ProblemType: "urn:ietf:params:acme:error:malformed",
		Detail:      strings.Repeat("a", 4*maxACMEErrorMessageLength),
	}

	got := SafeErrorMessage(err)
	if !strings.HasSuffix(got, cmerrors.TruncationMarker) {
		t.Errorf("SafeErrorMessage() = %q, want it to be marked as truncated", got)
	}
	if len(got) > maxACMEErrorMessageLength {
		t.Errorf("message is %d bytes, want at most %d", len(got), maxACMEErrorMessageLength)
	}
}
