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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	cmerrors "github.com/cert-manager/cert-manager/pkg/util/errors"
)

const (
	// maxVenafiErrorMessageLength bounds how much of an error is copied into
	// an Issuer status condition or a Kubernetes Event, mirroring
	// maxVaultErrorMessageLength in internal/vault.
	maxVenafiErrorMessageLength = 1024

	// maxVenafiErrorLogLength bounds how much of an error is written to the
	// logs, mirroring maxVaultErrorLogLength in internal/vault.
	maxVenafiErrorLogLength = 8192
)

// bodyMarkers are the points in a vcert error message at
// which the SDK appends a raw response body. vcert flattens
// bodies into fmt.Errorf strings, so unlike the Vault client
// there is no typed error to inspect; cut at the first marker.
var bodyMarkers = []string{", body: ", ", Body: ", "\n  body: ", " body: "}

// SafeErrorMessage renders err for an Issuer or CertificateRequest
// status condition or a Kubernetes Event. Both are persisted and
// readable by anyone who can read the resource, so they must not
// carry a body chosen by whatever the Venafi URL points at.
func SafeErrorMessage(err error) string {
	if err == nil {
		return ""
	}

	msg := err.Error()
	for _, marker := range bodyMarkers {
		if idx := strings.Index(msg, marker); idx >= 0 {
			msg = msg[:idx] + marker + "<response body omitted>"
			break
		}
	}

	return cmerrors.TruncateMessage(msg, maxVenafiErrorMessageLength)
}

// LoggableErrorMessage renders err for the cert-manager logs, where the
// full response details are useful for debugging.
func LoggableErrorMessage(err error) string {
	if err == nil {
		return ""
	}

	// Recover the unsanitised error if this one left the package through
	// sanitizeError, so that the logs keep the detail that was withheld
	// from the API server.
	if sanitized, ok := errors.AsType[*sanitizedError](err); ok {
		err = sanitized.err
	}

	return cmerrors.TruncateMessage(err.Error(), maxVenafiErrorLogLength)
}

// sanitizedError renders as a message that is safe to persist to the API
// server while keeping the original error reachable, both for the logs via
// LoggableErrorMessage and for callers matching on it with errors.Is and
// errors.As. It mirrors the type of the same name in internal/vault.
type sanitizedError struct {
	safe string
	err  error
}

func (e *sanitizedError) Error() string { return e.safe }

func (e *sanitizedError) Unwrap() error { return e.err }

// sanitizeError prepares err to leave this package. Doing
// it here rather than at each sink (Events and resource
// status, all persisted) means a new caller cannot
// reintroduce the disclosure by forgetting SafeErrorMessage.
func sanitizeError(err error) error {
	if err == nil {
		return nil
	}

	safe := SafeErrorMessage(err)
	if safe == err.Error() {
		// Nothing was withheld, so there is no reason to obscure the chain.
		return err
	}

	return &sanitizedError{safe: safe, err: err}
}

// bodyRedactingRoundTripper is applied to the HTTP client
// cert-manager supplies to vcert (see httpClientForVcert). It
// replaces a non-protocol response body (not JSON, not PEM)
// with a placeholder before the SDK can read it.
type bodyRedactingRoundTripper struct {
	next http.RoundTripper
}

func (rt *bodyRedactingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.next.RoundTrip(req)
	if err != nil || resp == nil || resp.Body == nil {
		return resp, err
	}

	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && !json.Valid(trimmed) && !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		// The placeholder is deliberately not JSON: a non-JSON
		// body must fail the SDK's parsing as the original would
		// have, with the placeholder quoted in the error instead.
		body = fmt.Appendf(nil, "cert-manager omitted a non-JSON response body (HTTP status %d)", resp.StatusCode)
	}

	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	return resp, nil
}
