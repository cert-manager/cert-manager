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
	"errors"
	"fmt"
	"strings"

	cmerrors "github.com/cert-manager/cert-manager/pkg/util/errors"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

const (
	messageTemplateNonACMEErrorResponse = "the ACME server returned an HTTP %d response which is not an RFC 8555 problem document; the response body has been omitted and can be found in the cert-manager logs"

	// acmeErrorURNPrefix is the URN namespace that RFC 8555 section 6.7 reserves
	// for ACME error types. A problem document which does not identify itself
	// using this namespace did not come from an ACME endpoint.
	acmeErrorURNPrefix = "urn:ietf:params:acme:error:"

	// legacyACMEErrorURNPrefix is the namespace used by the pre-RFC 8555 drafts.
	// Some CAs still emit it, and isBadNonce in third_party/forked/acme already
	// tolerates such variations, so errors using it are treated as genuine ACME
	// errors too.
	legacyACMEErrorURNPrefix = "urn:acme:error:"

	// maxACMEErrorMessageLength bounds how much of an error is copied into an
	// resource status or a Kubernetes Event. Both are persisted to the
	// API server, so their size has to be bounded even for well behaved ACME servers.
	maxACMEErrorMessageLength = 1024
)

// SafeErrorMessage renders an error from the ACME client for inclusion in the
// status of an Issuer, Order or Challenge, or in a Kubernetes Event. These are
// persisted to the API server and are readable by anyone who can read the
// resource, so they must not carry content chosen by the ACME server.
func SafeErrorMessage(err error) string {
	// Use errors.AsType rather than a bare type assertion so that an ACME error
	// which has been wrapped on its way up cannot bypass this check.
	acmeErr, ok := errors.AsType[*acmeapi.Error](err)
	if !ok {
		// Not a response from the ACME server: this was raised locally or by the
		// Kubernetes API and carries no remote content.
		return cmerrors.TruncateMessage(err.Error(), maxACMEErrorMessageLength)
	}

	// ProblemType is only populated when the response body was successfully
	// unmarshalled as a problem document, and an ACME error identifies itself
	// using one of the ACME error URN namespaces. Anything else is either a raw
	// body the client could not parse or a problem document from some other
	// service, and in both cases it is not safe to reflect.
	if !isACMEProblemType(acmeErr.ProblemType) {
		return fmt.Sprintf(messageTemplateNonACMEErrorResponse, acmeErr.StatusCode)
	}

	return cmerrors.TruncateMessage(acmeErr.Error(), maxACMEErrorMessageLength)
}

// isACMEProblemType reports whether problemType names an ACME error type, in
// either the namespace reserved by RFC 8555 section 6.7 or the pre-RFC one.
func isACMEProblemType(problemType string) bool {
	problemType = strings.ToLower(problemType)

	return strings.HasPrefix(problemType, acmeErrorURNPrefix) ||
		strings.HasPrefix(problemType, legacyACMEErrorURNPrefix)
}
