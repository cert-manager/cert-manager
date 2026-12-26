// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file exists only in the cert-manager fork of golang.org/x/crypto.
//
// FinalizeOrder is proposed upstream in https://go.dev/issue/83285.
// When upstream has a method that sends the finalize request without
// waiting for the certificate, delete this file and finalize_test.go,
// and change cert-manager to call the upstream method.

package acme

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
)

// FinalizeOrder submits the CSR (Certificate Signing Request) to a CA for
// the specified Order created with AuthorizeOrder, and returns the order
// from the CA's response. It does not wait for the CA to issue the certificate.
//
// Callers should inspect the Status of the returned order:
//
//   - StatusValid: the certificate has been issued and can be downloaded
//     from the order's CertURL using FetchCert.
//   - StatusProcessing: the certificate is being issued. Poll the order
//     using GetOrder or WaitOrder. The order's RetryAfter field says how
//     long the CA asked the caller to wait.
//   - StatusInvalid: the certificate will not be issued. The order's Error
//     field describes the problem, if the CA provided one. FinalizeOrder
//     does not return an error in this case.
//   - Any other status: poll the order using GetOrder.
//
// The order must be in StatusReady. If it has already been finalized,
// the CA responds with an orderNotReady error, which FinalizeOrder returns.
// A caller that does not know whether an earlier FinalizeOrder call
// succeeded should fetch the order using GetOrder first.
//
// FinalizeOrder retries the request as described in Client.RetryBackoff,
// which by default continues until ctx is done. Callers that must not
// block should set a deadline on ctx.
//
// Most users should prefer CreateCertFromOrder, which also waits for the
// certificate and downloads it.
func (c *Client) FinalizeOrder(ctx context.Context, order *Order, csr []byte) (*Order, error) {
	if order == nil {
		return nil, errors.New("acme: nil order")
	}
	if order.URI == "" {
		return nil, errors.New("acme: order URI is empty")
	}
	if order.FinalizeURL == "" {
		return nil, errors.New("acme: order finalize URL is empty")
	}
	if _, err := c.Discover(ctx); err != nil { // required by c.accountKID
		return nil, err
	}
	req := struct {
		CSR string `json:"csr"`
	}{
		CSR: base64.RawURLEncoding.EncodeToString(csr),
	}
	res, err := c.post(ctx, nil, order.FinalizeURL, req, wantStatus(http.StatusOK))
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	o, err := responseOrder(res)
	if err != nil {
		return nil, err
	}
	// RFC 8555 does not require a Location header in the finalize response.
	o.URI = order.URI
	return o, nil
}
