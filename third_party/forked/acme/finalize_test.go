// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file exists only in the cert-manager fork of golang.org/x/crypto.
// See finalize.go for when to delete it.

package acme

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestRFC_FinalizeOrder(t *testing.T) {
	s := newACMEServer()
	s.handle("/acme/new-account", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", s.url("/accounts/1"))
		w.Write([]byte(`{"status": "valid"}`))
	})
	s.handle("/finalize", func(w http.ResponseWriter, r *http.Request) {
		var jws struct{ Payload string }
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			t.Errorf("decoding JWS: %v", err)
		}
		payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			t.Errorf("decoding JWS payload: %v", err)
		}
		// "Y3Ny" is the base64url encoding of "csr".
		if got, want := string(payload), `{"csr":"Y3Ny"}`; got != want {
			t.Errorf("finalize payload = %s; want %s", got, want)
		}
		// No Location header: RFC 8555 does not require one here.
		w.Header().Set("Retry-After", "7")
		fmt.Fprint(w, `{"status":"processing"}`)
	})
	s.handle("/orders/1", func(w http.ResponseWriter, r *http.Request) {
		t.Error("FinalizeOrder polled the order")
		s.error(w, &wireError{Status: http.StatusBadRequest})
	})
	s.start()
	defer s.close()

	cl := &Client{Key: testKeyEC, DirectoryURL: s.url("/")}
	order := &Order{URI: s.url("/orders/1"), FinalizeURL: s.url("/finalize")}
	o, err := cl.FinalizeOrder(context.Background(), order, []byte("csr"))
	if err != nil {
		t.Fatalf("FinalizeOrder: %v", err)
	}
	if o.Status != StatusProcessing {
		t.Errorf("o.Status = %q; want %q", o.Status, StatusProcessing)
	}
	if o.URI != order.URI {
		t.Errorf("o.URI = %q; want %q", o.URI, order.URI)
	}
	if want := 7 * time.Second; o.RetryAfter != want {
		t.Errorf("o.RetryAfter = %v; want %v", o.RetryAfter, want)
	}
}

func TestRFC_FinalizeOrderInvalidOrder(t *testing.T) {
	cl := new(Client)
	tests := []struct {
		name  string
		order *Order
		want  string
	}{
		{"nil", nil, "acme: nil order"},
		{"empty URI", &Order{FinalizeURL: "https://example.com/finalize"}, "acme: order URI is empty"},
		{"empty finalize URL", &Order{URI: "https://example.com/order/1"}, "acme: order finalize URL is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cl.FinalizeOrder(context.Background(), tt.order, nil)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("FinalizeOrder error = %v; want %q", err, tt.want)
			}
		})
	}
}
