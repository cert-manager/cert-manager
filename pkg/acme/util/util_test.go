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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

func TestRetryBackoff(t *testing.T) {
	type args struct {
		n    int
		r    *http.Request
		resp *http.Response
	}
	tests := []struct {
		name           string
		args           args
		validateOutput func(time.Duration) bool
	}{
		{
			name: "Do not retry a non 400 error",
			args: args{
				n:    0,
				r:    &http.Request{},
				resp: &http.Response{StatusCode: http.StatusUnauthorized},
			},
			validateOutput: func(duration time.Duration) bool {
				return duration == -1
			},
		},
		{
			name: "Retry an unexpected 405 response within the retry budget",
			args: args{n: 1, r: &http.Request{}, resp: &http.Response{StatusCode: http.StatusMethodNotAllowed}},
			validateOutput: func(duration time.Duration) bool {
				return duration > 0 && duration <= maxDelay
			},
		},
		{
			name:           "Do not retry a 405 after the retry budget is exhausted",
			args:           args{n: maxRetries + 1, r: &http.Request{}, resp: &http.Response{StatusCode: http.StatusMethodNotAllowed}},
			validateOutput: func(duration time.Duration) bool { return duration == -1 },
		},
		{
			name: "Retry a 400 error when the first time",
			args: args{
				n:    0,
				r:    &http.Request{},
				resp: &http.Response{StatusCode: http.StatusBadRequest},
			},
			validateOutput: func(duration time.Duration) bool {
				return duration > 0
			},
		},
		{
			name: "Retry a 400 error when less than 6 times",
			args: args{
				n:    5,
				r:    &http.Request{},
				resp: &http.Response{StatusCode: http.StatusBadRequest},
			},
			validateOutput: func(duration time.Duration) bool {
				return duration > 5
			},
		},
		{
			name: "Do not retry a 400 error after 6 tries",
			args: args{
				n:    6,
				r:    &http.Request{},
				resp: &http.Response{StatusCode: http.StatusBadRequest},
			},
			validateOutput: func(duration time.Duration) bool {
				return duration == -1
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RetryBackoff(tt.args.n, tt.args.r, tt.args.resp); !tt.validateOutput(got) {
				t.Errorf("RetryBackoff() = %v which is not valid according to the validateOutput()", got)
			}
		})
	}
}

func TestRetryBackoffRecoversChallengeAcceptance(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/directory":
			w.Header().Set("Replay-Nonce", "directory-nonce")
			fmt.Fprintf(w, `{"newOrder":"http://%[1]s/new-order","newNonce":"http://%[1]s/nonce"}`, r.Host)
		case r.Method == http.MethodHead && r.URL.Path == "/nonce":
			w.Header().Set("Replay-Nonce", "retry-nonce")
		case r.Method == http.MethodPost && r.URL.Path == "/challenge":
			if attempts.Add(1) == 1 {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, "<html>405 Not Allowed</html>")
				return
			}
			fmt.Fprint(w, `{"status":"processing"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client := acmeapi.Client{
		Key:          key,
		KID:          acmeapi.KeyID(server.URL + "/account"),
		DirectoryURL: server.URL + "/directory",
		HTTPClient:   server.Client(),
		RetryBackoff: RetryBackoff,
	}
	challenge, err := client.Accept(t.Context(), &acmeapi.Challenge{URI: server.URL + "/challenge"})
	if err != nil {
		t.Fatal(err)
	}
	if challenge.Status != acmeapi.StatusProcessing || attempts.Load() != 2 {
		t.Errorf("challenge status = %q, attempts = %d; want processing after two attempts", challenge.Status, attempts.Load())
	}
}
