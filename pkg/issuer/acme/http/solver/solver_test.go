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

package solver

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSolver(t *testing.T) {
	cases := map[string]struct {
		solverPort           int
		solverDomain         string
		solverToken          string
		solverKey            string
		requestTarget        string
		expectedResponseCode int
	}{
		"return ok if healthcheck url - /": {
			requestTarget:        "/",
			expectedResponseCode: http.StatusOK,
		},
		"return ok if healthcheck url - /healthz": {
			requestTarget:        "/",
			expectedResponseCode: http.StatusOK,
		},
		"return not found if not-challenge url reached": {
			requestTarget:        "/test",
			expectedResponseCode: http.StatusNotFound,
		},
		"return not found if tokens do not match": {
			solverDomain:         "www.example.com",
			solverToken:          "not-secret",
			requestTarget:        "http://www.example.com" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusNotFound,
		},
		"return not found if domains do not match": {
			solverDomain:         "www.example2.com",
			solverToken:          "secret",
			requestTarget:        "http://www.example.com" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusNotFound,
		},
		"return ok if domain and token match": {
			solverDomain:         "www.example.com",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://www.example.com" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv4": {
			solverPort:           8080,
			solverDomain:         "192.168.1.1",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://192.168.1.1:8080" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv4 when request goes through proxy": {
			solverPort:           8080,
			solverDomain:         "192.168.1.1",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://192.168.1.1:80" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv4 without specified port in the request": {
			solverPort:           80,
			solverDomain:         "192.168.1.1",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://192.168.1.1" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv6": {
			solverPort:           1234,
			solverDomain:         "2001:db8:3333:4444:5555:6666:7777:8888",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://[2001:db8:3333:4444:5555:6666:7777:8888]:1234" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv6 - 2": {
			solverPort:           1234,
			solverDomain:         "2a00:8a00:4000:435::13a",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://[2a00:8a00:4000:435::13a]:1234" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
		"return ok with ipv6 without specified port in the request": {
			solverPort:           80,
			solverDomain:         "2001:db8:3333:4444:5555:6666:7777:8888",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        "http://[2001:db8:3333:4444:5555:6666:7777:8888]" + HTTPChallengePath + "/secret",
			expectedResponseCode: http.StatusOK,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			solver := HTTP01Solver{
				ListenPort: tc.solverPort,
				Domain:     tc.solverDomain,
				Token:      tc.solverToken,
				Key:        tc.solverKey,
			}

			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.requestTarget, nil)
			w := httptest.NewRecorder()

			solver.challengeHandler(logr.Discard()).ServeHTTP(w, r)

			if w.Code != tc.expectedResponseCode {
				t.Errorf("Expected response code %d, got %d", tc.expectedResponseCode, w.Code)
			}
			response := w.Body.String()
			if tc.solverKey != "" && response != tc.solverKey {
				t.Errorf("Expected response body %q, got %q", tc.solverKey, response)
			}
		})
	}
}

// acceptSignalListener closes accepted on the first Accept call.
// Serve stores its http.Server before Accept, so that close is the
// happens-before edge for reading the installed timeouts.
type acceptSignalListener struct {
	net.Listener
	once     sync.Once
	accepted chan struct{}
}

func (l *acceptSignalListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepted) })
	return l.Listener.Accept()
}

func Test_serveSetsTimeouts(t *testing.T) {
	t.Parallel()

	lc := net.ListenConfig{}
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	accepted := make(chan struct{})
	solver := &HTTP01Solver{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = solver.Serve(logr.Discard(), &acceptSignalListener{Listener: ln, accepted: accepted})
	}()
	// Close the listener, not solver.Server: Serve assigns
	// solver.Server in the other goroutine.
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
	})

	select {
	case <-accepted:
	case <-done:
		select {
		case <-accepted:
		default:
			t.Fatal("Serve returned before Accept")
		}
	}

	require.Equal(t, 8*time.Second, solver.ReadTimeout)
	require.Equal(t, 8*time.Second, solver.IdleTimeout)
	require.Equal(t, 32*time.Second, solver.ReadHeaderTimeout)
}

func Test_parseHost(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		input    string
		expected string
	}{
		"FQDN with port": {
			input:    "example.com:8080",
			expected: "example.com",
		},
		"FQDN without port": {
			input:    "example.com",
			expected: "example.com",
		},
		"IPv4 address with port": {
			input:    "192.168.1.1:8080",
			expected: "192.168.1.1",
		},
		"IPv4 address without port": {
			input:    "192.168.1.1",
			expected: "192.168.1.1",
		},
		"IPv6 address with port": {
			input:    "[2001:db8:3333:4444:5555:6666:7777:8888]:1234",
			expected: "2001:db8:3333:4444:5555:6666:7777:8888",
		},
		"IPv6 address with port - 2": {
			input:    "[2a00:8a00:4000:435::13a]:1234",
			expected: "2a00:8a00:4000:435::13a",
		},
		"IPv6 address without port": {
			input:    "[2001:db8:3333:4444:5555:6666:7777:8888]",
			expected: "2001:db8:3333:4444:5555:6666:7777:8888",
		},
		"IPv6 address without bracket": {
			input:    "2001:db8:3333:4444:5555:6666:7777:8888",
			expected: "2001:db8:3333:4444:5555:6666:7777:8888",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			actual := parseHost(tc.input)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func Test_listenSolver(t *testing.T) {
	cases := map[string]struct {
		solverPort           int
		solverProxyProtocol  bool
		solverDomain         string
		solverToken          string
		solverKey            string
		requestTarget        string
		requestProxyProtocol bool
		proxyProtocolVersion byte
		expectedResponseCode int
		expectedErrorKey     string
	}{
		"return ok without proxy-protocol": {
			solverPort:           0,
			solverProxyProtocol:  false,
			solverDomain:         "localhost",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        HTTPChallengePath + "/secret",
			requestProxyProtocol: false,
			expectedResponseCode: http.StatusOK,
			expectedErrorKey:     "",
		},
		"return ok with proxy-protocol v1": {
			solverPort:           0,
			solverProxyProtocol:  true,
			solverDomain:         "localhost",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        HTTPChallengePath + "/secret",
			requestProxyProtocol: true,
			proxyProtocolVersion: 1,
			expectedResponseCode: http.StatusOK,
			expectedErrorKey:     "",
		},
		"return ok with proxy-protocol v2": {
			solverPort:           0,
			solverProxyProtocol:  true,
			solverDomain:         "localhost",
			solverToken:          "secret",
			solverKey:            "test-key",
			requestTarget:        HTTPChallengePath + "/secret",
			requestProxyProtocol: true,
			proxyProtocolVersion: 2,
			expectedResponseCode: http.StatusOK,
			expectedErrorKey:     "",
		},
		"return bad request with proxy-protocol header sent without --proxy-protocol flag on": {
			solverPort:           0,
			solverProxyProtocol:  false,
			solverDomain:         "localhost",
			solverToken:          "secret",
			solverKey:            "",
			requestTarget:        HTTPChallengePath + "/secret",
			requestProxyProtocol: true,
			proxyProtocolVersion: 1,
			expectedResponseCode: http.StatusBadRequest,
			expectedErrorKey:     "",
		},
		"return EOF with --proxy-protocol flag on without proxy-protocol header sent": {
			solverPort:           0,
			solverProxyProtocol:  true,
			solverDomain:         "localhost",
			solverToken:          "secret",
			solverKey:            "",
			requestTarget:        HTTPChallengePath + "/secret",
			requestProxyProtocol: false,
			proxyProtocolVersion: 1,
			expectedResponseCode: 0,
			expectedErrorKey:     "EOF",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			solver := HTTP01Solver{
				ListenPort:    tc.solverPort,
				ProxyProtocol: tc.solverProxyProtocol,
				Domain:        tc.solverDomain,
				Token:         tc.solverToken,
				Key:           tc.solverKey,
			}

			lc := net.ListenConfig{}
			ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:"+strconv.Itoa(solver.ListenPort))
			require.NoError(t, err)
			done := make(chan struct{})
			go func() {
				defer close(done)
				_ = solver.Serve(logr.Discard(), ln)
			}()
			// Close the listener, not solver.Server: Serve assigns
			// solver.Server in the other goroutine.
			t.Cleanup(func() {
				_ = ln.Close()
				<-done
			})

			addr := ln.Addr().(*net.TCPAddr)
			conn, err := net.DialTCP("tcp", nil, addr)
			if err != nil {
				t.Fatal(err)
			}

			defer func() {
				_ = conn.Close()
			}()

			target := "http://" + tc.solverDomain + ":" + strconv.Itoa(addr.Port) + tc.requestTarget
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			if err != nil {
				t.Fatal(err)
			}

			// Send the optional PROXY header and the request in one write.
			// If they are written separately, a server without
			// --proxy-protocol can reply 400 and close the connection
			// before the request has been sent.
			var buf bytes.Buffer
			if tc.requestProxyProtocol {
				header := &proxyproto.Header{
					Version:           tc.proxyProtocolVersion,
					Command:           proxyproto.PROXY,
					TransportProtocol: proxyproto.TCPv4,
					SourceAddr: &net.TCPAddr{
						IP:   net.ParseIP("10.1.1.1"),
						Port: 1000,
					},
					DestinationAddr: &net.TCPAddr{
						IP:   net.ParseIP("20.2.2.2"),
						Port: 2000,
					},
				}
				_, err = header.WriteTo(&buf)
				require.NoError(t, err)
			}
			require.NoError(t, r.Write(&buf))
			_, err = conn.Write(buf.Bytes())
			require.NoError(t, err)

			resp, err := http.ReadResponse(bufio.NewReader(conn), r)
			if err != nil {
				if !(strings.Contains(err.Error(), tc.expectedErrorKey) && tc.expectedErrorKey != "") {
					t.Fatal(err)
				}
			} else {
				if resp.StatusCode != tc.expectedResponseCode {
					t.Errorf("Expected response code %d, got %d", tc.expectedResponseCode, resp.StatusCode)
				}
				response, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatal(err)
				}
				if tc.solverKey != "" && string(response) != tc.solverKey {
					t.Errorf("Expected response body %q, got %q", tc.solverKey, response)
				}
			}

		})
	}
}
