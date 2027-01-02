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

package kube

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/client-go/rest"
)

func TestConfigureRateLimits(t *testing.T) {
	const (
		apfEnabled  = "AP&F enabled"
		apfDisabled = "AP&F disabled"
		probeError  = "probe error"
	)

	type limits struct {
		qps   float32
		burst int
	}
	unlimited := limits{qps: -1, burst: -1}

	tests := []struct {
		name  string
		qps   *float32
		burst *int32
		// expected limits for each state of the API server
		expected map[string]limits
	}{
		{
			name:     "unset",
			expected: map[string]limits{apfEnabled: unlimited, apfDisabled: {20, 50}, probeError: {20, 50}},
		},
		{
			name:     "explicit values",
			qps:      new(float32(7)),
			burst:    new(int32(9)),
			expected: map[string]limits{apfEnabled: {7, 9}, apfDisabled: {7, 9}, probeError: {7, 9}},
		},
		{
			name:     "explicit values equal to the fallback",
			qps:      new(float32(20)),
			burst:    new(int32(50)),
			expected: map[string]limits{apfEnabled: {20, 50}, apfDisabled: {20, 50}, probeError: {20, 50}},
		},
		{
			name:     "explicitly disabled",
			qps:      new(float32(-1)),
			burst:    new(int32(-1)),
			expected: map[string]limits{apfEnabled: unlimited, apfDisabled: unlimited, probeError: unlimited},
		},
	}

	for _, tc := range tests {
		for server, expected := range tc.expected {
			t.Run(tc.name+"/"+server, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if server == apfEnabled {
						w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
					}
				}))
				defer srv.Close()
				if server == probeError {
					srv.Close()
				}

				config := &rest.Config{Host: srv.URL}
				require.NoError(t, ConfigureRateLimits(t.Context(), config, tc.qps, tc.burst))

				assert.Equal(t, expected, limits{config.QPS, config.Burst})
				if expected == unlimited {
					assert.Nil(t, config.RateLimiter)
				} else {
					require.NotNil(t, config.RateLimiter)
					assert.Equal(t, expected.qps, config.RateLimiter.QPS())
				}
			})
		}
	}
}

func TestConfigureRateLimits_invalid(t *testing.T) {
	for name, tc := range map[string]struct {
		qps   *float32
		burst *int32
	}{
		"only QPS":                {qps: new(float32(10))},
		"only burst":              {burst: new(int32(10))},
		"zero QPS":                {qps: new(float32(0)), burst: new(int32(10))},
		"zero burst":              {qps: new(float32(10)), burst: new(int32(0))},
		"fractional negative QPS": {qps: new(float32(-0.5)), burst: new(int32(1))},
		"only QPS disabled":       {qps: new(float32(-1)), burst: new(int32(50))},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, ConfigureRateLimits(t.Context(), &rest.Config{}, tc.qps, tc.burst))
		})
	}
}

func Test_isAPFEnabled(t *testing.T) {
	testCases := []struct {
		name            string
		responseHeaders map[string]string
		statusCode      int
		expectedEnabled bool
	}{
		{
			name: "APF header present indicates enabled",
			responseHeaders: map[string]string{
				flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID: "unused-uuid",
			},
			statusCode:      http.StatusOK,
			expectedEnabled: true,
		},
		{
			name:            "no APF header indicates disabled",
			statusCode:      http.StatusOK,
			expectedEnabled: false,
		},
		{
			name: "APF header present with non-200 status still indicates enabled",
			responseHeaders: map[string]string{
				flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID: "unused-uuid",
			},
			statusCode:      http.StatusInternalServerError,
			expectedEnabled: true,
		},
		{
			name:            "no APF header with non-200 status indicates disabled",
			statusCode:      http.StatusNotFound,
			expectedEnabled: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				assert.Equal(t, "/livez/ping", req.URL.Path)
				assert.Equal(t, http.MethodHead, req.Method)
				for k, v := range tc.responseHeaders {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.statusCode)
			}))
			defer server.Close()

			enabled, err := isAPFEnabled(ctx, &rest.Config{Host: server.URL})
			assert.NoError(t, err)
			assert.Equal(t, tc.expectedEnabled, enabled)
		})
	}
}

func Test_isAPFEnabled_invalidHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	enabled, err := isAPFEnabled(ctx, &rest.Config{Host: "://invalid"})
	assert.Error(t, err)
	assert.False(t, enabled)
}
