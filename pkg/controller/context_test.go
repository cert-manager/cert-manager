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

package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	flowcontrolapi "k8s.io/api/flowcontrol/v1"
)

func Test_NewContextFactory(t *testing.T) {
	// The configured limits are used even if API Priority and Fairness is enabled.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID, "unused-uuid")
	}))
	defer server.Close()

	ctxFactory, err := NewContextFactory(t.Context(), ContextOptions{
		APIServerHost:      server.URL,
		KubernetesAPIQPS:   new(float32(10)),
		KubernetesAPIBurst: new(int32(10)),
	})
	assert.NoError(t, err)

	// Ensure a single RateLimiter is preserved across Contexts.
	ctx1, err := ctxFactory.Build("test-1")
	assert.NoError(t, err)
	ctx2, err := ctxFactory.Build("test-2")
	assert.NoError(t, err)

	assert.NotNil(t, ctx1.RESTConfig.RateLimiter)
	assert.Same(t, ctx1.RESTConfig.RateLimiter, ctx2.RESTConfig.RateLimiter)
	assert.Equal(t, float32(10), ctx1.RESTConfig.RateLimiter.QPS())

	// Events have their own RateLimiter with the same limits.
	assert.NotNil(t, ctxFactory.eventRestConfig.RateLimiter)
	assert.NotSame(t, ctx1.RESTConfig.RateLimiter, ctxFactory.eventRestConfig.RateLimiter)
	assert.Equal(t, float32(10), ctxFactory.eventRestConfig.RateLimiter.QPS())

	// Leader election is not rate limited.
	leaderElectionCtx, err := ctxFactory.BuildForLeaderElection()
	assert.NoError(t, err)
	assert.Nil(t, leaderElectionCtx.RESTConfig.RateLimiter)
	assert.Equal(t, float32(-1), leaderElectionCtx.RESTConfig.QPS)
}
