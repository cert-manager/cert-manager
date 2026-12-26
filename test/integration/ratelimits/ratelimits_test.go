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

package ratelimits

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	"github.com/cert-manager/cert-manager/test/apiserver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// runControlPlane starts an API server and returns the path of a kubeconfig file
// for it.
func runControlPlane(t *testing.T, options ...func(*envtest.Environment)) string {
	t.Helper()

	env, stop := apiserver.RunBareControlPlane(t, options...)
	t.Cleanup(stop)

	user, err := env.ControlPlane.AddUser(envtest.User{Name: "test-user", Groups: []string{"system:masters"}}, env.Config)
	require.NoError(t, err)
	kubeconfig, err := user.KubeConfig()
	require.NoError(t, err)

	path := filepath.Join(t.TempDir(), "kubeconfig")
	require.NoError(t, os.WriteFile(path, kubeconfig, 0o600))
	return path
}

func buildRESTConfig(t *testing.T, kubeconfig string) *rest.Config {
	t.Helper()

	factory, err := controllerpkg.NewContextFactory(t.Context(), controllerpkg.ContextOptions{Kubeconfig: kubeconfig})
	require.NoError(t, err)
	ctx, err := factory.Build()
	require.NoError(t, err)
	return ctx.RESTConfig
}

// TestDefaultRateLimits checks that a real API server is probed correctly when
// no rate limits are configured.
func TestDefaultRateLimits(t *testing.T) {
	t.Run("API Priority and Fairness enabled", func(t *testing.T) {
		config := buildRESTConfig(t, runControlPlane(t))
		assert.Nil(t, config.RateLimiter)
		assert.Equal(t, float32(-1), config.QPS)
	})

	t.Run("API Priority and Fairness disabled", func(t *testing.T) {
		config := buildRESTConfig(t, runControlPlane(t, func(env *envtest.Environment) {
			env.ControlPlane.GetAPIServer().Configure().Set("enable-priority-and-fairness", "false")
		}))
		require.NotNil(t, config.RateLimiter)
		assert.Equal(t, float32(20), config.QPS)
		assert.Equal(t, 50, config.Burst)
	})
}

// TestLeaderElectionWithHardLimit checks that the lease is still renewed when
// there are more requests than the configured rate limit allows.
func TestLeaderElectionWithHardLimit(t *testing.T) {
	factory, err := controllerpkg.NewContextFactory(t.Context(), controllerpkg.ContextOptions{
		Kubeconfig:         runControlPlane(t),
		KubernetesAPIQPS:   new(float32(1)),
		KubernetesAPIBurst: new(int32(1)),
	})
	require.NoError(t, err)
	reconcilerCtx, err := factory.Build("reconciler")
	require.NoError(t, err)
	leaderElectionCtx, err := factory.BuildForLeaderElection()
	require.NoError(t, err)

	loadCtx, stopLoad := context.WithCancel(t.Context())
	defer stopLoad()
	for range 30 {
		go func() {
			for loadCtx.Err() == nil {
				_, _ = reconcilerCtx.Client.CoreV1().Namespaces().List(loadCtx, metav1.ListOptions{})
			}
		}()
	}

	lock, err := resourcelock.New(resourcelock.LeasesResourceLock, "default", "test",
		leaderElectionCtx.Client.CoreV1(), leaderElectionCtx.Client.CoordinationV1(),
		resourcelock.ResourceLockConfig{Identity: "test"})
	require.NoError(t, err)

	started, stopped := make(chan struct{}), make(chan struct{})
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock:          lock,
		LeaseDuration: 4 * time.Second,
		RenewDeadline: 3 * time.Second,
		RetryPeriod:   500 * time.Millisecond,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(context.Context) { close(started) },
			OnStoppedLeading: func() { close(stopped) },
		},
	})
	require.NoError(t, err)

	electionCtx, stopElection := context.WithCancel(t.Context())
	go elector.Run(electionCtx)
	defer func() {
		stopElection()
		<-stopped
	}()

	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the lease was not acquired")
	}
	select {
	case <-stopped:
		t.Fatal("the lease was lost")
	case <-time.After(8 * time.Second):
	}
}
