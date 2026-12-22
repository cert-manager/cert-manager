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
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"time"

	flowcontrolapi "k8s.io/api/flowcontrol/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
	"k8s.io/client-go/util/flowcontrol"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	logf "github.com/cert-manager/cert-manager/pkg/logs"
)

const (
	// Rate limits used when none are configured and API Priority and Fairness
	// (AP&F) is not detected.
	fallbackQPS   float32 = 20
	fallbackBurst int32   = 50

	// lowQPS is the value below which a configured QPS is likely to be a mistake.
	lowQPS float32 = 5

	apfProbeTimeout = 5 * time.Second
)

// ConfigureRateLimits sets the client-side rate limits of the supplied config.
//
//   - If qps and burst are nil, client-side rate limiting is disabled when the
//     API server has AP&F enabled. Otherwise conservative limits are applied.
//   - If qps and burst are -1, client-side rate limiting is disabled.
//   - Any other values are applied, whether or not AP&F is enabled.
//
// All clients built from the config, or from copies of it, share one rate
// limiter. Use WithoutRateLimits or WithOwnRateLimiter for clients that must not
// compete for the same budget.
func ConfigureRateLimits(ctx context.Context, config *rest.Config, qps *float32, burst *int32) error {
	log := logf.FromContext(ctx, "rate-limits")

	if (qps == nil) != (burst == nil) {
		return errors.New("the Kubernetes API QPS and burst must be set together")
	}

	// Expose the time that requests spend waiting for the rate limiter, so that
	// client-side throttling can be observed.
	ctrlmetrics.RegisterRESTClientMetrics(ctrlmetrics.MetricRateLimiterLatency)

	if qps == nil {
		probeCtx, cancel := context.WithTimeout(ctx, apfProbeTimeout)
		defer cancel()

		apfEnabled, err := isAPFEnabled(probeCtx, config)
		if err != nil {
			log.Error(err, "Failed to determine whether API Priority and Fairness is enabled, falling back to client-side rate limiting")
		}
		if apfEnabled {
			qps, burst = new(float32(-1)), new(int32(-1))
		} else {
			qps, burst = new(fallbackQPS), new(fallbackBurst)
		}
	}

	if *qps < 0 {
		log.V(logf.InfoLevel).Info("client-side rate limiting of Kubernetes API requests is disabled")
		disableRateLimits(config)
		return nil
	}

	if *qps == 0 || *burst <= 0 {
		return fmt.Errorf("the Kubernetes API QPS (%v) and burst (%d) must be greater than 0, or both -1", *qps, *burst)
	}
	if *qps < lowQPS {
		log.V(logf.WarnLevel).Info("the configured Kubernetes API QPS is very low and may cause long delays", "qps", *qps, "burst", *burst)
	}

	log.V(logf.InfoLevel).Info("client-side rate limiting of Kubernetes API requests is enabled", "qps", *qps, "burst", *burst)
	config.QPS = *qps
	config.Burst = int(*burst)
	config.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(config.QPS, config.Burst)
	return nil
}

// WithoutRateLimits returns a copy of the config with client-side rate limiting
// disabled. It is for leader election clients: if lease renewals had to wait
// behind other requests, the leader could lose its lease.
func WithoutRateLimits(config *rest.Config) *rest.Config {
	config = rest.CopyConfig(config)
	disableRateLimits(config)
	return config
}

// WithOwnRateLimiter returns a copy of the config that has the same limits but
// does not share its rate limiter with the original.
func WithOwnRateLimiter(config *rest.Config) *rest.Config {
	config = rest.CopyConfig(config)
	if config.RateLimiter != nil {
		config.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(config.QPS, config.Burst)
	}
	return config
}

func disableRateLimits(config *rest.Config) {
	config.QPS = -1
	config.Burst = -1
	config.RateLimiter = nil
}

// serverUrl returns the base URL for the cluster based on the supplied config.
// Host and Version are required. GroupVersion is ignored.
// Based on `serverURL` from kubernetes-sigs/cli-utils
func serverURL(config *rest.Config) (*url.URL, error) {
	// TODO: move the default to secure when the apiserver supports TLS by default
	// config.Insecure is taken to mean "I want HTTPS but don't bother checking the certs against a CA."
	hasCA := len(config.CAFile) != 0 || len(config.CAData) != 0
	hasCert := len(config.CertFile) != 0 || len(config.CertData) != 0
	defaultTLS := hasCA || hasCert || config.Insecure
	host := config.Host
	if host == "" {
		host = "localhost"
	}

	hostURL, _, err := rest.DefaultServerURL(host, config.APIPath, schema.GroupVersion{}, defaultTLS)
	return hostURL, err
}

// Based on `IsEnabled` from kubernetes-sigs/cli-utils
func isAPFEnabled(ctx context.Context, config *rest.Config) (bool, error) {
	tcfg, err := config.TransportConfig()
	if err != nil {
		return false, fmt.Errorf("building transport config: %w", err)
	}
	rt, err := transport.New(tcfg)
	if err != nil {
		return false, fmt.Errorf("building round tripper: %w", err)
	}

	u, err := serverURL(config)
	if err != nil {
		return false, fmt.Errorf("parsing API server host URL: %w", err)
	}

	u.Path = path.Join(u.Path, "livez/ping")

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u.String(), nil)
	if err != nil {
		return false, fmt.Errorf("building request: %w", err)
	}

	if config.UserAgent != "" {
		req.Header.Set("User-Agent", config.UserAgent)
	}

	resp, err := rt.RoundTrip(req)
	if err != nil {
		return false, fmt.Errorf("making %s request: %w", u.Path, err)
	}

	if resp.Body != nil {
		resp.Body.Close()
	}

	// If the flowcontrol header is present, AP&F is enabled.
	if value := resp.Header.Get(flowcontrolapi.ResponseHeaderMatchedFlowSchemaUID); value != "" {
		return true, nil
	}

	return false, nil
}
