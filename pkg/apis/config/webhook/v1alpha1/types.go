/*
Copyright 2021 The cert-manager Authors.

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

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logsapi "k8s.io/component-base/logs/api/v1"

	sharedv1alpha1 "github.com/cert-manager/cert-manager/pkg/apis/config/shared/v1alpha1"
)

// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object

type WebhookConfiguration struct {
	metav1.TypeMeta `json:",inline"`

	// securePort is the port number to listen on for secure TLS connections from the kube-apiserver.
	// If 0, a random available port will be chosen.
	// Defaults to 6443.
	SecurePort *int32 `json:"securePort,omitempty"`

	// healthzPort is the port number to listen on (using plaintext HTTP) for healthz connections.
	// If 0, a random available port will be chosen.
	// Defaults to 6080.
	HealthzPort *int32 `json:"healthzPort,omitempty"`

	// tlsConfig is used to configure the secure listener's TLS settings.
	TLSConfig sharedv1alpha1.TLSConfig `json:"tlsConfig"`

	// kubeConfig is the kubeconfig file used to connect to the Kubernetes apiserver.
	// If not specified, the webhook will attempt to load the in-cluster-config.
	KubeConfig string `json:"kubeConfig,omitempty"`

	// apiServerHost is used to override the API server connection address.
	//
	// Deprecated: use `kubeConfig` instead.
	APIServerHost string `json:"apiServerHost,omitempty"`

	// The maximum number of queries per second sent to the Kubernetes API server.
	// If kubernetesAPIQPS and kubernetesAPIBurst are not set, client-side rate
	// limiting is disabled if the API server has API Priority and Fairness
	// enabled. Otherwise it is limited to 20 queries per second with a burst of 50.
	// If both are -1, client-side rate limiting is disabled.
	// Otherwise both must be 1 or greater.
	KubernetesAPIQPS *float32 `json:"kubernetesAPIQPS,omitempty"`

	// The maximum burst of queries sent to the Kubernetes API server.
	// Must be set if kubernetesAPIQPS is set, and must not be less than it.
	KubernetesAPIBurst *int32 `json:"kubernetesAPIBurst,omitempty"`

	// enablePprof configures whether pprof is enabled.
	EnablePprof bool `json:"enablePprof"`

	// pprofAddress configures the address on which /debug/pprof endpoint will be served if enabled.
	// Defaults to 'localhost:6060'.
	PprofAddress string `json:"pprofAddress,omitempty"`

	// logging configures the logging behaviour of the webhook.
	// https://pkg.go.dev/k8s.io/component-base@v0.27.3/logs/api/v1#LoggingConfiguration
	Logging logsapi.LoggingConfiguration `json:"logging"`

	// featureGates is a map of feature names to bools that enable or disable experimental
	// features.
	// +optional
	FeatureGates map[string]bool `json:"featureGates,omitempty"`

	// The host and port that the metrics endpoint should listen on.
	// The value "0" disables the metrics server.
	// Defaults to '0.0.0.0:9402'.
	MetricsListenAddress string `json:"metricsListenAddress,omitempty"`

	// metricsTLSConfig is used to configure the metrics server TLS settings.
	MetricsTLSConfig sharedv1alpha1.TLSConfig `json:"metricsTLSConfig"`

	// EnableClientVerification turns on client verification of requests
	// made to the webhook server
	EnableClientVerification bool `json:"enableClientVerification,omitempty"`

	// ClientCAPath is the CA certificate name which server used to verify remote(client)'s certificate.
	// Defaults to "", which means server does not verify client's certificate.
	ClientCAPath string `json:"clientCAPath,omitempty"`

	// ClientCertificateSubjects is a list of acceptable subject names for client
	// certificates used by the apiserver to contact webhooks. Each entry will
	// be matched against the certificate's CommonName and DNS SubjectAltNames.
	// Multiple values allow zero-downtime rotations.
	ClientCertificateSubjects []string `json:"clientCertificateSubjects,omitempty"`

	// pemSizeLimitsConfig configures the maximum sizes for PEM-encoded data
	PEMSizeLimitsConfig PEMSizeLimitsConfig `json:"pemSizeLimitsConfig,omitzero"`
}

type PEMSizeLimitsConfig struct {
	// Maximum size for a single PEM-encoded certificate (in bytes).
	// Defaults to 36500 bytes.
	MaxCertificateSize *int32 `json:"maxCertificateSize,omitempty"`

	// Maximum size for a single PEM-encoded private key (in bytes).
	// Defaults to 13000 bytes.
	MaxPrivateKeySize *int32 `json:"maxPrivateKeySize,omitempty"`

	// Maximum size for a PEM-encoded certificate chain (in bytes).
	// Defaults to 95000 bytes.
	MaxChainLength *int32 `json:"maxChainLength,omitempty"`

	// Maximum size for PEM-encoded certificate bundles (in bytes).
	// Defaults to 330000 bytes.
	MaxBundleSize *int32 `json:"maxBundleSize,omitempty"`
}
