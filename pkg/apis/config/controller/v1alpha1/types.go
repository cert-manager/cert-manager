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

type ControllerConfiguration struct {
	metav1.TypeMeta `json:",inline"`

	// kubeConfig is the kubeconfig file used to connect to the Kubernetes apiserver.
	// If not specified, the controller will attempt to load the in-cluster-config.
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
	// Leader election is not limited, and events have their own limit of the same size.
	// TODO: floats are not recommended. Maybe we should use resource.Quantity? https://kubernetes.io/docs/reference/kubernetes-api/common-definitions/quantity/
	KubernetesAPIQPS *float32 `json:"kubernetesAPIQPS,omitempty"`

	// The maximum burst of queries sent to the Kubernetes API server.
	// Must be set if kubernetesAPIQPS is set, and must not be less than it.
	KubernetesAPIBurst *int32 `json:"kubernetesAPIBurst,omitempty"`

	// If set, this limits the scope of cert-manager to a single namespace and
	// ClusterIssuers are disabled. If not specified, all namespaces will be
	// watched
	Namespace string `json:"namespace,omitempty"`

	// Namespace to store resources owned by cluster scoped resources such as ClusterIssuer in.
	ClusterResourceNamespace string `json:"clusterResourceNamespace,omitempty"`

	// LeaderElectionConfig configures the behaviour of the leader election
	LeaderElectionConfig LeaderElectionConfig `json:"leaderElectionConfig"`

	// A list of controllers to enable.
	// ['*'] enables all controllers,
	// ['foo'] enables only the foo controller
	// ['*', '-foo'] disables the controller named foo.
	Controllers []string `json:"controllers,omitempty"`

	// Whether an issuer may make use of ambient credentials. 'Ambient
	// Credentials' are credentials drawn from the environment, metadata services,
	// or local files which are not explicitly configured in the Issuer API
	// object. When this flag is enabled, the following sources for
	// credentials are also used: AWS - All sources the Go SDK defaults to,
	// notably including any EC2 IAM roles available via instance metadata.
	IssuerAmbientCredentials *bool `json:"issuerAmbientCredentials,omitempty"`

	// Whether a cluster-issuer may make use of ambient credentials for issuers.
	// 'Ambient Credentials' are credentials drawn from the environment, metadata
	// services, or local files which are not explicitly configured in the
	// ClusterIssuer API object. When this flag is enabled, the following sources
	// for credentials are also used: AWS - All sources the Go SDK defaults to,
	// notably including any EC2 IAM roles available via instance metadata.
	ClusterIssuerAmbientCredentials *bool `json:"clusterIssuerAmbientCredentials,omitempty"`

	// Whether to set the certificate resource as an owner of secret where the
	// tls certificate is stored. When this flag is enabled, the secret will be
	// automatically removed when the certificate resource is deleted.
	EnableCertificateOwnerRef *bool `json:"enableCertificateOwnerRef,omitempty"`

	// Whether gateway API integration is enabled within cert-manager. The
	// ExperimentalGatewayAPISupport feature gate must also be enabled (default
	// as of 1.15).
	//
	// Deprecated: use GatewayAPIConfig.Enabled instead.
	EnableGatewayAPI *bool `json:"enableGatewayAPI,omitempty"`

	// Specifies whether the ListenerSet controller should be enabled with-in cert-manager.
	// This along with ListenerSet feature gate enabled allows the user to consume ListenerSet
	// for self-service TLS.
	//
	// Deprecated: use GatewayAPIConfig.EnableListenerSet instead.
	EnableGatewayAPIListenerSet *bool `json:"enableGatewayAPIListenerSet,omitempty"`

	// Specify which annotations should/shouldn't be copied from Certificate to
	// CertificateRequest and Order, as well as from CertificateSigningRequest to
	// Order, by passing a list of annotation key prefixes. A prefix starting with
	// a dash(-) specifies an annotation that shouldn't be copied. Example:
	// '*,-kubectl.kubernetes.io/'- all annotations will be copied apart from the
	// ones where the key is prefixed with 'kubectl.kubernetes.io/'.
	CopiedAnnotationPrefixes []string `json:"copiedAnnotationPrefixes,omitempty"`

	// The number of concurrent workers for each controller.
	NumberOfConcurrentWorkers *int32 `json:"numberOfConcurrentWorkers,omitempty"`

	// The maximum number of challenges that can be scheduled as 'processing' at once.
	MaxConcurrentChallenges *int32 `json:"maxConcurrentChallenges,omitempty"`

	// The host and port that the metrics endpoint should listen on.
	MetricsListenAddress string `json:"metricsListenAddress,omitempty"`

	// TLS config for the metrics endpoint
	MetricsTLSConfig sharedv1alpha1.TLSConfig `json:"metricsTLSConfig"`

	// The host and port address, separated by a ':', that the healthz server
	// should listen on.
	HealthzListenAddress string `json:"healthzListenAddress,omitempty"`

	// Enable profiling for controller.
	EnablePprof *bool `json:"enablePprof"`

	// The host and port that Go profiler should listen on, i.e localhost:6060.
	// Ensure that profiler is not exposed on a public address. Profiler will be
	// served at /debug/pprof.
	PprofAddress string `json:"pprofAddress,omitempty"`

	// logging configures the logging behaviour of the controller.
	// https://pkg.go.dev/k8s.io/component-base@v0.27.3/logs/api/v1#LoggingConfiguration
	Logging logsapi.LoggingConfiguration `json:"logging"`

	// featureGates is a map of feature names to bools that enable or disable experimental
	// features.
	// +optional
	FeatureGates map[string]bool `json:"featureGates,omitempty"`

	// ingressShimConfig configures the behaviour of the ingress-shim controller
	IngressShimConfig IngressShimConfig `json:"ingressShimConfig,omitzero"`

	// acmeHTTP01Config configures the behaviour of the ACME HTTP01 challenge solver
	ACMEHTTP01Config ACMEHTTP01Config `json:"acmeHTTP01Config,omitzero"`

	// acmeDNS01Config configures the behaviour of the ACME DNS01 challenge solver
	ACMEDNS01Config ACMEDNS01Config `json:"acmeDNS01Config,omitzero"`

	// pemSizeLimitsConfig configures the maximum sizes for PEM-encoded data
	PEMSizeLimitsConfig PEMSizeLimitsConfig `json:"pemSizeLimitsConfig,omitzero"`

	// gatewayAPI configures the behaviour of the Gateway API integration
	GatewayAPIConfig GatewayAPIConfig `json:"gatewayAPI,omitzero"`

	// certificateRequestMinimumBackoffDuration configures the minimum backoff duration
	// when a certificate request fails (default 1h). The backoff delay starts at
	// this value and is exponentially increased with each consecutive failure,
	// up to the configured maximum backoff duration.
	CertificateRequestMinimumBackoffDuration *sharedv1alpha1.Duration `json:"certificateRequestMinimumBackoffDuration,omitempty"`

	// certificateRequestMaximumBackoffDuration configures the maximum backoff duration
	// when a certificate request fails. The backoff delay starts at
	// the minimum backoff duration and is exponentially increased with
	// each consecutive failure, but will never exceed this maximum (default 32h).
	CertificateRequestMaximumBackoffDuration *sharedv1alpha1.Duration `json:"certificateRequestMaximumBackoffDuration,omitempty"`
}

type LeaderElectionConfig struct {
	sharedv1alpha1.LeaderElectionConfig `json:",inline"`

	// Leader election healthz checks within this timeout period after the lease
	// expires will still return healthy.
	HealthzTimeout *sharedv1alpha1.Duration `json:"healthzTimeout,omitempty"`
}

type IngressShimConfig struct {
	// Default issuer/certificates details consumed by ingress-shim
	// Name of the Issuer to use when the tls is requested but issuer name is
	// not specified on the ingress resource.
	DefaultIssuerName string `json:"defaultIssuerName,omitempty"`

	// Kind of the Issuer to use when the TLS is requested but issuer kind is not
	// specified on the ingress resource.
	DefaultIssuerKind string `json:"defaultIssuerKind,omitempty"`

	// Group of the Issuer to use when the TLS is requested but issuer group is
	// not specified on the ingress resource.
	DefaultIssuerGroup string `json:"defaultIssuerGroup,omitempty"`

	// The annotation consumed by the ingress-shim controller to indicate an ingress
	// is requesting a certificate
	DefaultAutoCertificateAnnotations []string `json:"defaultAutoCertificateAnnotations,omitempty"`

	// ExtraCertificateAnnotations is a list of annotations which should be copied from
	// and ingress-like object to a Certificate.
	ExtraCertificateAnnotations []string `json:"extraCertificateAnnotations,omitempty"`
}

type ACMEHTTP01Config struct {
	// The Docker image to use to solve ACME HTTP01 challenges. You most likely
	// will not need to change this parameter unless you are testing a new
	// feature or developing cert-manager.
	SolverImage string `json:"solverImage,omitempty"`

	// Defines the resource request CPU size when spawning new ACME HTTP01
	// challenge solver pods.
	SolverResourceRequestCPU string `json:"solverResourceRequestCPU,omitempty"`

	// Defines the resource request Memory size when spawning new ACME HTTP01
	// challenge solver pods.
	SolverResourceRequestMemory string `json:"solverResourceRequestMemory,omitempty"`

	// Defines the resource limits CPU size when spawning new ACME HTTP01
	// challenge solver pods.
	SolverResourceLimitsCPU string `json:"solverResourceLimitsCPU,omitempty"`

	// Defines the resource limits Memory size when spawning new ACME HTTP01
	// challenge solver pods.
	SolverResourceLimitsMemory string `json:"solverResourceLimitsMemory,omitempty"`

	// Defines the ability to run the http01 solver as root for troubleshooting
	// issues
	SolverRunAsNonRoot *bool `json:"solverRunAsNonRoot,omitempty"`

	// Defines the runtime class used when spawning new ACME HTTP01 challenge
	// solver pods.
	SolverRuntimeClassName string `json:"solverRuntimeClassName,omitempty"`

	// A list of comma separated dns server endpoints used for
	// ACME HTTP01 check requests. This should be a list containing host and
	// port, for example ["8.8.8.8:53","8.8.4.4:53"]
	// Allows specifying a list of custom nameservers to perform HTTP01 checks on.
	SolverNameservers []string `json:"solverNameservers,omitempty"`

	// Extra labels applied to all dynamically-created ACME HTTP01 solver
	// resources (pods, services, ingresses, or Gateway API HTTPRoutes). Applied
	// in addition to the standard ACME challenge identification labels.
	// The following ACME identity label keys are reserved and will be silently
	// ignored: acme.cert-manager.io/http-domain, acme.cert-manager.io/http-token,
	// acme.cert-manager.io/http01-solver.
	SolverExtraLabels map[string]string `json:"solverExtraLabels,omitempty"`

	// Defines the ability to run the http01 solver with ProxyProtocol.
	// If true, ACME HTTP-01 solver pods require a PROXY protocol v1 or v2 header on every connection.
	// Only enable this if every connection to the solver pods comes through a proxy that sends the header.
	SolverProxyProtocol *bool `json:"solverProxyProtocol,omitempty"`
}

type ACMEDNS01Config struct {
	// Each nameserver can be either the IP address and port of a standard
	// recursive DNS server, or the endpoint to an RFC 8484 DNS over HTTPS
	// endpoint. For example, the following values are valid:
	//  - "8.8.8.8:53" (Standard DNS)
	//  - "https://1.1.1.1/dns-query" (DNS over HTTPS)
	RecursiveNameservers []string `json:"recursiveNameservers,omitempty"`

	// When true, cert-manager will only ever query the configured DNS resolvers
	// to perform the ACME DNS01 self check. This is useful in DNS constrained
	// environments, where access to authoritative nameservers is restricted.
	// Enabling this option could cause the DNS01 self check to take longer
	// due to caching performed by the recursive nameservers.
	RecursiveNameserversOnly *bool `json:"recursiveNameserversOnly,omitempty"`

	// The duration the controller should wait between a propagation check. Despite
	// the name, this flag is used to configure the wait period for both DNS01 and
	// HTTP01 challenge propagation checks. For DNS01 challenges the propagation
	// check verifies that a TXT record with the challenge token has been created.
	// For HTTP01 challenges the propagation check verifies that the challenge
	// token is served at the challenge URL. This should be a valid duration
	// string, for example 180s or 1h
	CheckRetryPeriod *sharedv1alpha1.Duration `json:"checkRetryPeriod,omitempty"`
}

type GatewayAPIConfig struct {
	// Enabled specifies whether Gateway API integration is enabled within cert-manager.
	// The ExperimentalGatewayAPISupport feature gate must also be enabled (default as of 1.15).
	Enabled *bool `json:"enabled,omitempty"`

	// EnableListenerSet specifies whether the ListenerSet controller should be enabled
	// within cert-manager. This along with the ListenerSet feature gate enabled allows
	// the user to consume ListenerSet for self-service TLS.
	EnableListenerSet *bool `json:"enableListenerSet,omitempty"`

	// ExtraProtocols is a list of additional Gateway Listener protocol types that
	// the Gateway API shim should treat as TLS-capable. By default, only HTTPS
	// and TLS protocol types are processed. Each entry must exactly match the
	// protocol string as it appears on the Gateway Listener, e.g. "DTLS".
	ExtraProtocols []string `json:"extraProtocols,omitempty"`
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
