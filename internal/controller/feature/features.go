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

// feature contains controller's feature gate setup functionality. Do not import
// this package into any code that's shared with other components to prevent
// overwriting other component's feature gates, see i.e
// https://github.com/cert-manager/cert-manager/issues/6011
package feature

import (
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/component-base/featuregate"

	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

// see https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates/#feature-stages

const (
	// Copy & paste the following template when you add a new feature gate:
	// ========================== START TEMPLATE ==========================
	// Owner: @username
	//
	// FeatureName will enable XYZ feature.
	// Fill this section out with additional details about the feature.
	// FeatureName featuregate.Feature = "FeatureName"
	// =========================== END TEMPLATE ===========================

	// Owner: N/A
	//
	// ExperimentalCertificateSigningRequestControllers enables all CertificateSigningRequest
	// controllers that sign Kubernetes CertificateSigningRequest resources
	ExperimentalCertificateSigningRequestControllers featuregate.Feature = "ExperimentalCertificateSigningRequestControllers"

	// Owner: N/A
	//
	// ExperimentalGatewayAPISupport enables the gateway-shim controller and adds support for
	// the Gateway API to the HTTP-01 challenge solver.
	ExperimentalGatewayAPISupport featuregate.Feature = "ExperimentalGatewayAPISupport"

	// Owner: @joshvanl
	//
	// AdditionalCertificateOutputFormats enable output additional format
	AdditionalCertificateOutputFormats featuregate.Feature = "AdditionalCertificateOutputFormats"

	// Owner: @joshvanl
	//
	// ServerSideApply enables the use of ServerSideApply in all API calls.
	ServerSideApply featuregate.Feature = "ServerSideApply"

	// Owner: @spockz , @irbekrm
	//
	// LiteralCertificateSubject will enable providing a subject in the Certificate that will be used literally in the CertificateSigningRequest. The subject can be provided via `LiteralSubject` field on `Certificate`'s spec.
	// This feature gate must be used together with LiteralCertificateSubject webhook feature gate.
	// See https://github.com/cert-manager/cert-manager/issues/3203 and https://github.com/cert-manager/cert-manager/issues/4424 for context.
	LiteralCertificateSubject featuregate.Feature = "LiteralCertificateSubject"

	// Owner: @inteon
	//
	// StableCertificateRequestName will enable generation of CertificateRequest resources with a fixed name. The name of the CertificateRequest will be a function of Certificate resource name and its revision
	// This feature gate will disable auto-generated CertificateRequest name
	// Github Issue: https://github.com/cert-manager/cert-manager/issues/4956
	StableCertificateRequestName featuregate.Feature = "StableCertificateRequestName"

	// Owner: @SgtCoDFish
	//
	// UseCertificateRequestBasicConstraints will add Basic Constraints section in the Extension Request of the Certificate Signing Request
	// This feature will add BasicConstraints section with CA field defaulting to false; CA field will be set true if the Certificate resource spec has isCA as true
	// Github Issue: https://github.com/cert-manager/cert-manager/issues/5539
	UseCertificateRequestBasicConstraints featuregate.Feature = "UseCertificateRequestBasicConstraints"

	// Owner: @irbekrm
	//
	// SecretsFilteredCaching reduces controller's memory consumption by
	// filtering which Secrets are cached in full using
	// `controller.cert-manager.io/fao` label. By default all Certificate
	// Secrets are labelled with controller.cert-manager.io/fao label. Users
	// can also label other Secrets, such as issuer credentials Secrets that
	// they know cert-manager will need to access, to speed up issuance.
	// See https://github.com/cert-manager/cert-manager/blob/master/design/20221205-memory-management.md
	SecretsFilteredCaching featuregate.Feature = "SecretsFilteredCaching"

	// Owner: @inteon
	//
	// DisallowInsecureCSRUsageDefinition will prevent the webhook from allowing
	// CertificateRequest's usages to be only defined in the CSR, while leaving
	// the usages field empty.
	DisallowInsecureCSRUsageDefinition featuregate.Feature = "DisallowInsecureCSRUsageDefinition"

	// Owner: @tanujd11
	//
	// NameConstraints adds support for Name Constraints in Certificate resources
	// with IsCA=true.
	// Github Issue: https://github.com/cert-manager/cert-manager/issues/3655
	NameConstraints featuregate.Feature = "NameConstraints"

	// Owner: @SpectralHiss, @wallrj-cyberark
	//
	// OtherNames adds support for OtherName Subject Alternative Name values in
	// Certificate resources.
	// Github Issue: https://github.com/cert-manager/cert-manager/issues/6393
	OtherNames featuregate.Feature = "OtherNames"

	// Owner: @jsoref
	//
	// UseDomainQualifiedFinalizer changes the finalizer added to cert-manager created
	// resources to acme.cert-manager.io/finalizer instead of finalizer.acme.cert-manager.io.
	// GitHub Issue: https://github.com/cert-manager/cert-manager/issues/7266
	UseDomainQualifiedFinalizer featuregate.Feature = "UseDomainQualifiedFinalizer"

	// Owner: N/A
	// Flag deprecated: v1.17
	// Flag removed: v1.18
	//
	// ValidateCAA is a now-removed feature gate which enabled CAA checking when issuing certificates
	// This was never widely adopted, and without an owner to sponsor it we decided to deprecate
	// this feature gate and then remove it.
	// The feature gate is still defined here so that users who specify the feature gate aren't
	// hit with "unknown feature gate" errors which crash the controller, but this is a no-op
	// and only prints a log line if added.
	ValidateCAA featuregate.Feature = "ValidateCAA"

	// Owner: @wallrj
	//
	// DefaultPrivateKeyRotationPolicyAlways change the default value of
	// `Certificate.Spec.PrivateKey.RotationPolicy` to `Always`.
	// Why? Because the old default (`Never`) was unintuitive and insecure. For
	// example, if a private key is exposed, users may (reasonably) assume that
	// re-issuing a certificate (e.g. using cmctl renew) will generate a new
	// private key, but it won't unless the user has explicitly set
	// rotationPolicy: Always on the Certificate resource.
	// This feature skipped the Alpha phase and was instead introduced as a Beta
	// feature, because it is thought be low-risk feature and because we want to
	// accelerate the adoption of this important security feature.
	DefaultPrivateKeyRotationPolicyAlways featuregate.Feature = "DefaultPrivateKeyRotationPolicyAlways"

	// Owner: @sspreitzer, @wallrj
	//
	// ACMEHTTP01IngressPathTypeExact will use Ingress pathType `Exact`.
	// `ACMEHTTP01IngressPathTypeExact` changes the default `pathType` for ACME
	// HTTP01 Ingress based challenges to `Exact`. This security feature ensures
	// that the challenge path (which is an exact path) is not misinterpreted as
	// a regular expression or some other Ingress specific (ImplementationSpecific)
	// parsing. This allows HTTP01 challenges to be solved when using standards
	// compliant Ingress controllers such as Cilium. The old default
	// `ImplementationSpecific`` can be reinstated by disabling this feature gate.
	// You may need to disable the feature for compatibility with ingress-nginx.
	// See: https://cert-manager.io/docs/releases/release-notes/release-notes-1.18
	ACMEHTTP01IngressPathTypeExact featuregate.Feature = "ACMEHTTP01IngressPathTypeExact"

	// Owner: @hjoshi123
	//
	// ListenerSet enables listenerset controller which will allow support for
	// self-service TLS configuration through the use of ListenerSet resources supported
	// by GatewayAPI. This featuregate also requires GatewayAPI feature gate to be enabled.
	ListenerSets featuregate.Feature = "ListenerSets"

	// Owner: @hjoshi123
	//
	// ACMEUseARI enables cert-manager to fetch renewal information as specified in RFC 9773.
	// If the CA server doesn't support ARI or doesn't return renewalInfo in the response, this
	// falls back to the existing renewal logic. This featuregate also respects the existing
	// renewal windows configurations if specified.
	ACMEUseARI featuregate.Feature = "ACMEUseARI"

	// Owner: @SgtCoDFish, @FelixPhipps
	//
	// MLDSAPrivateKeys adds support for ML-DSA (FIPS 204) post-quantum private
	// keys, using the `MLDSA` private key algorithm on Certificate resources.
	// This feature gate must be enabled on both the controller and the webhook.
	// Design: https://github.com/cert-manager/cert-manager/blob/master/design/20261007.mldsa-private-keys.md
	// Github Issue: https://github.com/cert-manager/cert-manager/issues/8929
	MLDSAPrivateKeys featuregate.Feature = "MLDSAPrivateKeys"
)

func init() {
	runtime.Must(utilfeature.DefaultMutableFeatureGate.AddVersioned(defaultCertManagerFeatureGates))
}

// defaultCertManagerFeatureGates consists of all known cert-manager feature keys.
// To add a new feature, define a key for it above and add it here. The features will be
// available on the cert-manager controller binary.
//
// Each gate lists all its stages, oldest first, with the minor release that
// introduced each stage. To promote a gate, append a stage and keep the others.
// If the webhook also defines the gate, make the same change there: the
// controller binary links both tables and panics if their histories differ.
var defaultCertManagerFeatureGates = map[featuregate.Feature]featuregate.VersionedSpecs{
	DisallowInsecureCSRUsageDefinition: {
		{Version: version.MustParse("1.13"), Default: true, PreRelease: featuregate.Beta},
		{Version: version.MustParse("1.15"), Default: true, PreRelease: featuregate.GA},
	},
	StableCertificateRequestName: {
		{Version: version.MustParse("1.10"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.13"), Default: true, PreRelease: featuregate.Beta},
	},
	SecretsFilteredCaching: {
		{Version: version.MustParse("1.12"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.13"), Default: true, PreRelease: featuregate.Beta},
	},

	ExperimentalCertificateSigningRequestControllers: {
		{Version: version.MustParse("1.4"), Default: false, PreRelease: featuregate.Alpha},
	},
	ExperimentalGatewayAPISupport: {
		{Version: version.MustParse("1.5"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.15"), Default: true, PreRelease: featuregate.Beta},
	},
	ListenerSets: {
		{Version: version.MustParse("1.20"), Default: false, PreRelease: featuregate.Alpha},
	},
	AdditionalCertificateOutputFormats: {
		{Version: version.MustParse("1.7"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.15"), Default: true, PreRelease: featuregate.Beta},
		{Version: version.MustParse("1.18"), Default: true, PreRelease: featuregate.GA},
	},
	ServerSideApply: {
		{Version: version.MustParse("1.8"), Default: false, PreRelease: featuregate.Alpha},
	},
	LiteralCertificateSubject: {
		{Version: version.MustParse("1.9"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.15"), Default: true, PreRelease: featuregate.Beta},
	},
	UseCertificateRequestBasicConstraints: {
		{Version: version.MustParse("1.11"), Default: false, PreRelease: featuregate.Alpha},
	},
	NameConstraints: {
		{Version: version.MustParse("1.14"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.17"), Default: true, PreRelease: featuregate.Beta},
	},
	OtherNames: {
		{Version: version.MustParse("1.14"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.20"), Default: true, PreRelease: featuregate.Beta},
	},
	UseDomainQualifiedFinalizer: {
		{Version: version.MustParse("1.16"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.17"), Default: true, PreRelease: featuregate.Beta},
		{Version: version.MustParse("1.18"), Default: true, PreRelease: featuregate.GA},
	},
	DefaultPrivateKeyRotationPolicyAlways: {
		{Version: version.MustParse("1.18"), Default: true, PreRelease: featuregate.Beta},
		{Version: version.MustParse("1.20"), Default: true, PreRelease: featuregate.GA},
	},
	ACMEHTTP01IngressPathTypeExact: {
		{Version: version.MustParse("1.18"), Default: true, PreRelease: featuregate.Beta},
	},
	ACMEUseARI: {
		{Version: version.MustParse("1.21"), Default: false, PreRelease: featuregate.Alpha},
	},
	MLDSAPrivateKeys: {
		{Version: version.MustParse("1.22"), Default: false, PreRelease: featuregate.Alpha},
	},

	// NB: Deprecated + removed feature gates are kept here.
	// `featuregate.Deprecated` exists, but will cause the featuregate library
	// to emit its own warning when the gate is set:
	// > W...] Setting deprecated feature gate ValidateCAA=true. It will be removed in a future release.
	// So we have to set to Alpha to avoid that. `PreAlpha` also exists, but
	// setting a PreAlpha gate is an error.

	// If we simply remove the gate from here, then anyone still setting it will
	// see an error and the controller will enter CrashLoopBackOff:
	// > E...] "error executing command" err="failed to set feature gates from initial flags-based config: unrecognized feature gate: ValidateCAA" logger="cert-manager"
	// So we leave it here, set to alpha.
	ValidateCAA: {
		{Version: version.MustParse("0.7"), Default: false, PreRelease: featuregate.Alpha},
	},
}
