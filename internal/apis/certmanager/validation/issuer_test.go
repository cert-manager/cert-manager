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

package validation

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/utils/clock"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"

	cmacme "github.com/cert-manager/cert-manager/internal/apis/acme"
	cmapi "github.com/cert-manager/cert-manager/internal/apis/certmanager"
	cmmeta "github.com/cert-manager/cert-manager/internal/apis/meta"
	pubcmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	unitcrypto "github.com/cert-manager/cert-manager/test/unit/crypto"
)

var (
	validCloudDNSProvider = cmacme.ACMEIssuerDNS01ProviderCloudDNS{
		ServiceAccount: &validSecretKeyRef,
		Project:        "valid",
	}
	validSecretKeyRef = cmmeta.SecretKeySelector{
		Name: "valid",
		Key:  "validkey",
	}
	// TODO (JS): Missing test for validCloudflareProvider
	//nolint: unused
	validCloudflareProvider = cmacme.ACMEIssuerDNS01ProviderCloudflare{
		APIKey: &validSecretKeyRef,
		Email:  "valid",
	}
	validACMEIssuer = cmacme.ACMEIssuer{
		Email:      "valid-email",
		Server:     "valid-server",
		PrivateKey: validSecretKeyRef,
	}
	validVaultIssuer = cmapi.VaultIssuer{
		Auth: cmapi.VaultAuth{
			TokenSecretRef: &validSecretKeyRef,
		},
		Server: "something",
		Path:   "a/b/c",
	}
)

func TestValidateVaultIssuerConfig(t *testing.T) {
	caBundle := unitcrypto.MustCreateCryptoBundle(t,
		&pubcmapi.Certificate{Spec: pubcmapi.CertificateSpec{CommonName: "test"}},
		clock.RealClock{},
	).CertBytes

	fldPath := field.NewPath("spec")
	scenarios := map[string]struct {
		spec *cmapi.VaultIssuer
		errs []*field.Error
	}{
		"vault issuer defines both caBundle and caBundleSecretRef": {
			spec: &cmapi.VaultIssuer{
				Server:   "https://vault.example.com",
				Path:     "secret/path",
				CABundle: caBundle,
				CABundleSecretRef: &cmmeta.SecretKeySelector{
					Key:  "ca.crt",
					Name: "test-secret",
				},
				Auth: cmapi.VaultAuth{
					TokenSecretRef: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("caBundle"), "<snip>", "specified caBundle and caBundleSecretRef cannot be used together"),
				field.Invalid(fldPath.Child("caBundleSecretRef"), "test-secret", "specified caBundleSecretRef and caBundle cannot be used together"),
			},
		},
		"valid vault issuer": {
			spec: &validVaultIssuer,
		},
		"vault issuer with missing fields": {
			spec: &cmapi.VaultIssuer{},
			errs: []*field.Error{
				field.Required(fldPath.Child("server"), ""),
				field.Required(fldPath.Child("path"), ""),
				field.Required(fldPath.Child("auth"), "please supply one of: appRole, kubernetes, tokenSecretRef, clientCertificate, aws"),
			},
		},
		"vault issuer with a CA bundle containing no valid certificates": {
			spec: &cmapi.VaultIssuer{
				Server:   "something",
				Path:     "a/b/c",
				CABundle: []byte("invalid"),
				Auth: cmapi.VaultAuth{
					TokenSecretRef: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("caBundle"), "<snip>", "error decoding certificate PEM block: unexpected non-PEM data in input"),
			},
		},
		"vault issuer define clientCertSecretRef but not clientKeySecretRef": {
			spec: &cmapi.VaultIssuer{
				Server: "https://vault.example.com",
				Path:   "secret/path",
				CABundleSecretRef: &cmmeta.SecretKeySelector{
					Key:  "ca.crt",
					Name: "test-secret",
				},
				ClientCertSecretRef: &cmmeta.SecretKeySelector{
					Key:  "tls.crt",
					Name: "test-secret",
				},
				Auth: cmapi.VaultAuth{
					TokenSecretRef: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("clientKeySecretRef"), "<snip>", "clientKeySecretRef must be provided when defining the clientCertSecretRef"),
			},
		},
		"vault issuer define clientKeySecretRef but not clientCertSecretRef": {
			spec: &cmapi.VaultIssuer{
				Server: "https://vault.example.com",
				Path:   "secret/path",
				CABundleSecretRef: &cmmeta.SecretKeySelector{
					Key:  "ca.crt",
					Name: "test-secret",
				},
				ClientKeySecretRef: &cmmeta.SecretKeySelector{
					Key:  "tls.key",
					Name: "test-secret",
				},
				Auth: cmapi.VaultAuth{
					TokenSecretRef: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("clientCertSecretRef"), "<snip>", "clientCertSecretRef must be provided when defining the clientKeySecretRef"),
			},
		},
		"invalid vault issuer: path contains '..' segments": {
			spec: &cmapi.VaultIssuer{
				Server: "https://vault.example.com",
				Path:   "pki/../sys/seal",
				Auth: cmapi.VaultAuth{
					TokenSecretRef: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("path"), "pki/../sys/seal", "must not contain '..' path segments"),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateVaultIssuerConfig(s.spec, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateVaultIssuerAuth(t *testing.T) {
	fldPath := field.NewPath("spec.auth")
	scenarios := map[string]struct {
		auth *cmapi.VaultAuth
		errs []*field.Error
	}{
		// For backwards compatibility, we allow the user to set all auth types.
		// We have documented in the API the order of precedence.
		"valid auth: all three auth types can be set simultaneously": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					RoleId: "role-id",
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
						Key:                  "key",
					},
					Path: "path",
				},
				TokenSecretRef: &validSecretKeyRef,
				Kubernetes: &cmapi.VaultKubernetesAuth{
					Path: "path",
					Role: "role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
			},
		},
		"valid auth.tokenSecretRef": {
			auth: &cmapi.VaultAuth{
				TokenSecretRef: &cmmeta.SecretKeySelector{
					Name: "secret",
					Key:  "key",
				},
			},
		},
		// The default value for auth.tokenSecretRef.key is 'token'. This
		// behavior is not documented in the API reference, but we keep it for
		// backward compatibility.
		"invalid auth.tokenSecretRef: key can be omitted": {
			auth: &cmapi.VaultAuth{
				TokenSecretRef: &cmmeta.SecretKeySelector{
					Name: "secret",
				},
			},
		},
		"valid auth.appRole": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					RoleId: "role-id",
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
						Key:                  "key",
					},
					Path: "path",
				},
			},
		},
		// TODO(mael): The reason we allow the user to omit the key but we say
		// in the documentation that "key must be specified" is because the
		// controller-side validation doesn't check that the key is empty. We
		// should add a check for that.
		"valid auth.appRole: key can be omitted": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					RoleId: "role-id",
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
					},
					Path: "path",
				},
			},
		},
		"invalid auth.appRole: roleId is required": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
						Key:                  "key",
					},
					Path: "path",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("appRole").Child("roleId"), ""),
			},
		},
		"valid auth.clientCertificate: all fields can be empty": {
			auth: &cmapi.VaultAuth{
				ClientCertificate: &cmapi.VaultClientCertificateAuth{},
			},
		},
		// The field auth.kubernetes.secretRef.key defaults to 'token' if
		// not specified.
		"valid auth.kubernetes.secretRef: key can be left empty": {
			auth: &cmapi.VaultAuth{
				Kubernetes: &cmapi.VaultKubernetesAuth{
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
					},
					Role: "role",
				},
			},
		},
		"valid auth.kubernetes.serviceAccountRef": {
			auth: &cmapi.VaultAuth{
				Kubernetes: &cmapi.VaultKubernetesAuth{
					Path: "path",
					Role: "role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
			},
		},
		"invalid auth.kubernetes: role is required": {
			auth: &cmapi.VaultAuth{
				Kubernetes: &cmapi.VaultKubernetesAuth{
					Path: "path",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("kubernetes").Child("role"), ""),
			},
		},
		"invalid auth.kubernetes: secretRef and serviceAccountRef mutually exclusive": {
			auth: &cmapi.VaultAuth{
				Kubernetes: &cmapi.VaultKubernetesAuth{
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
					},
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
					Role: "role",
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("kubernetes"), "please supply one of: secretRef, serviceAccountRef"),
			},
		},
		"valid auth.aws": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{
					Role: "my-role",
				},
			},
		},
		"valid auth.aws with serviceAccountRef": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{
					Role: "my-role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
					IAMRoleARN: "arn:aws:iam::123456789012:role/my-role",
				},
			},
		},
		"invalid auth.aws: role is required": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("aws", "role"), ""),
			},
		},
		"invalid auth.aws: serviceAccountRef.name is required": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{
					Role:              "my-role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{},
					IAMRoleARN:        "arn:aws:iam::123456789012:role/my-role",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("aws", "serviceAccountRef", "name"), ""),
			},
		},
		"invalid auth.aws: iamRoleArn is required when serviceAccountRef is set": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{
					Role: "my-role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("aws", "iamRoleArn"), "iamRoleArn is required when using serviceAccountRef for IRSA"),
			},
		},
		"invalid auth.appRole: path contains '..' segments": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					RoleId: "role-id",
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
						Key:                  "key",
					},
					Path: "../../sys/seal",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("appRole", "path"), "../../sys/seal", "must not contain '..' path segments"),
			},
		},
		"invalid auth.clientCertificate: path contains '..' segments": {
			auth: &cmapi.VaultAuth{
				ClientCertificate: &cmapi.VaultClientCertificateAuth{
					Path: "../other",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("clientCertificate", "path"), "../other", "must not contain '..' path segments"),
			},
		},
		"invalid auth.kubernetes: path contains '..' segments": {
			auth: &cmapi.VaultAuth{
				Kubernetes: &cmapi.VaultKubernetesAuth{
					Path: "../other",
					Role: "role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("kubernetes", "path"), "../other", "must not contain '..' path segments"),
			},
		},
		"invalid auth.aws: mountPath contains '..' segments": {
			auth: &cmapi.VaultAuth{
				AWS: &cmapi.VaultAWSAuth{
					Role:      "my-role",
					MountPath: "../other",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("aws", "mountPath"), "../other", "must not contain '..' path segments"),
			},
		},
		"valid auth: all five auth types can be set simultaneously": {
			auth: &cmapi.VaultAuth{
				AppRole: &cmapi.VaultAppRole{
					RoleId: "role-id",
					SecretRef: cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{Name: "secret"},
						Key:                  "key",
					},
					Path: "path",
				},
				TokenSecretRef: &validSecretKeyRef,
				Kubernetes: &cmapi.VaultKubernetesAuth{
					Path: "path",
					Role: "role",
					ServiceAccountRef: &cmapi.ServiceAccountRef{
						Name: "service-account",
					},
				},
				AWS: &cmapi.VaultAWSAuth{
					Role: "aws-role",
				},
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateVaultIssuerAuth(s.auth, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateACMEIssuerConfig(t *testing.T) {
	fldPath := (*field.Path)(nil)

	caBundle := unitcrypto.MustCreateCryptoBundle(t,
		&pubcmapi.Certificate{Spec: pubcmapi.CertificateSpec{CommonName: "test"}},
		clock.RealClock{},
	).CertBytes

	scenarios := map[string]struct {
		spec     *cmacme.ACMEIssuer
		errs     []*field.Error
		warnings []string
	}{
		"valid acme issuer": {
			spec: &validACMEIssuer,
		},
		"acme issuer with missing fields": {
			spec: &cmacme.ACMEIssuer{},
			errs: []*field.Error{
				field.Required(fldPath.Child("privateKeySecretRef", "name"), "private key secret name is a required field"),
				field.Required(fldPath.Child("server"), "acme server URL is a required field"),
			},
		},
		"acme issuer with an invalid CA bundle": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				CABundle:   []byte("abc123"),
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("caBundle"), "", "error decoding certificate PEM block: unexpected non-PEM data in input"),
			},
		},
		"acme issuer with both a CA bundle and SkipTLSVerify": {
			spec: &cmacme.ACMEIssuer{
				Email:         "valid-email",
				Server:        "valid-server",
				CABundle:      caBundle,
				SkipTLSVerify: true,
				PrivateKey:    validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("caBundle"), "", "caBundle and skipTLSVerify are mutually exclusive and cannot both be set"),
				field.Invalid(fldPath.Child("skipTLSVerify"), true, "caBundle and skipTLSVerify are mutually exclusive and cannot both be set"),
			},
		},
		"acme solver without any config": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("solvers").Index(0), "no solver type configured"),
			},
		},
		"acme solver with valid dns01 config": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
		},
		"acme solver with a valid waitInsteadOfSelfCheck duration": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						WaitInsteadOfSelfCheck: &metav1.Duration{Duration: 30 * time.Second},
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
		},
		"acme solver with a zero waitInsteadOfSelfCheck duration": {
			// A zero duration is a valid "skip the self-check and accept
			// immediately" configuration that relies on the ACME server's own
			// validation retries; only negative durations are rejected.
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						WaitInsteadOfSelfCheck: &metav1.Duration{Duration: 0},
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
		},
		"acme solver with a negative waitInsteadOfSelfCheck duration": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						WaitInsteadOfSelfCheck: &metav1.Duration{Duration: -5 * time.Second},
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("solvers").Index(0).Child("waitInsteadOfSelfCheck"), -5*time.Second, "waitInsteadOfSelfCheck must not be negative"),
			},
		},
		"acme solver with external account binding missing required fields": {
			spec: &cmacme.ACMEIssuer{
				Email:                  "valid-email",
				Server:                 "valid-server",
				PrivateKey:             validSecretKeyRef,
				ExternalAccountBinding: &cmacme.ACMEExternalAccountBinding{},
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("externalAccountBinding.keyID"), "the keyID field is required when using externalAccountBinding"),
				field.Required(fldPath.Child("externalAccountBinding.keySecretRef.name"), "secret name is required"),
				field.Required(fldPath.Child("externalAccountBinding.keySecretRef.key"), "secret key is required"),
			},
		},
		"acme solver with a valid external account binding and keyAlgorithm not set": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				ExternalAccountBinding: &cmacme.ACMEExternalAccountBinding{
					KeyID: "test",
					Key:   validSecretKeyRef,
				},
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
		},
		"acme solver with a valid external account binding and keyAlgorithm set": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				ExternalAccountBinding: &cmacme.ACMEExternalAccountBinding{
					KeyID: "test",
					Key:   validSecretKeyRef,
					//nolint:staticcheck // SA1019 setting the deprecated eab.KeyAlgorithm field is intentional: this test asserts the deprecation warning.
					KeyAlgorithm: cmacme.HS384,
				},
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							CloudDNS: &validCloudDNSProvider,
						},
					},
				},
			},
			warnings: []string{deprecatedACMEEABKeyAlgorithmField},
		},
		"acme solver with weak rfc2136 HMACMD5 TSIG algorithm": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1",
								TSIGAlgorithm: "HMACMD5",
							},
						},
					},
				},
			},
			warnings: []string{fmt.Sprintf(weakRFC2136TSIGAlgorithm, "solvers[0].dns01.rfc2136.tsigAlgorithm", "HMACMD5")},
		},
		"acme solver with weak rfc2136 HMAC-SHA1 TSIG algorithm in lower case": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1",
								TSIGAlgorithm: "hmacsha1",
							},
						},
					},
				},
			},
			warnings: []string{fmt.Sprintf(weakRFC2136TSIGAlgorithm, "solvers[0].dns01.rfc2136.tsigAlgorithm", "hmacsha1")},
		},
		"acme solvers with two weak rfc2136 TSIG algorithms": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1",
								TSIGAlgorithm: "HMACSHA1",
							},
						},
					},
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1",
								TSIGAlgorithm: "HMACMD5",
							},
						},
					},
				},
			},
			warnings: []string{
				fmt.Sprintf(weakRFC2136TSIGAlgorithm, "solvers[0].dns01.rfc2136.tsigAlgorithm", "HMACSHA1"),
				fmt.Sprintf(weakRFC2136TSIGAlgorithm, "solvers[1].dns01.rfc2136.tsigAlgorithm", "HMACMD5"),
			},
		},
		"acme solver with supported rfc2136 HMACSHA256 TSIG algorithm": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1",
								TSIGAlgorithm: "HMACSHA256",
							},
						},
					},
				},
			},
		},
		"acme solver with rfc2136 and no TSIG algorithm": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver: "127.0.0.1",
							},
						},
					},
				},
			},
		},
		"acme solver with missing http01 config type": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{},
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("solvers").Index(0).Child("http01"), "no HTTP01 solver type configured"),
			},
		},
		"acme solver with valid http01 ingress config": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
						},
					},
				},
			},
		},
		"acme solver with valid http01 gateway config": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								ParentRefs: []gwapi.ParentReference{
									{
										Name: "blah",
										Kind: (*gwapi.Kind)(new("Gateway")),
									},
								},
							},
						},
					},
				},
			},
		},
		"acme solver with invalid http01 gateway config": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								ParentRefs: []gwapi.ParentReference{
									{
										Kind: (*gwapi.Kind)(new("Gateway")),
									},
								},
							},
						},
					},
				},
			},
			errs: []*field.Error{
				field.Required(
					fldPath.Child("solvers").Index(0).Child("http01", "gateway").Child("parentRefs").Index(0).Child("name"),
					"name is required when kind is specified",
				),
			},
		},
		"acme solver with multiple http01 solver configs": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								Labels: map[string]string{
									"a": "b",
								},
								ParentRefs: []gwapi.ParentReference{
									{
										Name: "blah",
										Kind: (*gwapi.Kind)(new("Gateway")),
									},
								},
							},
						},
					},
				},
			},
			errs: []*field.Error{
				field.Required(
					fldPath.Child("solvers").Index(0).Child("http01"),
					"only 1 HTTP01 solver type may be configured",
				),
			},
		},
		"acme issue with valid pod template ObjectMeta attributes": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										"valid_to_contain": "labels",
									},
									Annotations: map[string]string{
										"valid_to_contain": "annotations",
									},
								},
							},
						},
					},
				},
			},
		},
		"acme issue with valid pod template PodSpec attributes": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										NodeSelector: map[string]string{
											"valid_to_contain": "nodeSelector",
										},
										Tolerations: []corev1.Toleration{
											{
												Key:      "valid_key",
												Operator: "Exists",
												Effect:   "NoSchedule",
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		"acme issue with valid pod template ObjectMeta and PodSpec attributes": {
			spec: &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										"valid_to_contain": "labels",
									},
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										NodeSelector: map[string]string{
											"valid_to_contain": "nodeSelector",
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs, warnings := ValidateACMEIssuerConfig(s.spec, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
			assert.Equal(t, s.warnings, warnings)
		})
	}
}

func TestValidateACMEIssuerGatewayParentRefs(t *testing.T) {
	fldPath := (*field.Path)(nil)

	tests := []struct {
		name            string
		parentRefs      []gwapi.ParentReference
		wantErrContains string // Empty string means no error expected
	}{
		{
			name: "kind without name",
			parentRefs: []gwapi.ParentReference{
				{
					Kind: new(gwapi.Kind("Gateway")),
				},
			},
			wantErrContains: "name is required",
		},
		{
			name: "name without kind",
			parentRefs: []gwapi.ParentReference{
				{Name: gwapi.ObjectName("test-gateway")},
			},
			wantErrContains: "kind is required",
		},
		{
			name:       "empty parentRefs array",
			parentRefs: []gwapi.ParentReference{},
		},
		{
			name: "both name and kind present",
			parentRefs: []gwapi.ParentReference{
				{
					Name: gwapi.ObjectName("test-gateway"),
					Kind: new(gwapi.Kind("Gateway")),
				},
			},
		},
		{
			name: "multiple valid parentRefs",
			parentRefs: []gwapi.ParentReference{
				{
					Name: gwapi.ObjectName("gateway-1"),
					Kind: new(gwapi.Kind("Gateway")),
				},
				{
					Name: gwapi.ObjectName("gateway-2"),
					Kind: new(gwapi.Kind("Gateway")),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := &cmacme.ACMEIssuer{
				Email:      "valid-email",
				Server:     "valid-server",
				PrivateKey: validSecretKeyRef,
				Solvers: []cmacme.ACMEChallengeSolver{
					{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								ParentRefs: tt.parentRefs,
							},
						},
					},
				},
			}

			errs, _ := ValidateACMEIssuerConfig(spec, fldPath)

			if tt.wantErrContains != "" {
				assert.NotEmpty(t, errs, "expected validation errors")

				found := false
				for _, err := range errs {
					if assert.Contains(t, err.Error(), tt.wantErrContains) {
						found = true
						break
					}
				}
				assert.True(t, found, "expected error containing %q", tt.wantErrContains)
			} else {
				assert.Empty(t, errs, "expected no validation errors")
			}
		})
	}
}

func TestValidateIssuerSpec(t *testing.T) {
	fldPath := (*field.Path)(nil)

	scenarios := map[string]struct {
		spec     *cmapi.IssuerSpec
		errs     field.ErrorList
		warnings []string
	}{
		"valid ca issuer": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{
					SecretName: "valid",
				},
			},
			errs: []*field.Error{},
		},
		"ca issuer without secret name specified": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{},
			},
			errs: []*field.Error{field.Required(fldPath.Child("ca", "secretName"), "")},
		},
		"valid self-signed issuer": {
			spec: &cmapi.IssuerSpec{
				SelfSigned: &cmapi.SelfSignedIssuer{},
			},
			errs: []*field.Error{},
		},
		"valid acme issuer": {
			spec: &cmapi.IssuerSpec{
				ACME: &validACMEIssuer,
			},
			errs: []*field.Error{},
		},
		"acme issuer with weak rfc2136 HMACSHA1 TSIG algorithm": {
			spec: &cmapi.IssuerSpec{
				ACME: &cmacme.ACMEIssuer{
					Email:      "valid-email",
					Server:     "valid-server",
					PrivateKey: validSecretKeyRef,
					Solvers: []cmacme.ACMEChallengeSolver{
						{
							DNS01: &cmacme.ACMEChallengeSolverDNS01{
								RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
									Nameserver:    "127.0.0.1",
									TSIGAlgorithm: "HMACSHA1",
								},
							},
						},
					},
				},
			},
			errs:     []*field.Error{},
			warnings: []string{fmt.Sprintf(weakRFC2136TSIGAlgorithm, "acme.solvers[0].dns01.rfc2136.tsigAlgorithm", "HMACSHA1")},
		},
		"valid vault issuer": {
			spec: &cmapi.IssuerSpec{
				Vault: &validVaultIssuer,
			},
			errs: []*field.Error{},
		},
		"missing issuer config": {
			spec: &cmapi.IssuerSpec{
				IssuerConfig: cmapi.IssuerConfig{},
			},
			errs: []*field.Error{
				field.Required(fldPath, "at least one issuer must be configured"),
			},
		},
		"multiple issuers configured": {
			spec: &cmapi.IssuerSpec{
				SelfSigned: &cmapi.SelfSignedIssuer{},
				CA: &cmapi.CAIssuer{
					SecretName: "valid",
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("selfSigned"), "may not specify more than one issuer type"),
			},
		},
		"valid ocsp url": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{
					SecretName:  "valid",
					OCSPServers: []string{"http://ocsp.int-x3.letsencrypt.org"},
				},
			},
			errs: []*field.Error{},
		},
		"invalid ocsp url": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{
					SecretName:  "valid",
					OCSPServers: []string{""},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ca", "ocspServer").Index(0), "", `must be a valid URL, e.g., http://ocsp.int-x3.letsencrypt.org`),
			},
		},
		"valid IssuingCertificateURLs": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{
					SecretName:             "valid",
					IssuingCertificateURLs: []string{"http://ca.example.com/ca.crt"},
				},
			},
			errs: []*field.Error{},
		},
		"invalid IssuingCertificateURLs": {
			spec: &cmapi.IssuerSpec{
				CA: &cmapi.CAIssuer{
					SecretName:             "valid",
					IssuingCertificateURLs: []string{""},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ca", "issuingCertificateURLs").Index(0), "", `must be a valid URL`),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			gotErrs, warnings := ValidateIssuerSpec(s.spec, fldPath)
			assert.Equal(t, s.errs, gotErrs)
			assert.Equal(t, s.warnings, warnings)
		})
	}
}

func TestValidateACMEIssuerHTTP01Config(t *testing.T) {
	fldPath := (*field.Path)(nil)

	scenarios := map[string]struct {
		isExpectedFailure bool
		cfg               *cmacme.ACMEChallengeSolverHTTP01
		errs              []*field.Error
	}{
		"ingress name field specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{Name: "abc"},
			},
		},
		"ingress class field specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{Class: new("abc")},
			},
		},
		"ingressClassName field specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{IngressClassName: new("abc")},
			},
		},
		"neither field specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
			},
		},
		"no solver config type specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{},
			errs: []*field.Error{
				field.Required(fldPath, "no HTTP01 solver type configured"),
			},
		},
		"both ingress class and ingressClassName specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					Class:            new("abc"),
					IngressClassName: new("abc"),
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("ingress"), "only one of 'ingressClassName', 'name' or 'class' should be specified"),
			},
		},
		"both ingress class and ingress name specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					Class: new("abc"),
					Name:  "abc",
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("ingress"), "only one of 'ingressClassName', 'name' or 'class' should be specified"),
			},
		},
		"both ingressClassName and ingress name specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					IngressClassName: new("abc"),
					Name:             "abc",
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("ingress"), "only one of 'ingressClassName', 'name' or 'class' should be specified"),
			},
		},
		"all three fields specified": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					Name:             "abc",
					Class:            new("abc"),
					IngressClassName: new("abc"),
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("ingress"), "only one of 'ingressClassName', 'name' or 'class' should be specified"),
			},
		},
		"ingressClassName is invalid": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					IngressClassName: new("azure/application-gateway"),
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ingress", "ingressClassName"), "azure/application-gateway", `must be a valid IngressClass name: a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')`),
			},
		},
		"acme issuer with valid http01 service config serviceType ClusterIP": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					ServiceType: corev1.ServiceType("ClusterIP"),
				},
			},
		},
		"acme issuer with valid http01 service config serviceType NodePort": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					ServiceType: corev1.ServiceType("NodePort"),
				},
			},
		},
		"acme issuer with valid http01 service config serviceType (empty string)": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					ServiceType: corev1.ServiceType(""),
				},
			},
		},
		"acme issuer with invalid http01 service config": {
			cfg: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					ServiceType: corev1.ServiceType("InvalidServiceType"),
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ingress", "serviceType"), corev1.ServiceType("InvalidServiceType"), `must be empty, "ClusterIP" or "NodePort"`),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateACMEIssuerChallengeSolverHTTP01Config(s.cfg, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateACMEIssuerDNS01Config(t *testing.T) {
	fldPath := field.NewPath("test")
	scenarios := map[string]struct {
		cfg  *cmacme.ACMEChallengeSolverDNS01
		errs []*field.Error
	}{
		"missing clouddns project": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &cmacme.ACMEIssuerDNS01ProviderCloudDNS{
					ServiceAccount: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudDNS", "project"), ""),
			},
		},
		"missing clouddns service account key": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &cmacme.ACMEIssuerDNS01ProviderCloudDNS{
					Project: "valid",
					ServiceAccount: &cmmeta.SecretKeySelector{
						Name: "something",
						Key:  "",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudDNS", "serviceAccountSecretRef", "key"), "secret key is required"),
			},
		},
		"missing clouddns service account name": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &cmacme.ACMEIssuerDNS01ProviderCloudDNS{
					Project: "valid",
					ServiceAccount: &cmmeta.SecretKeySelector{
						Name: "",
						Key:  "something",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudDNS", "serviceAccountSecretRef", "name"), "secret name is required"),
			},
		},
		"clouddns serviceAccount field not set should be allowed for ambient auth": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &cmacme.ACMEIssuerDNS01ProviderCloudDNS{
					Project: "valid",
				},
			},
		},
		"missing cloudflare api key fields": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					Email:  "valid",
					APIKey: &cmmeta.SecretKeySelector{},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudflare", "apiKeySecretRef", "name"), "secret name is required"),
				field.Required(fldPath.Child("cloudflare", "apiKeySecretRef", "key"), "secret key is required"),
			},
		},
		"missing cloudflare api token fields": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					Email:    "valid",
					APIToken: &cmmeta.SecretKeySelector{},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudflare", "apiTokenSecretRef", "name"), "secret name is required"),
				field.Required(fldPath.Child("cloudflare", "apiTokenSecretRef", "key"), "secret key is required"),
			},
		},
		"missing cloudflare api token or key": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					Email: "valid",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudflare"), "apiKeySecretRef or apiTokenSecretRef is required"),
			},
		},
		"both cloudflare api token and key specified": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					Email:    "valid",
					APIToken: &validSecretKeyRef,
					APIKey:   &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("cloudflare"), "apiKeySecretRef and apiTokenSecretRef cannot both be specified"),
			},
		},
		"missing cloudflare email": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					APIKey: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("cloudflare", "email"), ""),
			},
		},
		"cloudflare environment Commercial is valid": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					APIToken:    &validSecretKeyRef,
					Environment: cmacme.CloudflareEnvironmentCommercial,
				},
			},
		},
		"cloudflare environment FedRAMPHigh is valid": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					APIToken:    &validSecretKeyRef,
					Environment: cmacme.CloudflareEnvironmentFedRAMPHigh,
				},
			},
		},
		"invalid cloudflare environment": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{
					APIToken:    &validSecretKeyRef,
					Environment: "an env",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("cloudflare", "environment"), cmacme.CloudflareEnvironment("an env"),
					"must be either empty or one of Commercial or FedRAMPHigh"),
			},
		},
		"empty route53 field should be valid because ambient credentials and region may be used instead": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Route53: &cmacme.ACMEIssuerDNS01ProviderRoute53{},
			},
			errs: []*field.Error{},
		},
		"both route53 accessKeyID and accessKeyIDSecretRef specified": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Route53: &cmacme.ACMEIssuerDNS01ProviderRoute53{
					Region:            "valid",
					AccessKeyID:       "valid",
					SecretAccessKeyID: &validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("route53"), "accessKeyID and accessKeyIDSecretRef cannot both be specified"),
			},
		},
		"route53 accessKeyIDSecretRef missing name": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Route53: &cmacme.ACMEIssuerDNS01ProviderRoute53{
					Region: "valid",
					SecretAccessKeyID: &cmmeta.SecretKeySelector{
						LocalObjectReference: cmmeta.LocalObjectReference{},
						Key:                  "key",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("route53", "accessKeyIDSecretRef", "name"), "secret name is required"),
			},
		},
		"route53 accessKeyIDSecretRef missing key": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Route53: &cmacme.ACMEIssuerDNS01ProviderRoute53{
					Region: "valid",
					SecretAccessKeyID: &cmmeta.SecretKeySelector{
						Name: "name",
						Key:  "",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("route53", "accessKeyIDSecretRef", "key"), "secret key is required"),
			},
		},
		"missing provider config": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{},
			errs: []*field.Error{
				field.Required(fldPath, "no DNS01 provider configured"),
			},
		},
		"missing azuredns config": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns environment": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					Environment: "an env",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
				field.Invalid(fldPath.Child("azureDNS", "environment"), cmacme.AzureDNSEnvironment("an env"),
					"must be either empty or one of AzurePublicCloud, AzureChinaCloud, AzureGermanCloud, or AzureUSGovernmentCloud"),
			},
		},
		"invalid azuredns missing clientSecret and tenantID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientID: "some-client-id",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef"), ""),
				field.Required(fldPath.Child("azureDNS", "tenantID"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns missing clientID and tenantID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientSecret: &cmmeta.SecretKeySelector{
						Key:  "some-key",
						Name: "some-secret-name",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientID"), ""),
				field.Required(fldPath.Child("azureDNS", "tenantID"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns missing clientID and clientSecret": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					TenantID: "some-tenant-id",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientID"), ""),
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns missing clientID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientSecret: &cmmeta.SecretKeySelector{
						Key:  "some-key",
						Name: "some-secret-name",
					},
					TenantID: "some-tenant-id",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientID"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns missing clientSecret": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					TenantID: "some-tenant-id",
					ClientID: "some-client-id",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns clientSecret missing key": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					TenantID: "some-tenant-id",
					ClientID: "some-client-id",
					ClientSecret: &cmmeta.SecretKeySelector{
						Name: "some-secret-name",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef", "key"), "secret key is required"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns clientSecret missing secret name": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					TenantID: "some-tenant-id",
					ClientID: "some-client-id",
					ClientSecret: &cmmeta.SecretKeySelector{
						Key: "some-key",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef", "name"), "secret name is required"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns missing tenantID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientID: "some-client-id",
					ClientSecret: &cmmeta.SecretKeySelector{
						Key:  "some-key",
						Name: "some-secret-name",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "tenantID"), ""),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns clientID used with managedIdentity": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientID: "some-client-id",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ClientID: "test",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef"), ""),
				field.Required(fldPath.Child("azureDNS", "tenantID"), ""),
				field.Forbidden(fldPath.Child("azureDNS", "managedIdentity"), "managed identity cannot be used at the same time as clientID, clientSecretSecretRef or tenantID"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns tenantID used with managedIdentity": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					TenantID: "some-tenant-id",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ClientID: "test",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientID"), ""),
				field.Required(fldPath.Child("azureDNS", "clientSecretSecretRef"), ""),
				field.Forbidden(fldPath.Child("azureDNS", "managedIdentity"), "managed identity cannot be used at the same time as clientID, clientSecretSecretRef or tenantID"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},

		"invalid azuredns managedIdentity tenantID used without managedIdentity clientID ": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						TenantID: "some-tenant-id",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "managedIdentity"), "managedIdentityClientID is required when using managedIdentityTenantID"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"invalid azuredns managedIdentity tenantID used with resourceID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					SubscriptionID:    "test",
					ResourceGroupName: "test",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ResourceID: "test",
						TenantID:   "some-tenant-id",
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("azureDNS", "managedIdentity"), "managedIdentityTenantID and managedIdentityResourceID cannot both be specified"),
				field.Required(fldPath.Child("azureDNS", "managedIdentity"), "managedIdentityClientID is required when using managedIdentityTenantID"),
			},
		},
		"invalid azuredns clientSecret used with managedIdentity": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					ClientSecret: &cmmeta.SecretKeySelector{
						Key:  "some-key",
						Name: "some-secret-name",
					},
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ClientID: "test",
					},
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("azureDNS", "clientID"), ""),
				field.Required(fldPath.Child("azureDNS", "tenantID"), ""),
				field.Forbidden(fldPath.Child("azureDNS", "managedIdentity"), "managed identity cannot be used at the same time as clientID, clientSecretSecretRef or tenantID"),
				field.Required(fldPath.Child("azureDNS", "subscriptionID"), ""),
				field.Required(fldPath.Child("azureDNS", "resourceGroupName"), ""),
			},
		},
		"valid azuredns with managedIdentity": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					SubscriptionID:    "test",
					ResourceGroupName: "test",
				},
			},
			errs: []*field.Error{},
		},
		"valid azuredns with managedIdentity with clientID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					SubscriptionID:    "test",
					ResourceGroupName: "test",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ClientID: "test",
					},
				},
			},
			errs: []*field.Error{},
		},
		"valid azuredns with managedIdentity with resourceID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					SubscriptionID:    "test",
					ResourceGroupName: "test",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ResourceID: "test",
					},
				},
			},
			errs: []*field.Error{},
		},
		"invalid azuredns managedIdentity with both clientID and resourceID": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AzureDNS: &cmacme.ACMEIssuerDNS01ProviderAzureDNS{
					SubscriptionID:    "test",
					ResourceGroupName: "test",
					ManagedIdentity: &cmacme.AzureManagedIdentity{
						ClientID:   "test",
						ResourceID: "test",
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("azureDNS", "managedIdentity"), "managedIdentityClientID and managedIdentityResourceID cannot both be specified"),
			},
		},
		"missing akamai config": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Akamai: &cmacme.ACMEIssuerDNS01ProviderAkamai{},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("akamai", "accessToken", "name"), "secret name is required"),
				field.Required(fldPath.Child("akamai", "accessToken", "key"), "secret key is required"),
				field.Required(fldPath.Child("akamai", "clientSecret", "name"), "secret name is required"),
				field.Required(fldPath.Child("akamai", "clientSecret", "key"), "secret key is required"),
				field.Required(fldPath.Child("akamai", "clientToken", "name"), "secret name is required"),
				field.Required(fldPath.Child("akamai", "clientToken", "key"), "secret key is required"),
				field.Required(fldPath.Child("akamai", "serviceConsumerDomain"), ""),
			},
		},
		"valid akamai config": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Akamai: &cmacme.ACMEIssuerDNS01ProviderAkamai{
					AccessToken:           validSecretKeyRef,
					ClientSecret:          validSecretKeyRef,
					ClientToken:           validSecretKeyRef,
					ServiceConsumerDomain: "abc",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider with missing nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("rfc2136", "nameserver"), ""),
			},
		},
		"rfc2136 provider with IPv4 nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "127.0.0.1",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider with unenclosed IPv6 nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "2001:db8::1",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("rfc2136", "nameserver"), "2001:db8::1", "nameserver must be set in the form host:port where host is an IPv4 address, an enclosed IPv6 address or a hostname and port is an optional port number."),
			},
		},
		"rfc2136 provider with empty IPv6 nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "[]:53",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("rfc2136", "nameserver"), "[]:53", "nameserver must be set in the form host:port where host is an IPv4 address, an enclosed IPv6 address or a hostname and port is an optional port number."),
			},
		},
		"rfc2136 provider with IPv6 nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "[2001:db8::1]",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider with FQDN nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "dns.example.com",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider with hostname nameserver": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "dns",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider with nameserver without host": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: ":53",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("rfc2136", "nameserver"), ":53", "nameserver must be set in the form host:port where host is an IPv4 address, an enclosed IPv6 address or a hostname and port is an optional port number."),
			},
		},
		"rfc2136 provider using case-camel in algorithm": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver:    "127.0.0.1",
					TSIGAlgorithm: "HmAcMd5",
				},
			},
			errs: []*field.Error{},
		},
		"rfc2136 provider using unsupported algorithm": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver:    "127.0.0.1",
					TSIGAlgorithm: "HAMMOCK",
				},
			},
			errs: []*field.Error{
				field.NotSupported(fldPath.Child("rfc2136", "tsigAlgorithm"), "", supportedTSIGAlgorithms),
			},
		},
		"rfc2136 provider TSIGKeyName provided but no TSIGSecret": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver:  "127.0.0.1",
					TSIGKeyName: "some-name",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("rfc2136", "tsigSecretSecretRef", "name"), "secret name is required"),
				field.Required(fldPath.Child("rfc2136", "tsigSecretSecretRef", "key"), "secret key is required"),
			},
		},
		"rfc2136 provider TSIGSecret provided but no TSIGKeyName": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
					Nameserver: "127.0.0.1",
					TSIGSecret: validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("rfc2136", "tsigKeyName"), ""),
			},
		},
		"valid acmeDNS config": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AcmeDNS: &cmacme.ACMEIssuerDNS01ProviderAcmeDNS{
					Host:          "https://acme-dns.example.com",
					AccountSecret: validSecretKeyRef,
				},
			},
			errs: []*field.Error{},
		},
		"multiple providers configured": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &cmacme.ACMEIssuerDNS01ProviderCloudDNS{
					Project: "something",
				},
				Cloudflare: &cmacme.ACMEIssuerDNS01ProviderCloudflare{},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("cloudflare"), "may not specify more than one provider type"),
			},
		},
		"acmeDNS configured together with another provider": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				CloudDNS: &validCloudDNSProvider,
				AcmeDNS: &cmacme.ACMEIssuerDNS01ProviderAcmeDNS{
					Host:          "https://acme-dns.example.com",
					AccountSecret: validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("acmeDNS"), "may not specify more than one provider type"),
			},
		},
		// digitalocean is checked after acmeDNS, so here it is digitalocean that
		// is reported, not acmeDNS.
		"acmeDNS configured together with digitalocean": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				AcmeDNS: &cmacme.ACMEIssuerDNS01ProviderAcmeDNS{
					Host:          "https://acme-dns.example.com",
					AccountSecret: validSecretKeyRef,
				},
				DigitalOcean: &cmacme.ACMEIssuerDNS01ProviderDigitalOcean{
					Token: validSecretKeyRef,
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("digitalocean"), "may not specify more than one provider type"),
			},
		},
		"valid nameservers with ip:port": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Nameservers: []string{"8.8.8.8:53", "1.1.1.1:53"},
				CloudDNS:    &cmacme.ACMEIssuerDNS01ProviderCloudDNS{Project: "valid"},
			},
			errs: []*field.Error{},
		},
		"valid nameservers with hostname:port": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Nameservers: []string{"ns.example.com:53"},
				CloudDNS:    &cmacme.ACMEIssuerDNS01ProviderCloudDNS{Project: "valid"},
			},
			errs: []*field.Error{},
		},
		"valid nameservers with doh url": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Nameservers: []string{"https://cloudflare-dns.com/dns-query"},
				CloudDNS:    &cmacme.ACMEIssuerDNS01ProviderCloudDNS{Project: "valid"},
			},
			errs: []*field.Error{},
		},
		"invalid nameserver missing port": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Nameservers: []string{"8.8.8.8"},
				CloudDNS:    &cmacme.ACMEIssuerDNS01ProviderCloudDNS{Project: "valid"},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("nameservers").Index(0), "8.8.8.8", "must be in the format <ip address>:<port>"),
			},
		},
		"invalid nameserver doh url missing host": {
			cfg: &cmacme.ACMEChallengeSolverDNS01{
				Nameservers: []string{"https://"},
				CloudDNS:    &cmacme.ACMEIssuerDNS01ProviderCloudDNS{Project: "valid"},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("nameservers").Index(0), "https://", "must be in the format https://<DoH RFC 8484 server address>"),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs, _ := ValidateACMEChallengeSolverDNS01(s.cfg, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateSecretKeySelector(t *testing.T) {
	validName := cmmeta.LocalObjectReference{Name: "name"}
	validKey := "key"
	// invalidName := cmmeta.LocalObjectReference{"-name-"}
	// invalidKey := "-key-"
	fldPath := (*field.Path)(nil)

	scenarios := map[string]struct {
		isExpectedFailure bool
		selector          *cmmeta.SecretKeySelector
		errs              []*field.Error
	}{
		"valid selector": {
			selector: &cmmeta.SecretKeySelector{
				LocalObjectReference: validName,
				Key:                  validKey,
			},
		},
		// "invalid name": {
		// 	isExpectedFailure: true,
		// 	selector: &cmmeta.SecretKeySelector{
		// 		LocalObjectReference: invalidName,
		// 		Key:                  validKey,
		// 	},
		// },
		// "invalid key": {
		// 	isExpectedFailure: true,
		// 	selector: &cmmeta.SecretKeySelector{
		// 		LocalObjectReference: validName,
		// 		Key:                  invalidKey,
		// 	},
		// },
		"missing name": {
			selector: &cmmeta.SecretKeySelector{
				Key: validKey,
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("name"), "secret name is required"),
			},
		},
		"missing key": {
			selector: &cmmeta.SecretKeySelector{
				LocalObjectReference: validName,
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("key"), "secret key is required"),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateSecretKeySelector(s.selector, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateVenafiIssuerConfig(t *testing.T) {
	fldPath := field.NewPath("test")
	scenarios := map[string]struct {
		cfg  *cmapi.VenafiIssuer
		errs []*field.Error
	}{
		"valid": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "a\\b\\c",
				TPP: &cmapi.VenafiTPP{
					URL: "https://tpp.example.com/vedsdk",
				},
			},
		},
		"missing zone": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "",
				TPP: &cmapi.VenafiTPP{
					URL: "https://tpp.example.com/vedsdk",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("zone"), ""),
			},
		},
		"missing configuration": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "a\\b\\c",
			},
			errs: []*field.Error{
				field.Required(fldPath, "please supply one of: tpp, cloud, ngts"),
			},
		},
		"multiple configuration": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "a\\b\\c",
				TPP: &cmapi.VenafiTPP{
					URL: "https://tpp.example.com/vedsdk",
				},
				Cloud: &cmapi.VenafiCloud{},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath, "please supply one of: tpp, cloud, ngts"),
			},
		},
		"valid NGTS configuration": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "TestApp\\Default",
				NGTS: &cmapi.VenafiNGTS{
					URL:           "https://api.example.paloaltonetworks.com/ngts",
					TokenEndpoint: "https://auth.example.com/oauth2/token",
					TSGID:         "123456789",
					CredentialsRef: cmmeta.LocalObjectReference{
						Name: "ngts-secret",
					},
				},
			},
		},
		"NGTS and TPP both set": {
			cfg: &cmapi.VenafiIssuer{
				Zone: "TestApp\\Default",
				TPP: &cmapi.VenafiTPP{
					URL: "https://tpp.example.com/vedsdk",
				},
				NGTS: &cmapi.VenafiNGTS{
					URL:           "https://api.example.paloaltonetworks.com/ngts",
					TokenEndpoint: "https://auth.example.com/oauth2/token",
					TSGID:         "123456789",
					CredentialsRef: cmmeta.LocalObjectReference{
						Name: "ngts-secret",
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath, "please supply one of: tpp, cloud, ngts"),
			},
		},
		"NGTS and Cloud both set": {
			cfg: &cmapi.VenafiIssuer{
				Zone:  "TestApp\\Default",
				Cloud: &cmapi.VenafiCloud{},
				NGTS: &cmapi.VenafiNGTS{
					URL:           "https://api.example.paloaltonetworks.com/ngts",
					TokenEndpoint: "https://auth.example.com/oauth2/token",
					TSGID:         "123456789",
					CredentialsRef: cmmeta.LocalObjectReference{
						Name: "ngts-secret",
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath, "please supply one of: tpp, cloud, ngts"),
			},
		},
	}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateVenafiIssuerConfig(s.cfg, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateVenafiTPP(t *testing.T) {
	caBundle := unitcrypto.MustCreateCryptoBundle(t,
		&pubcmapi.Certificate{Spec: pubcmapi.CertificateSpec{CommonName: "test"}},
		clock.RealClock{},
	).CertBytes
	fldPath := field.NewPath("test")
	scenarios := map[string]struct {
		cfg  *cmapi.VenafiTPP
		errs []*field.Error
	}{
		"valid": {
			cfg: &cmapi.VenafiTPP{
				URL: "https://tpp.example.com/vedsdk",
			},
		},
		"missing url": {
			cfg: &cmapi.VenafiTPP{},
			errs: []*field.Error{
				field.Required(fldPath.Child("url"), ""),
			},
		},
		"valid caBundle": {
			cfg: &cmapi.VenafiTPP{
				URL:      "https://tpp.example.com/vedsdk",
				CABundle: caBundle,
			},
		},
		"invalid caBundle": {
			cfg: &cmapi.VenafiTPP{
				URL:      "https://tpp.example.com/vedsdk",
				CABundle: []byte("not a pem"),
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("caBundle"), "<snip>", "error decoding certificate PEM block: unexpected non-PEM data in input"),
			},
		},
		"caBundleSecretRef is not validated at admission": {
			cfg: &cmapi.VenafiTPP{
				URL: "https://tpp.example.com/vedsdk",
				CABundleSecretRef: &cmmeta.SecretKeySelector{
					Key:  "ca.crt",
					Name: "test-secret",
				},
			},
		},
		"venafi TPP issuer defines both caBundle and caBundleSecretRef": {
			cfg: &cmapi.VenafiTPP{
				URL:      "https://tpp.example.com/vedsdk",
				CABundle: caBundle,
				CABundleSecretRef: &cmmeta.SecretKeySelector{
					Key:  "ca.crt",
					Name: "test-secret",
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath, "may not specify more than one of caBundle/caBundleSecretRef as TPP CA Bundle"),
			},
		},
	}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateVenafiTPP(s.cfg, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateVenafiNGTS(t *testing.T) {
	fldPath := field.NewPath("test")
	scenarios := map[string]struct {
		cfg  *cmapi.VenafiNGTS
		errs []*field.Error
	}{
		"valid NGTS config": {
			cfg: &cmapi.VenafiNGTS{
				URL:           "https://api.example.paloaltonetworks.com/ngts",
				TokenEndpoint: "https://auth.example.com/oauth2/token",
				TSGID:         "123456789",
				CredentialsRef: cmmeta.LocalObjectReference{
					Name: "ngts-secret",
				},
			},
		},
		"valid NGTS config without optional fields": {
			cfg: &cmapi.VenafiNGTS{
				TSGID: "123456789",
				CredentialsRef: cmmeta.LocalObjectReference{
					Name: "ngts-secret",
				},
			},
		},
		"missing tsgID": {
			cfg: &cmapi.VenafiNGTS{
				URL:           "https://api.example.paloaltonetworks.com/ngts",
				TokenEndpoint: "https://auth.example.com/oauth2/token",
				CredentialsRef: cmmeta.LocalObjectReference{
					Name: "ngts-secret",
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("tsgID"), ""),
			},
		},
		"missing credentialsRef name": {
			cfg: &cmapi.VenafiNGTS{
				URL:            "https://api.example.paloaltonetworks.com/ngts",
				TokenEndpoint:  "https://auth.example.com/oauth2/token",
				TSGID:          "123456789",
				CredentialsRef: cmmeta.LocalObjectReference{},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("credentialsRef", "name"), ""),
			},
		},
		"missing all required fields": {
			cfg: &cmapi.VenafiNGTS{},
			errs: []*field.Error{
				field.Required(fldPath.Child("tsgID"), ""),
				field.Required(fldPath.Child("credentialsRef", "name"), ""),
			},
		},
	}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateVenafiNGTS(s.cfg, fldPath)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, errs)
		})
	}
}

func TestValidateIssuer(t *testing.T) {
	scenarios := map[string]struct {
		cfg       *cmapi.Issuer
		a         *admissionv1.AdmissionRequest
		expectedE []*field.Error
		expectedW []string
	}{}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			gotE, gotW := ValidateIssuer(s.a, s.cfg)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.expectedE, gotE)
			assert.Equal(t, s.expectedW, gotW)
		})
	}
}

func TestUpdateValidateIssuer(t *testing.T) {
	baseIssuerConfig := cmapi.IssuerSpec{
		SelfSigned: &cmapi.SelfSignedIssuer{},
	}
	baseIssuer := cmapi.Issuer{
		Spec: baseIssuerConfig,
	}

	rfc2136Issuer := func(generation int64, algorithm string) *cmapi.Issuer {
		return &cmapi.Issuer{
			Generation: generation,
			Spec: cmapi.IssuerSpec{
				IssuerConfig: cmapi.IssuerConfig{
					ACME: &cmacme.ACMEIssuer{
						Email:      "valid-email",
						Server:     "valid-server",
						PrivateKey: validSecretKeyRef,
						Solvers: []cmacme.ACMEChallengeSolver{
							{
								DNS01: &cmacme.ACMEChallengeSolverDNS01{
									RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
										Nameserver:    "127.0.0.1",
										TSIGAlgorithm: algorithm,
									},
								},
							},
						},
					},
				},
			},
		}
	}

	eabIssuer := func(generation int64) *cmapi.Issuer {
		return &cmapi.Issuer{
			Generation: generation,
			Spec: cmapi.IssuerSpec{
				IssuerConfig: cmapi.IssuerConfig{
					ACME: &cmacme.ACMEIssuer{
						Email:      "valid-email",
						Server:     "valid-server",
						PrivateKey: validSecretKeyRef,
						ExternalAccountBinding: &cmacme.ACMEExternalAccountBinding{
							KeyID: "test",
							Key:   validSecretKeyRef,
							//nolint:staticcheck // SA1019 setting the deprecated eab.KeyAlgorithm field is intentional.
							KeyAlgorithm: cmacme.HS384,
						},
						Solvers: []cmacme.ACMEChallengeSolver{
							{
								DNS01: &cmacme.ACMEChallengeSolverDNS01{
									CloudDNS: &validCloudDNSProvider,
								},
							},
						},
					},
				},
			},
		}
	}

	scenarios := map[string]struct {
		old       *cmapi.Issuer
		iss       *cmapi.Issuer
		a         *admissionv1.AdmissionRequest
		expectedE []*field.Error
		expectedW []string
	}{
		// The API server increments metadata.generation when the spec
		// changes, and only then.
		"weak solver with unchanged spec does not warn": {
			old: rfc2136Issuer(1, "HMACMD5"),
			iss: rfc2136Issuer(1, "HMACMD5"),
		},
		"weak solver added by a spec change warns": {
			old: rfc2136Issuer(1, "HMACSHA256"),
			iss: rfc2136Issuer(2, "HMACMD5"),
			expectedW: []string{
				fmt.Sprintf(weakRFC2136TSIGAlgorithm, "spec.acme.solvers[0].dns01.rfc2136.tsigAlgorithm", "HMACMD5"),
			},
		},
		"existing weak solver warns when another part of the spec changes": {
			old: rfc2136Issuer(1, "HMACMD5"),
			iss: rfc2136Issuer(2, "HMACMD5"),
			expectedW: []string{
				fmt.Sprintf(weakRFC2136TSIGAlgorithm, "spec.acme.solvers[0].dns01.rfc2136.tsigAlgorithm", "HMACMD5"),
			},
		},
		"deprecated EAB key algorithm with unchanged spec does not warn": {
			old: eabIssuer(1),
			iss: eabIssuer(1),
		},
		"deprecated EAB key algorithm added by a spec change warns": {
			old:       &baseIssuer,
			iss:       eabIssuer(1),
			expectedW: []string{deprecatedACMEEABKeyAlgorithmField},
		},
		"existing deprecated EAB key algorithm warns when another part of the spec changes": {
			old:       eabIssuer(1),
			iss:       eabIssuer(2),
			expectedW: []string{deprecatedACMEEABKeyAlgorithmField},
		},
	}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			old := &baseIssuer
			if s.old != nil {
				old = s.old
			}
			gotE, gotW := ValidateUpdateIssuer(s.a, old, s.iss)
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.expectedE, gotE)
			assert.Equal(t, s.expectedW, gotW)
		})
	}
}

// An Issuer that has acmeDNS together with another DNS01 provider was accepted
// before that was rejected, so it can already be stored. Its status is updated
// by the controller, and the webhook validates that update too, so the
// combination must only be rejected where the solver is new or was changed.
func TestValidateUpdateIssuerAcmeDNSWithAnotherProvider(t *testing.T) {
	// akamai is checked before acmeDNS, so a solver with both is reported on acmeDNS.
	withAcmeDNS := func(serviceConsumerDomain string) cmacme.ACMEChallengeSolver {
		return cmacme.ACMEChallengeSolver{DNS01: &cmacme.ACMEChallengeSolverDNS01{
			Akamai: &cmacme.ACMEIssuerDNS01ProviderAkamai{
				AccessToken:           validSecretKeyRef,
				ClientSecret:          validSecretKeyRef,
				ClientToken:           validSecretKeyRef,
				ServiceConsumerDomain: serviceConsumerDomain,
			},
			AcmeDNS: &cmacme.ACMEIssuerDNS01ProviderAcmeDNS{
				Host:          "https://acme-dns.example.com",
				AccountSecret: validSecretKeyRef,
			},
		}}
	}
	valid := cmacme.ACMEChallengeSolver{DNS01: &cmacme.ACMEChallengeSolverDNS01{CloudDNS: &validCloudDNSProvider}}
	spec := func(solvers ...cmacme.ACMEChallengeSolver) cmapi.IssuerSpec {
		acme := validACMEIssuer
		acme.Solvers = solvers
		var spec cmapi.IssuerSpec
		spec.ACME = &acme
		return spec
	}
	forbidden := func(solver int) *field.Error {
		return field.Forbidden(
			field.NewPath("spec", "acme", "solvers").Index(solver).Child("dns01", "acmeDNS"),
			"may not specify more than one provider type",
		)
	}

	scenarios := map[string]struct {
		oldSpec, newSpec cmapi.IssuerSpec
		errs             []*field.Error
	}{
		"unchanged": {
			oldSpec: spec(withAcmeDNS("a")),
			newSpec: spec(withAcmeDNS("a")),
		},
		"unchanged solver kept, another one added before it": {
			oldSpec: spec(withAcmeDNS("a")),
			newSpec: spec(valid, withAcmeDNS("a")),
		},
		"solver added that combines acmeDNS with another provider": {
			oldSpec: spec(valid),
			newSpec: spec(valid, withAcmeDNS("a")),
			errs:    []*field.Error{forbidden(1)},
		},
		"solver changed while it still combines acmeDNS with another provider": {
			oldSpec: spec(withAcmeDNS("a")),
			newSpec: spec(withAcmeDNS("b")),
			errs:    []*field.Error{forbidden(0)},
		},
		"second solver added next to an unchanged one": {
			oldSpec: spec(withAcmeDNS("a")),
			newSpec: spec(withAcmeDNS("a"), withAcmeDNS("b")),
			errs:    []*field.Error{forbidden(1)},
		},
	}

	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			gotE, _ := ValidateUpdateIssuer(nil, &cmapi.Issuer{Spec: s.oldSpec}, &cmapi.Issuer{Spec: s.newSpec})
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, gotE)

			gotE, _ = ValidateUpdateClusterIssuer(nil, &cmapi.ClusterIssuer{Spec: s.oldSpec}, &cmapi.ClusterIssuer{Spec: s.newSpec})
			field.ErrorMatcher{}.ByType().ByField().ByDetailExact().Test(t, s.errs, gotE)
		})
	}
}

func TestValidateCABundleNotEmpty(t *testing.T) {
	validCertPEM := unitcrypto.MustCreateCryptoBundle(t,
		&pubcmapi.Certificate{Spec: pubcmapi.CertificateSpec{CommonName: "test"}},
		clock.RealClock{},
	).CertBytes

	privateKey, err := pki.GenerateRSAPrivateKey(pki.MinRSAKeySize)
	require.NoError(t, err)
	privateKeyPEM := pki.EncodePKCS1PrivateKey(privateKey)

	malformedCertPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: []byte("not-a-real-certificate"),
	})

	headeredCertPEM := pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
		},
		Bytes: func() []byte {
			block, _ := pem.Decode(validCertPEM)
			require.NotNil(t, block)
			return block.Bytes
		}(),
	})

	tests := map[string]struct {
		bundle      []byte
		expectError string
	}{
		"valid single certificate": {
			bundle: validCertPEM,
		},
		"valid multi-certificate bundle": {
			bundle: bytes.Join([][]byte{validCertPEM, validCertPEM}, nil),
		},
		"valid certificate with surrounding whitespace": {
			bundle: bytes.Join([][]byte{[]byte("\n\n  \n"), validCertPEM, []byte("\n\n  \n")}, nil),
		},
		"empty / non-PEM garbage": {
			bundle:      []byte("invalid"),
			expectError: "unexpected non-PEM data in input",
		},
		"PRIVATE KEY block alone": {
			bundle:      privateKeyPEM,
			expectError: `error decoding certificate PEM block: expected a "CERTIFICATE" block, found "RSA PRIVATE KEY"`,
		},
		"valid cert mixed with PRIVATE KEY": {
			bundle:      bytes.Join([][]byte{validCertPEM, privateKeyPEM}, nil),
			expectError: `error decoding certificate PEM block: expected a "CERTIFICATE" block, found "RSA PRIVATE KEY"`,
		},
		"valid cert mixed with malformed CERTIFICATE": {
			bundle:      bytes.Join([][]byte{validCertPEM, malformedCertPEM}, nil),
			expectError: "error parsing X.509 certificate:",
		},
		"malformed CERTIFICATE alone": {
			bundle:      malformedCertPEM,
			expectError: "error parsing X.509 certificate:",
		},
		"CERTIFICATE block with PEM headers": {
			bundle:      headeredCertPEM,
			expectError: "invalid PEM block in bundle; blocks are not permitted to have PEM headers",
		},
		"valid cert mixed with headered CERTIFICATE": {
			bundle:      bytes.Join([][]byte{validCertPEM, headeredCertPEM}, nil),
			expectError: "invalid PEM block in bundle; blocks are not permitted to have PEM headers",
		},
		"leading non-PEM garbage with valid cert": {
			bundle:      bytes.Join([][]byte{[]byte("NOT-A-PEM-BLOCK\n"), validCertPEM}, nil),
			expectError: "unexpected non-PEM data in input",
		},
		"trailing non-PEM garbage with valid cert": {
			bundle:      bytes.Join([][]byte{validCertPEM, []byte("\nNOT-A-PEM-BLOCK")}, nil),
			expectError: "unexpected non-PEM data in input",
		},
		"interstitial non-PEM garbage between valid certs": {
			bundle:      bytes.Join([][]byte{validCertPEM, []byte("NOT-A-PEM-BLOCK\n"), validCertPEM}, nil),
			expectError: "unexpected non-PEM data in input",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			err := validateCABundleNotEmpty(tc.bundle)
			if tc.expectError == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.True(t, strings.Contains(err.Error(), tc.expectError),
				"expected error containing %q, got %q", tc.expectError, err.Error())
		})
	}
}
