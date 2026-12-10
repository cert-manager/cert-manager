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

package shimhelper

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	featuregatetesting "k8s.io/component-base/featuregate/testing"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmutil "github.com/cert-manager/cert-manager/pkg/util"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/test/unit/gen"
)

func Test_translateAnnotations(t *testing.T) {
	type testCase struct {
		crt           *cmapi.Certificate
		annotations   map[string]string
		mutate        func(*testCase)
		check         func(*assert.Assertions, *cmapi.Certificate)
		expectedError error
	}

	validAnnotations := func() map[string]string {
		return map[string]string{
			cmapi.CommonNameAnnotationKey:                 "www.example.com",
			cmapi.DurationAnnotationKey:                   "168h", // 1 week
			cmapi.RenewBeforeAnnotationKey:                "24h",
			cmapi.UsagesAnnotationKey:                     "server auth,signing",
			cmapi.RevisionHistoryLimitAnnotationKey:       "7",
			cmapi.EmailsAnnotationKey:                     "test@example.com",
			cmapi.SubjectOrganizationsAnnotationKey:       "Test Organization",
			cmapi.SubjectOrganizationalUnitsAnnotationKey: "Test Organizational Unit",
			cmapi.SubjectCountriesAnnotationKey:           "Country",
			cmapi.SubjectProvincesAnnotationKey:           "Province",
			cmapi.SubjectLocalitiesAnnotationKey:          "City",
			cmapi.SubjectStreetAddressesAnnotationKey:     `"1725 Slough Avenue, Suite 200, Scranton Business Park","1800 Slough Avenue, Suite 200, Scranton Business Park"`,
			cmapi.SubjectPostalCodesAnnotationKey:         "ABC123",
			cmapi.SubjectSerialNumberAnnotationKey:        "123456",
		}
	}

	tests := map[string]testCase{
		"success": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal("www.example.com", crt.Spec.CommonName)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24 * 7}, crt.Spec.Duration)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24}, crt.Spec.RenewBefore)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageServerAuth, cmapi.UsageSigning}, crt.Spec.Usages)
				a.Equal(new(int32(7)), crt.Spec.RevisionHistoryLimit)
				a.Equal("123456", crt.Spec.Subject.SerialNumber)

				splitAddresses, splitErr := cmutil.SplitWithEscapeCSV(`"1725 Slough Avenue, Suite 200, Scranton Business Park","1800 Slough Avenue, Suite 200, Scranton Business Park"`)
				a.Equal(nil, splitErr)
				a.Equal(splitAddresses, crt.Spec.Subject.StreetAddresses)

				joinedAddresses, joinErr := cmutil.JoinWithEscapeCSV(crt.Spec.Subject.StreetAddresses)
				a.Equal(nil, joinErr)
				a.Equal(`"1725 Slough Avenue, Suite 200, Scranton Business Park","1800 Slough Avenue, Suite 200, Scranton Business Park"`, joinedAddresses)
			},
		},
		"success renew before pct": {
			crt: gen.Certificate("example-cert"),
			annotations: map[string]string{
				cmapi.CommonNameAnnotationKey:               "www.example.com",
				cmapi.DurationAnnotationKey:                 "168h", // 1 week
				cmapi.RenewBeforePercentageAnnotationKey:    "50",
				cmapi.UsagesAnnotationKey:                   "server auth,signing",
				cmapi.PrivateKeyAlgorithmAnnotationKey:      "RSA",
				cmapi.PrivateKeyEncodingAnnotationKey:       "PKCS1",
				cmapi.PrivateKeySizeAnnotationKey:           "2048",
				cmapi.PrivateKeyRotationPolicyAnnotationKey: "Always",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal("www.example.com", crt.Spec.CommonName)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24 * 7}, crt.Spec.Duration)
				a.Equal(new(int32(50)), crt.Spec.RenewBeforePercentage)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageServerAuth, cmapi.UsageSigning}, crt.Spec.Usages)
				a.Equal(cmapi.RSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(cmapi.PKCS1, crt.Spec.PrivateKey.Encoding)
				a.Equal(2048, crt.Spec.PrivateKey.Size)
				a.Equal(cmapi.RotationPolicyAlways, crt.Spec.PrivateKey.RotationPolicy)
			},
		},
		"success rsa private key algorithm": {
			crt: gen.Certificate("example-cert"),
			annotations: map[string]string{
				cmapi.CommonNameAnnotationKey:               "www.example.com",
				cmapi.DurationAnnotationKey:                 "168h", // 1 week
				cmapi.RenewBeforeAnnotationKey:              "24h",
				cmapi.UsagesAnnotationKey:                   "server auth,signing",
				cmapi.PrivateKeyAlgorithmAnnotationKey:      "RSA",
				cmapi.PrivateKeyEncodingAnnotationKey:       "PKCS1",
				cmapi.PrivateKeySizeAnnotationKey:           "2048",
				cmapi.PrivateKeyRotationPolicyAnnotationKey: "Always",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal("www.example.com", crt.Spec.CommonName)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24 * 7}, crt.Spec.Duration)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24}, crt.Spec.RenewBefore)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageServerAuth, cmapi.UsageSigning}, crt.Spec.Usages)
				a.Equal(cmapi.RSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(cmapi.PKCS1, crt.Spec.PrivateKey.Encoding)
				a.Equal(2048, crt.Spec.PrivateKey.Size)
				a.Equal(cmapi.RotationPolicyAlways, crt.Spec.PrivateKey.RotationPolicy)
			},
		},
		"success ecdsa private key algorithm": {
			crt: gen.Certificate("example-cert"),
			annotations: map[string]string{
				cmapi.CommonNameAnnotationKey:               "www.example.com",
				cmapi.DurationAnnotationKey:                 "168h", // 1 week
				cmapi.RenewBeforeAnnotationKey:              "24h",
				cmapi.UsagesAnnotationKey:                   "server auth,signing",
				cmapi.PrivateKeyAlgorithmAnnotationKey:      "ECDSA",
				cmapi.PrivateKeyEncodingAnnotationKey:       "PKCS1",
				cmapi.PrivateKeySizeAnnotationKey:           "256",
				cmapi.PrivateKeyRotationPolicyAnnotationKey: "Always",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal("www.example.com", crt.Spec.CommonName)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24 * 7}, crt.Spec.Duration)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24}, crt.Spec.RenewBefore)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageServerAuth, cmapi.UsageSigning}, crt.Spec.Usages)
				a.Equal(cmapi.ECDSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(cmapi.PKCS1, crt.Spec.PrivateKey.Encoding)
				a.Equal(256, crt.Spec.PrivateKey.Size)
				a.Equal(cmapi.RotationPolicyAlways, crt.Spec.PrivateKey.RotationPolicy)
			},
		},
		"success ed25519 private key algorithm": {
			crt: gen.Certificate("example-cert"),
			annotations: map[string]string{
				cmapi.CommonNameAnnotationKey:               "www.example.com",
				cmapi.DurationAnnotationKey:                 "168h", // 1 week
				cmapi.RenewBeforeAnnotationKey:              "24h",
				cmapi.UsagesAnnotationKey:                   "server auth,signing",
				cmapi.PrivateKeyAlgorithmAnnotationKey:      "Ed25519",
				cmapi.PrivateKeyEncodingAnnotationKey:       "PKCS8",
				cmapi.PrivateKeyRotationPolicyAnnotationKey: "Always",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal("www.example.com", crt.Spec.CommonName)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24 * 7}, crt.Spec.Duration)
				a.Equal(&metav1.Duration{Duration: time.Hour * 24}, crt.Spec.RenewBefore)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageServerAuth, cmapi.UsageSigning}, crt.Spec.Usages)
				a.Equal(cmapi.Ed25519KeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(cmapi.PKCS8, crt.Spec.PrivateKey.Encoding)
				a.Equal(cmapi.RotationPolicyAlways, crt.Spec.PrivateKey.RotationPolicy)
			},
		},
		"rsa private key algorithm with default usages": {
			crt: gen.Certificate("example-cert", gen.SetCertificateKeyUsages(cmapi.DefaultKeyUsages()...)),
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "RSA",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.RSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(cmapi.DefaultKeyUsages(), crt.Spec.Usages)
			},
		},
		"ecdsa private key algorithm with default usages": {
			crt: gen.Certificate("example-cert", gen.SetCertificateKeyUsages(cmapi.DefaultKeyUsages()...)),
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "ECDSA",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.ECDSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageDigitalSignature}, crt.Spec.Usages)
			},
		},
		"ed25519 private key algorithm with default usages": {
			crt: gen.Certificate("example-cert", gen.SetCertificateKeyUsages(cmapi.DefaultKeyUsages()...)),
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "Ed25519",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.Ed25519KeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageDigitalSignature}, crt.Spec.Usages)
			},
		},
		"ecdsa private key algorithm with explicit usages": {
			crt: gen.Certificate("example-cert", gen.SetCertificateKeyUsages(cmapi.DefaultKeyUsages()...)),
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "ECDSA",
				cmapi.UsagesAnnotationKey:              "digital signature,key encipherment",
			},
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.ECDSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageKeyEncipherment}, crt.Spec.Usages)
			},
		},
		"nil annotations": {
			crt:         gen.Certificate("example-cert"),
			annotations: nil,
		},
		"empty annotations": {
			crt:         gen.Certificate("example-cert"),
			annotations: map[string]string{},
		},
		"nil certificate": {
			crt:           nil,
			annotations:   validAnnotations(),
			expectedError: errNilCertificate,
		},
		"bad duration": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.DurationAnnotationKey] = "an un-parsable duration string"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad renewBefore": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.RenewBeforeAnnotationKey] = "an un-parsable duration string"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad renewBeforePercentage": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.RenewBeforePercentageAnnotationKey] = "an un-parsable integer"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad usages": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.UsagesAnnotationKey] = "playing ping pong"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad usage list": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.UsagesAnnotationKey] = "server auth,,signing"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad revision history limit": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.RevisionHistoryLimitAnnotationKey] = "invalid revision history limit"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"zero revision history limit": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.RevisionHistoryLimitAnnotationKey] = "0"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key algorithm": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeyAlgorithmAnnotationKey] = "invalid private key algorithm"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key encoding": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeyEncodingAnnotationKey] = "invalid private key encoding"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key rotation policy": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeyRotationPolicyAnnotationKey] = "invalid private key rotation policy"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key size": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeySizeAnnotationKey] = "invalid private key size"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"zero private key size": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeySizeAnnotationKey] = "0"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key size for rsa": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeyAlgorithmAnnotationKey] = "RSA"
				tc.annotations[cmapi.PrivateKeySizeAnnotationKey] = "1024"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad private key size for ecdsa": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.PrivateKeyAlgorithmAnnotationKey] = "ECDSA"
				tc.annotations[cmapi.PrivateKeySizeAnnotationKey] = "128"
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"bad street addresses": {
			crt:         gen.Certificate("example-cert"),
			annotations: validAnnotations(),
			mutate: func(tc *testCase) {
				tc.annotations[cmapi.SubjectStreetAddressesAnnotationKey] = "invalid csv\","
			},
			expectedError: errInvalidIngressAnnotation,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if tc.mutate != nil {
				tc.mutate(&tc)
			}
			crt := tc.crt.DeepCopy()

			err := translateAnnotations(crt, tc.annotations)

			if tc.expectedError != nil {
				assertErrorIs(t, err, tc.expectedError)
			} else {
				assert.NoError(t, err)
			}
			if tc.check != nil {
				tc.check(assert.New(t), crt)
			}
		})
	}
}

func Test_translateAnnotations_MLDSA(t *testing.T) {
	tests := map[string]struct {
		annotations    map[string]string
		featureEnabled bool
		check          func(*assert.Assertions, *cmapi.Certificate)
		expectedError  error
	}{
		"ML-DSA with defaulted size and usages": {
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "MLDSA",
			},
			featureEnabled: true,
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.MLDSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(0, crt.Spec.PrivateKey.Size)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageDigitalSignature}, crt.Spec.Usages)
			},
		},
		"ML-DSA with size and allowed usages": {
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "MLDSA",
				cmapi.PrivateKeySizeAnnotationKey:      "87",
				cmapi.UsagesAnnotationKey:              "digital signature,server auth",
			},
			featureEnabled: true,
			check: func(a *assert.Assertions, crt *cmapi.Certificate) {
				a.Equal(cmapi.MLDSAKeyAlgorithm, crt.Spec.PrivateKey.Algorithm)
				a.Equal(87, crt.Spec.PrivateKey.Size)
				a.Equal([]cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageServerAuth}, crt.Spec.Usages)
			},
		},
		"ML-DSA with feature gate disabled": {
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "MLDSA",
			},
			expectedError: errInvalidIngressAnnotation,
		},
		"ML-DSA with unsupported size": {
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "MLDSA",
				cmapi.PrivateKeySizeAnnotationKey:      "256",
			},
			featureEnabled: true,
			expectedError:  errInvalidIngressAnnotation,
		},
		"ML-DSA with forbidden usages": {
			annotations: map[string]string{
				cmapi.PrivateKeyAlgorithmAnnotationKey: "MLDSA",
				cmapi.UsagesAnnotationKey:              "digital signature,key encipherment",
			},
			featureEnabled: true,
			expectedError:  errInvalidIngressAnnotation,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.MLDSAPrivateKeys, tc.featureEnabled)
			crt := gen.Certificate("example-cert", gen.SetCertificateKeyUsages(cmapi.DefaultKeyUsages()...))

			err := translateAnnotations(crt, tc.annotations)

			if tc.expectedError != nil {
				assertErrorIs(t, err, tc.expectedError)
			} else {
				assert.NoError(t, err)
			}
			if tc.check != nil {
				tc.check(assert.New(t), crt)
			}
		})
	}
}

// assertErrorIs checks that the supplied error has the target error in its chain.
// TODO Upgrade to next release of testify package which has this built in.
func assertErrorIs(t *testing.T, err, target error) {
	if assert.Error(t, err) {
		assert.Truef(t, errors.Is(err, target), "unexpected error type. err: %v, target: %v", err, target)
	}
}

// Test_translateAnnotations_invalidAnnotationValues is a regression test for
// cert-manager/cert-manager#9145: translateAnnotations copied several annotation
// values into the Certificate spec without validating them, so admission
// validation rejected the resulting Certificate and the Ingress author got no
// certificate and only an opaque controller error. The shim must reject these
// at sync time with errInvalidIngressAnnotation, naming the offending annotation.
func Test_translateAnnotations_invalidAnnotationValues(t *testing.T) {
	tests := map[string]struct {
		annotations   map[string]string
		expectedError error
	}{
		"ip-sans not an IP": {
			annotations:   map[string]string{cmapi.IPSANAnnotationKey: "2160h"},
			expectedError: errInvalidIngressAnnotation,
		},
		"email-sans not an email": {
			annotations:   map[string]string{cmapi.EmailsAnnotationKey: "2160h"},
			expectedError: errInvalidIngressAnnotation,
		},
		"email-sans display-name form rejected": {
			annotations:   map[string]string{cmapi.EmailsAnnotationKey: "Name <test@example.com>"},
			expectedError: errInvalidIngressAnnotation,
		},
		"duration too small": {
			annotations:   map[string]string{cmapi.DurationAnnotationKey: "-5s"},
			expectedError: errInvalidIngressAnnotation,
		},
		"renew-before too small": {
			annotations:   map[string]string{cmapi.RenewBeforeAnnotationKey: "-5s"},
			expectedError: errInvalidIngressAnnotation,
		},
		"common-name too long": {
			annotations:   map[string]string{cmapi.CommonNameAnnotationKey: strings.Repeat("a", 65)},
			expectedError: errInvalidIngressAnnotation,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			crt := gen.Certificate("example-cert")
			err := translateAnnotations(crt, tc.annotations)
			assertErrorIs(t, err, tc.expectedError)
		})
	}
}

// Test_translateAnnotations_subjectCSVErrorNamesCorrectAnnotation checks that
// when a subject annotation holds a value that cannot be parsed as CSV, the
// returned error names the annotation that was actually at fault. The
// organizationalunits branch previously reported the error against the
// subject-organizations annotation, pointing the Ingress author at the wrong
// field.
func Test_translateAnnotations_subjectCSVErrorNamesCorrectAnnotation(t *testing.T) {
	// A bare double quote inside an unquoted field is not valid CSV, so
	// SplitWithEscapeCSV fails and translateAnnotations surfaces the error.
	const malformedCSV = `a"b`

	tests := map[string]struct {
		annotationKey string
	}{
		"organizations": {
			annotationKey: cmapi.SubjectOrganizationsAnnotationKey,
		},
		"organizationalunits": {
			annotationKey: cmapi.SubjectOrganizationalUnitsAnnotationKey,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			crt := gen.Certificate("example-cert")
			err := translateAnnotations(crt, map[string]string{tc.annotationKey: malformedCSV})
			assertErrorIs(t, err, errInvalidIngressAnnotation)
			if assert.Error(t, err) {
				assert.Contains(t, err.Error(), tc.annotationKey,
					"error should name the annotation that was actually at fault")
			}
		})
	}
}

// Test_translateAnnotations_validAnnotationValuesWithWhitespace ensures that,
// when a valid annotation value contains surrounding whitespace, the shim
// trims it before storing so the resulting Certificate passes admission
// validation (regression for cert-manager/cert-manager#9145).
func Test_translateAnnotations_validAnnotationValuesWithWhitespace(t *testing.T) {
	crt := gen.Certificate("example-cert")
	annotations := map[string]string{
		cmapi.AltNamesAnnotationKey:    "www.example.com, example.com",
		cmapi.IPSANAnnotationKey:       "1.2.3.4, 5.6.7.8",
		cmapi.EmailsAnnotationKey:      "test@example.com, admin@example.com",
		cmapi.DurationAnnotationKey:    "2160h",
		cmapi.RenewBeforeAnnotationKey: "5m",
	}
	err := translateAnnotations(crt, annotations)
	if assert.NoError(t, err) {
		assert.Equal(t, []string{"www.example.com", "example.com"}, crt.Spec.DNSNames)
		assert.Equal(t, []string{"1.2.3.4", "5.6.7.8"}, crt.Spec.IPAddresses)
		assert.Equal(t, []string{"test@example.com", "admin@example.com"}, crt.Spec.EmailAddresses)
	}
}
