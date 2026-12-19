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

package policies

import (
	"crypto/mldsa"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	featuregatetesting "k8s.io/component-base/featuregate/testing"
	fakeclock "k8s.io/utils/clock/testing"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	"github.com/cert-manager/cert-manager/internal/pem"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	testcrypto "github.com/cert-manager/cert-manager/test/unit/crypto"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

// Runs a full set of tests against the trigger 'policy chain' once it is
// composed together.
// These tests account for the ordering of the policy chain, and are in place
// to ensure we do not break behaviour when introducing a new policy or
// modifying existing code.
func Test_NewTriggerPolicyChain(t *testing.T) {
	clock := &fakeclock.FakeClock{}
	staticFixedPrivateKey := testcrypto.MustCreatePEMPrivateKey(t)

	// ariCert and ariSecret build the fixtures shared by the ARI gate cases
	// below: a certificate/secret pair whose X509 cert was issued 30 minutes
	// ago, matches the spec, and would not renew through the plain renewBefore
	// calculation unless it is close to the given notAfter.
	ariCert := func(renewalTime *metav1.Time) *cmapi.Certificate {
		return &cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				CommonName: "example.com",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
				RenewBefore: &metav1.Duration{Duration: time.Minute * 5},
			},
			Status: cmapi.CertificateStatus{
				RenewalTime: renewalTime,
			},
		}
	}
	ariSecret := func(notAfter time.Time) *corev1.Secret {
		return &corev1.Secret{
			Name: "something",
			Annotations: map[string]string{
				cmapi.IssuerNameAnnotationKey:  "testissuer",
				cmapi.IssuerKindAnnotationKey:  "IssuerKind",
				cmapi.IssuerGroupAnnotationKey: "group.example.com",
			},
			Data: map[string][]byte{
				corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
				corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
					&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					clock.Now().Add(time.Minute*-30),
					notAfter,
				),
			},
		}
	}

	tests := map[string]struct {
		// policy inputs
		certificate *cmapi.Certificate
		request     *cmapi.CertificateRequest
		secret      *corev1.Secret

		// ariRenewalInfo is the ARI window the gatherer surfaced for the
		// certificate currently in the Secret, if any.
		ariRenewalInfo *acmeapi.RenewalInfoResponse

		// expected outputs
		reason, message string
		reissue         bool
	}{
		"trigger issuance if Secret is missing": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			reason:      DoesNotExist,
			message:     "Issuing certificate as Secret does not exist",
			reissue:     true,
		},
		"trigger issuance as Secret does not contain any data": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret:      &corev1.Secret{Name: "something"},
			reason:      MissingData,
			message:     "Issuing certificate as Secret does not contain any data",
			reissue:     true,
		},
		"trigger issuance as Secret is missing private key": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{corev1.TLSCertKey: []byte("test")},
			},
			reason:  MissingData,
			message: "Issuing certificate as Secret does not contain a private key",
			reissue: true,
		},
		"trigger issuance as Secret is missing certificate": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{corev1.TLSPrivateKeyKey: []byte("test")},
			},
			reason:  MissingData,
			message: "Issuing certificate as Secret does not contain a certificate",
			reissue: true,
		},
		"trigger issuance as Secret contains corrupt private key and certificate data": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: []byte("test"),
					corev1.TLSCertKey:       []byte("test"),
				},
			},
			reason:  InvalidKeyPair,
			message: "Issuing certificate as Secret contains invalid private key data: error decoding private key PEM block: no PEM data was found in given input",
			reissue: true,
		},
		"trigger issuance as Secret contains corrupt certificate data": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: testcrypto.MustCreatePEMPrivateKey(t),
					corev1.TLSCertKey:       []byte("test"),
				},
			},
			reason:  InvalidCertificate,
			message: "Issuing certificate as Secret contains an invalid certificate: error decoding certificate PEM block: no valid certificates found",
			reissue: true,
		},
		"trigger issuance as Secret contains corrupt private key data": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: []byte("invalid"),
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, testcrypto.MustCreatePEMPrivateKey(t),
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			reason:  InvalidKeyPair,
			message: "Issuing certificate as Secret contains invalid private key data: error decoding private key PEM block: no PEM data was found in given input",
			reissue: true,
		},
		"trigger issuance as Secret contains a non-matching key-pair": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: testcrypto.MustCreatePEMPrivateKey(t),
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, testcrypto.MustCreatePEMPrivateKey(t),
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			reason:  InvalidKeyPair,
			message: "Issuing certificate as Secret contains a private key that does not match the certificate",
			reissue: true,
		},
		"trigger issuance as Secret has old or incorrect 'issuer name' annotation": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				SecretName: "something",
				IssuerRef: cmmeta.IssuerReference{
					Name: "testissuer",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey: "oldissuer",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			reason:  IncorrectIssuer,
			message: "Issuing certificate as Secret was previously issued by \"Issuer.cert-manager.io/oldissuer\"",
			reissue: true,
		},
		"trigger issuance as Secret has old or incorrect 'issuer kind' annotation": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				SecretName: "something",
				IssuerRef: cmmeta.IssuerReference{
					Name: "testissuer",
					Kind: "NewIssuerKind",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey: "testissuer",
					cmapi.IssuerKindAnnotationKey: "OldIssuerKind",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			reason:  IncorrectIssuer,
			message: "Issuing certificate as Secret was previously issued by \"OldIssuerKind.cert-manager.io/testissuer\"",
			reissue: true,
		},
		"trigger issuance as Secret has old or incorrect 'issuer group' annotation": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				SecretName: "something",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "old.example.com",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "new.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			reason:  IncorrectIssuer,
			message: "Issuing certificate as Secret was previously issued by \"IssuerKind.new.example.com/testissuer\"",
			reissue: true,
		},
		"trigger issuance as private key properties do not meet the requested properties": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: func() map[string][]byte {
					// generate a 521 bit EC private key, which is not the type of key
					// configured in the Certificate resource
					pk, err := pki.GenerateECPrivateKey(521)
					if err != nil {
						t.Fatal(err)
					}

					pkData, err := pki.EncodePrivateKey(pk, cmapi.PKCS8)
					if err != nil {
						t.Fatal(err)
					}

					return map[string][]byte{
						corev1.TLSPrivateKeyKey: pkData,
						corev1.TLSCertKey: testcrypto.MustCreateCert(
							t, pkData,
							&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						),
					}
				}(),
			},
			reason:  SecretMismatch,
			message: "Existing private key is not up to date for spec: [spec.privateKey.algorithm]",
			reissue: true,
		},
		"trigger if the Secret contains a different private key than was used to sign the CSR": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: &corev1.Secret{
				Name: "something",
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(
						t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
			request: &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
				Request: testcrypto.MustGenerateCSRImpl(t, testcrypto.MustCreatePEMPrivateKey(t), &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
				}}),
			}},
			reason:  SecretMismatch,
			message: "Secret contains a private key that does not match the current CertificateRequest",
			reissue: true,
		},
		// we only have a basic test here for this as unit tests for the
		// `pki.RequestMatchesSpec` function cover all other cases.
		"trigger issuance when CertificateRequest does not match certificate spec": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "new.example.com",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						// It does not matter what certificate data is stored in the Secret
						// as the CertificateRequest will be used to determine whether a
						// re-issuance is required.
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "does-not-matter.example.com"}},
					),
				},
			},
			request: &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
				Request: testcrypto.MustGenerateCSRImpl(t, staticFixedPrivateKey, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					CommonName: "old.example.com",
				}}),
			}},
			reason:  RequestChanged,
			message: "Fields on existing CertificateRequest resource not up to date: [spec.commonName]",
			reissue: true,
		},
		"do nothing if CertificateRequest matches spec": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "example.com",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						// It does not matter what certificate data is stored in the Secret
						// as the CertificateRequest will be used to determine whether a
						// re-issuance is required.
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "does-not-matter.example.com"}},
					),
				},
			},
			request: &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
				Request: testcrypto.MustGenerateCSRImpl(t, staticFixedPrivateKey, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
				}}),
			}},
		},
		"compare signed x509 certificate in Secret with spec if CertificateRequest does not exist": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "new.example.com",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "old.example.com"}},
					),
				},
			},
			reason:  SecretMismatch,
			message: "Issuing certificate as Existing issued Secret is not up to date for spec: [spec.commonName]",
			reissue: true,
		},
		"do nothing if signed x509 certificate in Secret matches spec (when request does not exist)": {
			certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "example.com",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				},
			}},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
					),
				},
			},
		},
		"trigger renewal if renewalTime is right now": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					RenewBefore: &metav1.Duration{Duration: time.Minute * 5},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: clock.Now()},
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now().Add(time.Minute*-30),
						// expires in 1 minute time
						clock.Now().Add(time.Minute*1),
					),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:56:00 +0000 UTC",
			reissue: true,
		},
		"trigger renewal if renewalTime is in the past": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					RenewBefore: &metav1.Duration{Duration: time.Minute * 5},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: clock.Now().Add(-1 * time.Minute)},
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now().Add(time.Minute*-30),
						// expires in 1 minute time
						clock.Now().Add(time.Minute*1),
					),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:56:00 +0000 UTC",
			reissue: true,
		},
		"trigger renewal if renewalTime is nil and certificate is nearing expiry": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					RenewBefore: &metav1.Duration{Duration: time.Minute * 5},
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now().Add(time.Minute*-30),
						// expires in 1 minute time
						clock.Now().Add(time.Minute*1),
					),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:56:00 +0000 UTC",
			reissue: true,
		},
		"does not trigger renewal if the x509 cert has been re-issued, but Certificate's renewal time has not been updated yet": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					RenewBefore: &metav1.Duration{Duration: time.Minute * 1},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: clock.Now()},
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now(),
						// expires in 30 minutes time
						clock.Now().Add(time.Minute*30),
					),
				},
			},
		},
		"does not trigger renewal if renewal time is in 1 minute": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					RenewBefore: &metav1.Duration{Duration: time.Minute * 1},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: clock.Now().Add(time.Minute)},
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now().Add(time.Minute*-30),
						// expires in 5 minutes time
						clock.Now().Add(time.Minute*5),
					),
				},
			},
		},
		"trigger renewal at the ARI window start when no jittered renewal time has been recorded": {
			certificate: ariCert(nil),
			secret:      ariSecret(clock.Now().Add(time.Hour * 24)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: clock.Now().Add(-time.Hour),
					End:   clock.Now().Add(time.Hour),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:00:00 +0000 UTC",
			reissue: true,
		},
		"trigger renewal at the ARI window start when the stored renewal time lies outside the window": {
			// Status.RenewalTime still holds a renewBefore-derived value far
			// beyond the window, so it must not defer the CA's instruction.
			certificate: ariCert(&metav1.Time{Time: clock.Now().Add(time.Hour * 72)}),
			secret:      ariSecret(clock.Now().Add(time.Hour * 24)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: clock.Now().Add(-time.Hour),
					End:   clock.Now().Add(time.Hour),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:00:00 +0000 UTC",
			reissue: true,
		},
		"does not trigger renewal before the jittered renewal time inside an open ARI window": {
			certificate: ariCert(&metav1.Time{Time: clock.Now().Add(time.Hour)}),
			secret:      ariSecret(clock.Now().Add(time.Hour * 24)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: clock.Now().Add(-time.Hour),
					End:   clock.Now().Add(time.Hour * 2),
				},
			},
		},
		"trigger renewal once the jittered renewal time inside the ARI window has passed": {
			certificate: ariCert(&metav1.Time{Time: clock.Now().Add(time.Minute * -10)}),
			secret:      ariSecret(clock.Now().Add(time.Hour * 24)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: clock.Now().Add(-time.Hour * 2),
					End:   clock.Now().Add(time.Hour * 2),
				},
			},
			reason:  Renewing,
			message: "Renewing certificate as renewal was scheduled at 0000-12-31 23:50:00 +0000 UTC",
			reissue: true,
		},
		"does not trigger renewal before the ARI window opens even if the renewBefore point has been reached": {
			// The certificate expires in 1 minute with renewBefore of 5
			// minutes, so the plain calculation would renew immediately; the
			// ACME server's window must win.
			certificate: ariCert(&metav1.Time{Time: clock.Now().Add(-time.Minute)}),
			secret:      ariSecret(clock.Now().Add(time.Minute)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: clock.Now().Add(time.Minute * 30),
					End:   clock.Now().Add(time.Hour),
				},
			},
		},
		"falls back to the renewBefore schedule when ARI information carries no window": {
			certificate:    ariCert(nil),
			secret:         ariSecret(clock.Now().Add(time.Hour * 24)),
			ariRenewalInfo: &acmeapi.RenewalInfoResponse{},
		},
		"does not trigger renewal if renewal policy is disabled": {
			certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
					Renewal: &cmapi.CertificateRenewal{
						Policy: cmapi.CertificateRenewalPolicyDisabled,
					},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: nil,
				},
			},
			secret: &corev1.Secret{
				Name: "something",
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: staticFixedPrivateKey,
					corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, staticFixedPrivateKey,
						&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "example.com"}},
						clock.Now().Add(time.Minute*-30),
						// expires in 5 minutes time
						clock.Now().Add(time.Minute*5),
					),
				},
			},
		},
	}
	policyChain := NewTriggerPolicyChain(clock)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			reason, message, reissue := policyChain.Evaluate(Input{
				Certificate:            test.certificate,
				CurrentRevisionRequest: test.request,
				Secret:                 test.secret,
				ARIRenewalInfo:         test.ariRenewalInfo,
			})

			if test.reason != reason {
				t.Errorf("unexpected 'reason' exp=%s, got=%s", test.reason, reason)
			}
			if test.message != message {
				t.Errorf("unexpected 'message' exp=%s, got=%s", test.message, message)
			}
			if test.reissue != reissue {
				t.Errorf("unexpected 'reissue' exp=%v, got=%v", test.reissue, reissue)
			}
		})
	}
}

func Test_SecretPrivateKeyMismatchesSpec(t *testing.T) {
	mldsaPEMPrivateKey := func(t *testing.T, params mldsa.Parameters) []byte {
		pk, err := pki.GenerateMLDSAPrivateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		pkData, err := pki.EncodePKCS8PrivateKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		return pkData
	}
	ecdsaPEMPrivateKey := func(t *testing.T, keySize int) []byte {
		pk, err := pki.GenerateECPrivateKey(keySize)
		if err != nil {
			t.Fatal(err)
		}
		pkData, err := pki.EncodePKCS8PrivateKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		return pkData
	}
	rsaKey := testcrypto.MustCreatePEMPrivateKey(t)
	mldsa44Key := mldsaPEMPrivateKey(t, mldsa.MLDSA44())
	mldsa65Key := mldsaPEMPrivateKey(t, mldsa.MLDSA65())
	ecdsaP256Key := ecdsaPEMPrivateKey(t, pki.ECCurve256)
	ecdsaP384Key := ecdsaPEMPrivateKey(t, pki.ECCurve384)

	tests := map[string]struct {
		key        []byte
		privateKey *cmapi.CertificatePrivateKey
		reason     string
		message    string
		reissue    bool
	}{
		"trigger issuance when the algorithm changes from RSA to MLDSA": {
			key:        rsaKey,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm},
			reason:     SecretMismatch,
			message:    "Existing private key is not up to date for spec: [spec.privateKey.algorithm]",
			reissue:    true,
		},
		"trigger issuance when the algorithm changes from MLDSA to ECDSA": {
			key:        mldsa65Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.ECDSAKeyAlgorithm},
			reason:     SecretMismatch,
			message:    "Existing private key is not up to date for spec: [spec.privateKey.algorithm]",
			reissue:    true,
		},
		"trigger issuance when the ML-DSA parameter set changes from 65 to 87": {
			key:        mldsa65Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm, Size: 87},
			reason:     SecretMismatch,
			message:    "Existing private key is not up to date for spec: [spec.privateKey.size]",
			reissue:    true,
		},
		"trigger issuance when an ML-DSA-65 key is stored and size is unset": {
			key:        mldsa65Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm},
			reason:     SecretMismatch,
			message:    "Existing private key is not up to date for spec: [spec.privateKey.size]",
			reissue:    true,
		},
		"do nothing if an ML-DSA-65 key matches size 65": {
			key:        mldsa65Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm, Size: 65},
		},
		"do nothing if an ML-DSA-44 key is stored and size is unset": {
			key:        mldsa44Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm},
		},
		"do nothing if a P-384 key is stored and ECDSA size is unset": {
			key:        ecdsaP384Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.ECDSAKeyAlgorithm},
		},
		// This function is in both the trigger and the readiness policy
		// chains, so were a P-256 key to be reported as mismatching here,
		// raising the implicit default for ECDSA would re-issue every
		// affected Certificate in the cluster as soon as the new controller
		// rolled out, and mark them all not Ready in the meantime. See
		// previousDefaultECDSAKeySizes in pkg/util/pki.
		"do nothing if a P-256 key, a previous default, is stored and ECDSA size is unset": {
			key:        ecdsaP256Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.ECDSAKeyAlgorithm},
		},
		"do nothing if a P-256 key is stored and ECDSA size is pinned to 256": {
			key:        ecdsaP256Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.ECDSAKeyAlgorithm, Size: 256},
		},
		// Pinning a size is how a user moves an existing Certificate onto a
		// particular curve, so it must still trigger issuance.
		"trigger issuance when a P-256 key is stored and ECDSA size is pinned to 384": {
			key:        ecdsaP256Key,
			privateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.ECDSAKeyAlgorithm, Size: 384},
			reason:     SecretMismatch,
			message:    "Existing private key is not up to date for spec: [spec.privateKey.size]",
			reissue:    true,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			reason, message, reissue := SecretPrivateKeyMismatchesSpec(Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{PrivateKey: test.privateKey}},
				Secret: &corev1.Secret{Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: test.key,
				}},
			})
			assert.Equal(t, test.reason, reason)
			assert.Equal(t, test.message, message)
			assert.Equal(t, test.reissue, reissue)
		})
	}
}

func Test_SecretManagedLabelsAndAnnotationsManagedFieldsMismatch(t *testing.T) {
	const fieldManager = "cert-manager-unit-test"

	var (
		fixedClockStart = time.Now()
		fixedClock      = fakeclock.NewFakeClock(fixedClockStart)
		baseCertBundle  = testcrypto.MustCreateCryptoBundle(t,
			gen.Certificate("test-certificate", gen.SetCertificateCommonName("cert-manager")), fixedClock)
	)

	tests := map[string]struct {
		secretManagedFields []metav1.ManagedFieldsEntry
		secretData          map[string][]byte

		expReason    string
		expMessage   string
		expViolation bool
	}{
		"if there are no cert-manager annotations and the certificate data is nil, should return false": {
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:labels": {
								"f:controller.cert-manager.io/fao": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if optional cert-manager annotations are present with no certificate data, should return false": {
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:labels": {
								"f:controller.cert-manager.io/fao": {}
							},
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {},
								"f:cert-manager.io/certificate-name": {},
								"f:cert-manager.io/issuer-name": {},
								"f:cert-manager.io/issuer-kind": {},
								"f:cert-manager.io/issuer-group": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if cert-manager annotations are present with certificate data, should return false": {
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:labels": {
								"f:controller.cert-manager.io/fao": {}
							},
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {},
								"f:cert-manager.io/certificate-name": {},
								"f:cert-manager.io/issuer-name": {},
								"f:cert-manager.io/issuer-kind": {},
								"f:cert-manager.io/issuer-group": {},
								"f:cert-manager.io/common-name": {},
								"f:cert-manager.io/alt-names":  {},
								"f:cert-manager.io/ip-sans": {},
								"f:cert-manager.io/uri-sans": {}
							}
						}}`)},
			},
			secretData:   map[string][]byte{corev1.TLSCertKey: baseCertBundle.CertBytes},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if required and optional cert-manager annotations are present with certificate data but certificate data is nil, should return true": {
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:labels": {
								"f:controller.cert-manager.io/fao": {}
							},
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {},
								"f:cert-manager.io/certificate-name": {},
								"f:cert-manager.io/issuer-name": {},
								"f:cert-manager.io/issuer-kind": {},
								"f:cert-manager.io/issuer-group": {},
								"f:cert-manager.io/uri-sans": {},
								"f:cert-manager.io/ip-sans": {}
							}
						}}`)},
			},
			expReason:    SecretManagedMetadataMismatch,
			expMessage:   "Secret has these extra Annotations: [cert-manager.io/ip-sans cert-manager.io/uri-sans]",
			expViolation: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretManagedLabelsAndAnnotationsManagedFieldsMismatch(fieldManager)(Input{
				Secret: &corev1.Secret{ManagedFields: test.secretManagedFields, Data: test.secretData},
			})

			assert.Equal(t, test.expReason, gotReason, "unexpected reason")
			assert.Equal(t, test.expMessage, gotMessage, "unexpected message")
			assert.Equal(t, test.expViolation, gotViolation, "unexpected violation")
		})
	}
}

func Test_SecretSecretTemplateMismatch(t *testing.T) {
	tests := map[string]struct {
		tmpl         *cmapi.CertificateSecretTemplate
		secret       *corev1.Secret
		expViolation bool
		expReason    string
		expMessage   string
	}{
		"if SecretTemplate is nil, Secret Annotations and Labels are nil, return false": {
			tmpl:         nil,
			secret:       &corev1.Secret{Annotations: nil, Labels: nil},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is nil, Secret Annotations are nil, Labels are non-nil, return false": {
			tmpl:         nil,
			secret:       &corev1.Secret{Annotations: nil, Labels: map[string]string{"foo": "bar"}},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is nil, Secret Annotations are non-nil, Labels are nil, return false": {
			tmpl:         nil,
			secret:       &corev1.Secret{Annotations: map[string]string{"foo": "bar"}, Labels: nil},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is nil, Secret Annotations and Labels are non-nil, return false": {
			tmpl: nil,
			secret: &corev1.Secret{
				Annotations: map[string]string{"foo": "bar"},
				Labels:      map[string]string{"bar": "foo"},
			},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is non-nil, Secret Annotations match and there are no common Labels, return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secret: &corev1.Secret{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      nil,
			},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is non-nil, Secret Labels match and there are no common Annotations, return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secret: &corev1.Secret{
				Annotations: nil,
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
		"if SecretTemplate is non-nil, Secret Labels match but Annotations don't match values, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secret: &corev1.Secret{
				Annotations: map[string]string{"foo1": "bar2", "foo2": "bar1"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			expViolation: true,
			expReason:    SecretTemplateMismatch,
			expMessage:   "Certificate's SecretTemplate Annotations missing or incorrect value on Secret",
		},
		"if SecretTemplate is non-nil, Secret Annotations match but Labels don't match values, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secret: &corev1.Secret{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "456", "def": "123"},
			},
			expViolation: true,
			expReason:    SecretTemplateMismatch,
			expMessage:   "Certificate's SecretTemplate Labels missing or incorrect value on Secret",
		},
		"if SecretTemplate is non-nil, Secret Annotations and Labels match, return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secret: &corev1.Secret{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			expViolation: false,
			expReason:    "",
			expMessage:   "",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretSecretTemplateMismatch(Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretTemplate: test.tmpl}},
				Secret:      test.secret,
			})

			assert.Equal(t, test.expReason, gotReason, "unexpected reason")
			assert.Equal(t, test.expMessage, gotMessage, "unexpected message")
			assert.Equal(t, test.expViolation, gotViolation, "unexpected violation")
		})
	}
}

func Test_SecretSecretTemplateManagedFieldsMismatch(t *testing.T) {
	const fieldManager = "cert-manager-unit-test"

	tests := map[string]struct {
		tmpl                *cmapi.CertificateSecretTemplate
		secretManagedFields []metav1.ManagedFieldsEntry

		expReason    string
		expMessage   string
		expViolation bool
	}{
		"if template is nil and no managed fields, should return false": {
			tmpl:                nil,
			secretManagedFields: nil,
			expReason:           "",
			expMessage:          "",
			expViolation:        false,
		},
		"if template is nil, managed fields is not nil but not managed by cert-manager, should return false": {
			tmpl: nil,
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:bar": {}
							},
							"f:labels": {
								"f:123": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if template is nil, managed fields is not nil but fields are nil, should return false": {
			tmpl:                nil,
			secretManagedFields: []metav1.ManagedFieldsEntry{{Manager: fieldManager, FieldsV1: nil}},
			expReason:           "",
			expMessage:          "",
			expViolation:        false,
		},
		"if template is not-nil but managed fields is nil, should return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo": "bar"},
				Labels:      map[string]string{"abc": "123"},
			},
			secretManagedFields: nil,
			expReason:           SecretTemplateMismatch,
			expMessage:          "Secret is missing these Template Labels: [abc]",
			expViolation:        true,
		},
		"if template is nil but managed fields is not nil, should return true": {
			tmpl: nil,
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo": {}
							},
							"f:labels": {
								"f:abc": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret has these extra Labels: [abc]",
			expViolation: true,
		},
		"if template annotations do not match managed fields, should return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2", "foo4": "bar4"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo3": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret is missing these Template Annotations: [foo2 foo4]",
			expViolation: true,
		},
		"if template labels do not match managed fields, should return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456", "ghi": "789"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:erg": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret is missing these Template Labels: [def ghi]",
			expViolation: true,
		},
		"if template annotations and labels match managed fields, should return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if template annotations is a subset of managed fields, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {},
								"f:foo3": {},
								"f:foo4": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret has these extra Annotations: [foo3 foo4]",
			expViolation: true,
		},
		"if template labels is a subset of managed fields, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {},
								"f:ghi": {},
								"f:jkl": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret has these extra Labels: [ghi jkl]",
			expViolation: true,
		},
		"if managed fields annotations is a subset of template, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2", "foo3": "bar3"},
				Labels:      map[string]string{"abc": "123", "def": "456"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret is missing these Template Annotations: [foo3]",
			expViolation: true,
		},
		"if managed fields labels is a subset of template, return true": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
				Labels:      map[string]string{"abc": "123", "def": "456", "ghi": "789"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{{
				Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    SecretTemplateMismatch,
			expMessage:   "Secret is missing these Template Labels: [ghi]",
			expViolation: true,
		},
		"if managed fields matches template but is split across multiple managed fields, should return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2", "foo3": "bar3"},
				Labels:      map[string]string{"abc": "123", "def": "456", "ghi": "789"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:labels": {
								"f:ghi": {}
							}
						}}`)},
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo3": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
				{Manager: fieldManager,
					FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {}
							},
							"f:labels": {
								"f:abc": {},
								"f:def": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if managed fields matches template and cert-manager annotations are present, should return false": {
			tmpl: &cmapi.CertificateSecretTemplate{
				Annotations: map[string]string{"foo1": "bar1", "foo2": "bar2"},
			},
			secretManagedFields: []metav1.ManagedFieldsEntry{
				{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`{"f:metadata": {
							"f:annotations": {
								"f:foo1": {},
								"f:foo2": {},
								"f:cert-manager.io/foo1": {},
								"f:cert-manager.io/foo2": {}
							}
						}}`)},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretSecretTemplateManagedFieldsMismatch(fieldManager)(Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretTemplate: test.tmpl}},
				Secret:      &corev1.Secret{ManagedFields: test.secretManagedFields, Data: map[string][]byte{}},
			})

			assert.Equal(t, test.expReason, gotReason, "unexpected reason")
			assert.Equal(t, test.expMessage, gotMessage, "unexpected message")
			assert.Equal(t, test.expViolation, gotViolation, "unexpected violation")
		})
	}
}

func Test_SecretAdditionalOutputFormatsMismatch(t *testing.T) {
	cert := []byte("a")
	pk := testcrypto.MustCreatePEMPrivateKey(t)
	block, _, err := pem.SafeDecodePrivateKey(pk)
	if err != nil {
		t.Fatalf("got unexpected error decoding PEM: %s", err)
	}

	pkDER := block.Bytes
	combinedPEM := append(append(pk, '\n'), cert...)

	tests := map[string]struct {
		input        Input
		expReason    string
		expMessage   string
		expViolation bool
	}{
		"if additional output formats is empty and secret has no keys, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{},
				Secret:      &corev1.Secret{},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats is empty and secret has output format keys, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"combined-tls.pem": combinedPEM,
						"key.der":          pkDER,
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output has combined pem and Secret has wrong combined, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"tls-combined.pem": []byte("wrong"),
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has combined pem and Secret has no combined pem, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": cert,
						"tls.key": pk,
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has combined pem and Secret has correct combined, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"tls-combined.pem": combinedPEM,
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output has der and Secret has no key, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": cert,
						"tls.key": pk,
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has der and Secret has wrong der key, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": cert,
						"tls.key": pk,
						"key.der": []byte("wrong"),
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has der and Secret has correct der key, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": cert,
						"tls.key": pk,
						"key.der": pkDER,
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output has combined and der and Secret has correct combined and der, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"key.der":          pkDER,
						"tls-combined.pem": combinedPEM,
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output has combined and der and Secret has correct combined and wrong der value, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"key.der":          []byte("wrong"),
						"tls-combined.pem": combinedPEM,
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has combined and der and Secret has wrong combined value and correct der value, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"key.der":          pkDER,
						"tls-combined.pem": []byte("wrong"),
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has combined and der and Secret has correct combined value and missing der key, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt":          cert,
						"tls.key":          pk,
						"tls-combined.pem": combinedPEM,
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
		"if additional output has combined and der and Secret has missing combined key and correct der value, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					Data: map[string][]byte{
						"tls.crt": cert,
						"tls.key": pk,
						"key.der": pkDER,
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret Data",
			expViolation: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretAdditionalOutputFormatsMismatch(test.input)
			assert.Equal(t, test.expReason, gotReason)
			assert.Equal(t, test.expMessage, gotMessage)
			assert.Equal(t, test.expViolation, gotViolation)
		})
	}
}

func Test_SecretAdditionalOutputFormatsManagedFieldsMismatch(t *testing.T) {
	const fieldManager = "cert-manager-test"

	tests := map[string]struct {
		input        Input
		expReason    string
		expMessage   string
		expViolation bool
	}{
		"if additional output formats is empty and secret has no managed fields, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{},
				Secret:      &corev1.Secret{},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats has combined pem and secret has no managed fields, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has der and secret has no managed fields, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has combined pem and der, and secret has no managed fields, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats is empty, and secret has managed fields for combined pem for another managed, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats is empty, and secret has managed fields for der for another managed, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats is empty, and secret has managed fields for combined pem and der for another managed, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats is empty, and secret has managed fields for combined pem, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats is empty, and secret has managed fields for der, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats is empty, and secret has managed fields for combined pem and der, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has combined pem, and secret has managed fields for combined pem for wrong manager, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has der, and secret has managed fields for der for wrong manager, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has combined pem and der, and secret has managed fields for combined pem and der for wrong manager, should return true": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "AdditionalOutputFormatsMismatch",
			expMessage:   "Certificate's AdditionalOutputFormats doesn't match Secret ManagedFields",
			expViolation: true,
		},
		"if additional output formats has combined pem, and secret has managed fields for combined pem, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats has der, and secret has managed fields for der, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats has combined pem and der, and secret has managed fields for combined pem and der, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats has combined pem and der, and secret has managed fields for combined pem and der in different slice elements, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {}
							}}`)},
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"if additional output formats has combined pem and der, and secret has managed fields for combined pem and der, and is also managed by another manager, should return false": {
			input: Input{
				Certificate: &cmapi.Certificate{Spec: cmapi.CertificateSpec{
					AdditionalOutputFormats: []cmapi.CertificateAdditionalOutputFormat{
						{Type: "DER"},
						{Type: "CombinedPEM"},
					}},
				},
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: fieldManager, FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:tls-combined.pem": {},
								"f:key.der": {}
							}}`)},
						{Manager: "not-cert-manager", FieldsV1: metav1.NewFieldsV1(`
							{"f:data": {
								".": {},
								"f:key.der": {},
								"f:tls-combined.pem": {}
							}}`)},
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretAdditionalOutputFormatsManagedFieldsMismatch(fieldManager)(test.input)
			assert.Equal(t, test.expReason, gotReason)
			assert.Equal(t, test.expMessage, gotMessage)
			assert.Equal(t, test.expViolation, gotViolation)
		})
	}
}

func Test_SecretOwnerReferenceManagedFieldMismatch(t *testing.T) {
	const fieldManager = "cert-manager-test"

	crt := gen.Certificate("test-certificate",
		gen.SetCertificateUID("uid-123"),
	)

	tests := map[string]struct {
		input           Input
		ownerRefEnabled bool

		expReason    string
		expMessage   string
		expViolation bool
	}{
		"ownerReferenceEnabled=false no secret managed field owner reference should return false": {
			input: Input{
				Certificate: crt,
				Secret:      &corev1.Secret{},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret managed field owner reference for different UID should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
							{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"4c71e68f-5271-4b8d-9df5-5eb71d130d7d\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret managed field owner reference for same UID should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
								{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"uid-123\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected managed Secret Owner Reference field on Secret --enable-certificate-owner-ref=false",
			expViolation:    true,
		},
		"ownerReferenceEnabled=false secret managed field different owner reference for same UID should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
								{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"uid-123\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},

		"ownerReferenceEnabled=true no secret managed field owner reference should return true": {
			input: Input{
				Certificate: crt,
				Secret:      &corev1.Secret{},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected managed Secret Owner Reference field on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret managed field owner reference for different UID should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
								{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"4c71e68f-5271-4b8d-9df5-5eb71d130d7d\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected managed Secret Owner Reference field on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret managed field owner reference for same UID should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
								{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"uid-123\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=true secret managed field different owner reference for same UID should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					ManagedFields: []metav1.ManagedFieldsEntry{
						{Manager: "not-cert-manager-test", FieldsV1: metav1.NewFieldsV1(`
								{"f:metadata": {
								"f:ownerReferences": {
								"k:{\"uid\":\"uid-123\"}": {}
							}}}`)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected managed Secret Owner Reference field on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretOwnerReferenceManagedFieldMismatch(test.ownerRefEnabled, fieldManager)(test.input)
			assert.Equal(t, test.expReason, gotReason)
			assert.Equal(t, test.expMessage, gotMessage)
			assert.Equal(t, test.expViolation, gotViolation)
		})
	}
}

func Test_SecretOwnerReferenceMismatch(t *testing.T) {
	crt := gen.Certificate("test-certificate",
		gen.SetCertificateUID("uid-123"),
	)

	tests := map[string]struct {
		input           Input
		ownerRefEnabled bool

		expReason    string
		expMessage   string
		expViolation bool
	}{
		"ownerReferenceEnabled=false no secret owner reference should return false": {
			input: Input{
				Certificate: crt,
				Secret:      &corev1.Secret{},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret has random owner reference should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret has multiple random owner reference should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret has owner reference for certificate with correct value should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=false secret has owner reference for certificate with in-correct value should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "foo", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: false,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},

		"ownerReferenceEnabled=false no secret owner reference should return true": {
			input: Input{
				Certificate: crt,
				Secret:      &corev1.Secret{},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has random owner reference should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has multiple random owner reference should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with correct value should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "",
			expMessage:      "",
			expViolation:    false,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with wrong Name value should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "foo", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with wrong APIVersion value should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "acme.cert-manager.io/v1", Kind: "Certificate", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with wrong Kind value should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Issuer", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with wrong Controller value should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(false), BlockOwnerDeletion: new(true)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
		"ownerReferenceEnabled=true secret has owner reference for certificate with wrong BlockDeletion value should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					OwnerReferences: []metav1.OwnerReference{
						{APIVersion: "foo.bar/v1", Kind: "Foo", Name: "foo", UID: types.UID("abc"), Controller: new(false), BlockOwnerDeletion: new(false)},
						{APIVersion: "bar.foo/v1", Kind: "Bar", Name: "bar", UID: types.UID("def"), Controller: new(true), BlockOwnerDeletion: new(true)},
						{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "test-certificate", UID: types.UID("uid-123"), Controller: new(true), BlockOwnerDeletion: new(false)},
					},
				},
			},
			ownerRefEnabled: true,
			expReason:       "SecretOwnerRefMismatch",
			expMessage:      "unexpected Secret Owner Reference value on Secret --enable-certificate-owner-ref=true",
			expViolation:    true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretOwnerReferenceMismatch(test.ownerRefEnabled)(test.input)
			assert.Equal(t, test.expReason, gotReason)
			assert.Equal(t, test.expMessage, gotMessage)
			assert.Equal(t, test.expViolation, gotViolation)
		})
	}
}

func Test_SecretCertificateNameAnnotationsMismatch(t *testing.T) {
	crt := gen.Certificate("test-certificate")

	tests := map[string]struct {
		input Input

		expReason    string
		expMessage   string
		expViolation bool
	}{
		"without a CertificateName annotation, should return false": {
			input: Input{
				Certificate: crt,
				Secret:      &corev1.Secret{},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"with a matching CertificateName annotation, should return false": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					Annotations: map[string]string{
						cmapi.CertificateNameKey: "test-certificate",
					},
				},
			},
			expReason:    "",
			expMessage:   "",
			expViolation: false,
		},
		"with a non-matching CertificateName annotation, should return true": {
			input: Input{
				Certificate: crt,
				Secret: &corev1.Secret{
					Annotations: map[string]string{
						cmapi.CertificateNameKey: "foo",
					},
				},
			},
			expReason:    "IncorrectCertificate",
			expMessage:   "Secret was issued for \"foo\". If this message is not transient, you might have two conflicting Certificates pointing to the same secret.",
			expViolation: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotReason, gotMessage, gotViolation := SecretCertificateNameAnnotationsMismatch(test.input)
			assert.Equal(t, test.expReason, gotReason)
			assert.Equal(t, test.expMessage, gotMessage)
			assert.Equal(t, test.expViolation, gotViolation)
		})
	}
}

// The controller only puts the NameConstraints extension in a CertificateRequest
// if the NameConstraints feature gate is on. With the gate off, a Certificate
// that has spec.nameConstraints must still match the request generated for it.
func Test_CurrentCertificateRequestMismatchesSpec_NameConstraints(t *testing.T) {
	pk := testcrypto.MustCreatePEMPrivateKey(t)
	issuerRef := cmmeta.IssuerReference{Name: "testissuer", Kind: "IssuerKind", Group: "group.example.com"}
	crt := &cmapi.Certificate{Spec: cmapi.CertificateSpec{
		CommonName: "example.com",
		IsCA:       true,
		IssuerRef:  issuerRef,
		NameConstraints: &cmapi.NameConstraints{
			Permitted: &cmapi.NameConstraintItem{DNSDomains: []string{"example.com"}},
		},
	}}
	input := Input{
		Certificate: crt,
		CurrentRevisionRequest: &cmapi.CertificateRequest{Spec: cmapi.CertificateRequestSpec{
			IsCA:      true,
			IssuerRef: issuerRef,
			// Like the request the controller generates with the feature gate off,
			// this one does not have the NameConstraints extension.
			Request: testcrypto.MustGenerateCSRImpl(t, pk, crt),
		}},
	}

	t.Run("feature gate off", func(t *testing.T) {
		featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.NameConstraints, false)

		reason, message, mismatch := CurrentCertificateRequestMismatchesSpec(input)
		assert.False(t, mismatch, "reason=%q message=%q", reason, message)
	})

	t.Run("feature gate on", func(t *testing.T) {
		featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.NameConstraints, true)

		reason, message, mismatch := CurrentCertificateRequestMismatchesSpec(input)
		assert.True(t, mismatch)
		assert.Equal(t, RequestChanged, reason)
		assert.Equal(t, "Fields on existing CertificateRequest resource not up to date: [spec.nameConstraints]", message)
	})
}

func Test_CurrentCertificateNearingExpiry_RenewalDisabled(t *testing.T) {
	clock := &fakeclock.FakeClock{}
	pk := testcrypto.MustCreatePEMPrivateKey(t)
	certPEM := testcrypto.MustCreateCert(t, pk, &cmapi.Certificate{
		Spec: cmapi.CertificateSpec{CommonName: "example.com"},
	})
	input := Input{
		Certificate: &cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				Renewal: &cmapi.CertificateRenewal{
					Policy: cmapi.CertificateRenewalPolicyDisabled,
				},
			},
		},
		Secret: &corev1.Secret{
			Data: map[string][]byte{corev1.TLSCertKey: certPEM},
		},
	}

	reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
	assert.Equal(t, "", reason)
	assert.Equal(t, "", message)
	assert.False(t, violation)
}

// Test_CurrentCertificateNearingExpiry_WindowError covers the renewal-window
// error path (here an invalid cron expression). pki.RenewalTime previously
// returned a nil time with an error, which crash-looped the trigger controller
// with a nil pointer panic. It now returns the deterministic renewBefore-based
// time alongside the error, so renewal is gated on that time and the error
// surfaces as a WindowError violation only once renewal is actually due; a
// certificate nowhere near expiry must not be flagged for re-issuance.
func Test_CurrentCertificateNearingExpiry_WindowError(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	notBefore := now
	notAfter := now.Add(30 * 24 * time.Hour)
	pk := testcrypto.MustCreatePEMPrivateKey(t)
	certPEM := testcrypto.MustCreateCertWithNotBeforeAfter(t, pk, &cmapi.Certificate{
		Spec: cmapi.CertificateSpec{CommonName: "example.com"},
	}, notBefore, notAfter)
	input := Input{
		Certificate: &cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				Renewal: &cmapi.CertificateRenewal{
					Policy: cmapi.CertificateRenewalPolicyRenewBefore,
					Windows: []cmapi.CertificateRenewalWindows{{
						Cron:           "not a valid cron",
						WindowDuration: &metav1.Duration{Duration: 5 * time.Minute},
					}},
				},
			},
		},
		Secret: &corev1.Secret{
			Data: map[string][]byte{corev1.TLSCertKey: certPEM},
		},
	}

	t.Run("not yet due: no premature re-issuance despite the window error", func(t *testing.T) {
		clock := fakeclock.NewFakeClock(now)
		reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
		assert.False(t, violation)
		assert.Equal(t, "", reason)
		assert.Equal(t, "", message)
	})

	t.Run("due: surface the window error as a violation", func(t *testing.T) {
		// Past the certificate's NotAfter, so renewal is unambiguously due.
		clock := fakeclock.NewFakeClock(notAfter.Add(time.Hour))
		reason, _, violation := CurrentCertificateNearingExpiry(clock)(input)
		assert.True(t, violation)
		assert.Equal(t, WindowError, reason)
	})
}

// Test_CurrentCertificateNearingExpiry_ARIMissesRenewalWindows asserts the Trigger Controller
// baseline behaviour for issue #9639 when an ARI suggested window misses every spec.renewal.windows window.
// See https://github.com/cert-manager/cert-manager/issues/9639
func Test_CurrentCertificateNearingExpiry_ARIMissesRenewalWindows(t *testing.T) {
	tests := map[string]struct {
		certLifetime     time.Duration
		renewBefore      time.Duration
		renewalWindow    cmapi.CertificateRenewalWindows
		ariWindowStart   time.Duration
		ariWindowEnd     time.Duration
		scheduledOffset  time.Duration
		userWindowOffset time.Duration
	}{
		"90-day cert: user window at Day 30, ARI window at Days 60-65, renewal scheduled at Day 62": {
			certLifetime: 90 * 24 * time.Hour,
			renewBefore:  70 * 24 * time.Hour, // day 20
			renewalWindow: cmapi.CertificateRenewalWindows{
				Timezone:       "UTC",
				WindowDuration: &metav1.Duration{Duration: 2 * time.Hour},
				Cron:           "0 12 31 1 *", // Jan 31 12:00 (day 30 for notBefore=Jan 1)
			},
			ariWindowStart:   60 * 24 * time.Hour,
			ariWindowEnd:     65 * 24 * time.Hour,
			scheduledOffset:  62 * 24 * time.Hour,                             // Day 62
			userWindowOffset: 30*24*time.Hour + 12*time.Hour + 30*time.Minute, // Day 30 12:30 (inside window)
		},
		"6-day short-lived cert: user window on Friday Day 1, ARI window at Days 4-5, renewal scheduled at Day 4.5": {
			certLifetime: 6 * 24 * time.Hour,
			renewBefore:  5 * 24 * time.Hour, // day 1 (Jan 2 00:00)
			renewalWindow: cmapi.CertificateRenewalWindows{
				Timezone:       "UTC",
				WindowDuration: &metav1.Duration{Duration: 2 * time.Hour},
				Cron:           "0 10 * * 5", // Friday 10:00 (day 1 for notBefore=Jan 1 Thursday)
			},
			ariWindowStart:   4 * 24 * time.Hour,                           // day 4 (Jan 5)
			ariWindowEnd:     5 * 24 * time.Hour,                           // day 5 (Jan 6)
			scheduledOffset:  4*24*time.Hour + 12*time.Hour,                // Day 4.5 (Jan 5 12:00)
			userWindowOffset: 24*time.Hour + 10*time.Hour + 30*time.Minute, // Day 1 10:30 (inside window)
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			notAfter := notBefore.Add(tc.certLifetime)
			pk := testcrypto.MustCreatePEMPrivateKey(t)
			certPEM := testcrypto.MustCreateCertWithNotBeforeAfter(t, pk, &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{CommonName: "example.com"},
			}, notBefore, notAfter)

			ariStart := notBefore.Add(tc.ariWindowStart)
			ariEnd := notBefore.Add(tc.ariWindowEnd)
			scheduledTime := notBefore.Add(tc.scheduledOffset)

			crt := &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "example.com",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "test-issuer",
						Kind:  cmapi.IssuerKind,
						Group: "cert-manager.io",
					},
					RenewBefore: &metav1.Duration{Duration: tc.renewBefore},
					Renewal: &cmapi.CertificateRenewal{
						Policy:  cmapi.CertificateRenewalPolicyRenewBefore,
						Windows: []cmapi.CertificateRenewalWindows{tc.renewalWindow},
					},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: scheduledTime},
				},
			}

			secret := &corev1.Secret{
				Annotations: map[string]string{
					cmapi.IssuerNameAnnotationKey:  "test-issuer",
					cmapi.IssuerKindAnnotationKey:  cmapi.IssuerKind,
					cmapi.IssuerGroupAnnotationKey: "cert-manager.io",
				},
				Data: map[string][]byte{
					corev1.TLSCertKey:       certPEM,
					corev1.TLSPrivateKeyKey: pk,
				},
			}

			input := Input{
				Certificate: crt,
				Secret:      secret,
				ARIRenewalInfo: &acmeapi.RenewalInfoResponse{
					SuggestedWindow: acmeapi.RenewalInfoWindow{
						Start: ariStart,
						End:   ariEnd,
					},
				},
			}

			// Point 1: Before renewal window (Day 0.5)
			t.Run("early: no renewal", func(t *testing.T) {
				clock := fakeclock.NewFakeClock(notBefore.Add(12 * time.Hour))
				reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
				assert.False(t, violation)
				assert.Equal(t, "", reason)
				assert.Equal(t, "", message)

				chainReason, _, chainReissue := NewTriggerPolicyChain(clock).Evaluate(input)
				assert.False(t, chainReissue)
				assert.Equal(t, "", chainReason)
			})

			// Point 2: During user's configured renewal window: Trigger Controller defers to ARI and does NOT reissue!
			t.Run("during user renewal window: ignored by trigger controller because ARI window is in future", func(t *testing.T) {
				clock := fakeclock.NewFakeClock(notBefore.Add(tc.userWindowOffset))
				reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
				assert.False(t, violation)
				assert.Equal(t, "", reason)
				assert.Equal(t, "", message)

				chainReason, _, chainReissue := NewTriggerPolicyChain(clock).Evaluate(input)
				assert.False(t, chainReissue)
				assert.Equal(t, "", chainReason)
			})

			// Point 3: At ARI window start, but before scheduled renewal time: no renewal yet
			t.Run("at ARI window start before scheduled time: no renewal", func(t *testing.T) {
				clock := fakeclock.NewFakeClock(ariStart)
				reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
				assert.False(t, violation)
				assert.Equal(t, "", reason)
				assert.Equal(t, "", message)

				chainReason, _, chainReissue := NewTriggerPolicyChain(clock).Evaluate(input)
				assert.False(t, chainReissue)
				assert.Equal(t, "", chainReason)
			})

			// Point 4: At scheduled ARI renewal time: renewal triggers with reason Renewing (not WindowError)
			t.Run("at scheduled ARI renewal time: triggers renewal with reason Renewing", func(t *testing.T) {
				clock := fakeclock.NewFakeClock(scheduledTime)
				reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
				assert.True(t, violation)
				assert.Equal(t, Renewing, reason)
				assert.Contains(t, message, "Renewing certificate as renewal was scheduled at")

				chainReason, chainMessage, chainReissue := NewTriggerPolicyChain(clock).Evaluate(input)
				assert.True(t, chainReissue)
				assert.Equal(t, Renewing, chainReason)
				assert.Contains(t, chainMessage, "Renewing certificate as renewal was scheduled at")
			})
		})
	}
}

// Test_CurrentCertificateNearingExpiry_ARIWithRenewalWindows asserts CurrentCertificateNearingExpiry
// baseline behaviour for issue #9639 when spec.renewal.windows is set.
// See https://github.com/cert-manager/cert-manager/issues/9639
func Test_CurrentCertificateNearingExpiry_ARIWithRenewalWindows(t *testing.T) {
	notBefore := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	pk := testcrypto.MustCreatePEMPrivateKey(t)
	certPEM := testcrypto.MustCreateCertWithNotBeforeAfter(t, pk, &cmapi.Certificate{
		Spec: cmapi.CertificateSpec{
			CommonName: "example.com",
		},
	}, notBefore, notBefore.Add(90*24*time.Hour))

	renewalWindow := cmapi.CertificateRenewalWindows{
		Timezone:       "UTC",
		WindowDuration: &metav1.Duration{Duration: 2 * time.Hour},
		Cron:           "0 12 31 1 *", // Jan 31 12:00 (Day 30)
	}

	makeInput := func(statusRenewalTime time.Time, ariStart, ariEnd time.Time) Input {
		return Input{
			Certificate: &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					RenewBefore: &metav1.Duration{Duration: 70 * 24 * time.Hour},
					Renewal: &cmapi.CertificateRenewal{
						Policy:  cmapi.CertificateRenewalPolicyRenewBefore,
						Windows: []cmapi.CertificateRenewalWindows{renewalWindow},
					},
				},
				Status: cmapi.CertificateStatus{
					RenewalTime: &metav1.Time{Time: statusRenewalTime},
				},
			},
			Secret: &corev1.Secret{
				Data: map[string][]byte{
					corev1.TLSCertKey: certPEM,
				},
			},
			ARIRenewalInfo: &acmeapi.RenewalInfoResponse{
				SuggestedWindow: acmeapi.RenewalInfoWindow{
					Start: ariStart,
					End:   ariEnd,
				},
			},
		}
	}

	t.Run("status.renewalTime outside suggested window: renews at window.Start", func(t *testing.T) {
		// status.renewalTime is in the user's renewal window (Day 30), outside ARI window (Days 60-65).
		userWindowTime := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
		ariStart := notBefore.Add(60 * 24 * time.Hour)
		ariEnd := notBefore.Add(65 * 24 * time.Hour)
		input := makeInput(userWindowTime, ariStart, ariEnd)

		t.Run("at status.renewalTime before window.Start: no renewal", func(t *testing.T) {
			clock := fakeclock.NewFakeClock(userWindowTime)
			reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
			assert.False(t, violation)
			assert.Equal(t, "", reason)
			assert.Equal(t, "", message)
		})

		t.Run("at window.Start: triggers renewal", func(t *testing.T) {
			clock := fakeclock.NewFakeClock(ariStart)
			reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
			assert.True(t, violation)
			assert.Equal(t, Renewing, reason)
			assert.Equal(t, "Renewing certificate as renewal was scheduled at "+ariStart.String(), message)
		})
	})

	t.Run("suggested window already ended: renews immediately", func(t *testing.T) {
		// ARI window (Days 10-15) has already ended at Day 20, before user's renewal window (Day 30).
		userWindowTime := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC)
		ariStart := notBefore.Add(10 * 24 * time.Hour)
		ariEnd := notBefore.Add(15 * 24 * time.Hour)
		input := makeInput(userWindowTime, ariStart, ariEnd)

		clock := fakeclock.NewFakeClock(notBefore.Add(20 * 24 * time.Hour))
		reason, message, violation := CurrentCertificateNearingExpiry(clock)(input)
		assert.True(t, violation)
		assert.Equal(t, Renewing, reason)
		assert.Equal(t, "Renewing certificate as renewal was scheduled at "+ariStart.String(), message)
	})
}

func Test_SecretIsTemporaryCertificate(t *testing.T) {
	pk := testcrypto.MustCreatePEMPrivateKey(t)
	crt := &cmapi.Certificate{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "a"},
		Spec: cmapi.CertificateSpec{
			CommonName: "x2.example",
			DNSNames:   []string{"x2.example"},
			SecretName: "s",
			IssuerRef:  cmmeta.IssuerReference{Name: "ca"},
		},
	}
	tmpCert, err := pki.GenerateLocallySignedTemporaryCertificate(crt, pk)
	if err != nil {
		t.Fatalf("failed to generate temporary certificate: %v", err)
	}

	// Real CA-signed certificate.
	caKey, err := pki.GenerateECPrivateKey(pki.ECCurve256)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}
	caTmpl, err := pki.CertificateTemplateFromCertificate(&cmapi.Certificate{
		Spec: cmapi.CertificateSpec{CommonName: "real-ca", IsCA: true},
	})
	if err != nil {
		t.Fatalf("failed to build CA template: %v", err)
	}
	_, caCert, err := pki.SignCertificate(caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("failed to sign CA cert: %v", err)
	}
	leafTmpl, err := pki.CertificateTemplateFromCertificate(crt)
	if err != nil {
		t.Fatalf("failed to build leaf template: %v", err)
	}
	signer, err := pki.DecodePrivateKeyBytes(pk)
	if err != nil {
		t.Fatalf("failed to decode private key: %v", err)
	}
	realCert, _, err := pki.SignCertificate(leafTmpl, caCert, signer.Public(), caKey)
	if err != nil {
		t.Fatalf("failed to sign real cert: %v", err)
	}

	// Self-signed certificate whose CommonName happens to be cert-manager.local.
	selfSignedLocalCert := testcrypto.MustCreateCert(t, pk, &cmapi.Certificate{
		Spec: cmapi.CertificateSpec{CommonName: "cert-manager.local"},
	})

	tests := map[string]struct {
		secret       *corev1.Secret
		expReason    string
		expMessage   string
		expViolation bool
	}{
		"nil Secret returns DoesNotExist without panicking": {
			secret:       nil,
			expReason:    DoesNotExist,
			expMessage:   "Issuing certificate as Secret does not exist",
			expViolation: true,
		},
		"missing tls.crt returns InvalidCertificate without panicking": {
			secret: &corev1.Secret{
				Data: map[string][]byte{corev1.TLSPrivateKeyKey: pk},
			},
			expReason:    InvalidCertificate,
			expMessage:   "Issuing certificate as Secret contains an invalid certificate: error decoding certificate PEM block: no valid certificates found",
			expViolation: true,
		},
		"malformed tls.crt returns InvalidCertificate without panicking": {
			secret: &corev1.Secret{
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pk,
					corev1.TLSCertKey:       []byte("not-a-cert"),
				},
			},
			expReason:    InvalidCertificate,
			expMessage:   "Issuing certificate as Secret contains an invalid certificate: error decoding certificate PEM block: no valid certificates found",
			expViolation: true,
		},
		"locally signed temporary certificate returns TemporaryCertificate violation": {
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "s", Namespace: "a",
					Annotations: map[string]string{cmapi.CertificateNameKey: "c"},
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pk,
					corev1.TLSCertKey:       tmpCert,
				},
			},
			expReason:    TemporaryCertificate,
			expMessage:   "Issuing certificate as Secret contains a temporary certificate",
			expViolation: true,
		},
		"real CA-signed certificate returns no violation": {
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name: "s", Namespace: "a",
					Annotations: map[string]string{
						cmapi.CertificateNameKey:      "c",
						cmapi.IssuerNameAnnotationKey: "ca",
					},
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pk,
					corev1.TLSCertKey:       realCert,
				},
			},
			expViolation: false,
		},
		"genuine self-signed certificate with CommonName cert-manager.local returns no violation": {
			secret: &corev1.Secret{
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pk,
					corev1.TLSCertKey:       selfSignedLocalCert,
				},
			},
			expViolation: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			reason, message, violation := SecretIsTemporaryCertificate(Input{
				Certificate: crt,
				Secret:      tc.secret,
			})
			assert.Equal(t, tc.expReason, reason)
			assert.Equal(t, tc.expMessage, message)
			assert.Equal(t, tc.expViolation, violation)
		})
	}
}

func Test_TemporaryCertificatePolicyChains(t *testing.T) {
	now := time.Now().UTC()
	fakeClock := fakeclock.NewFakeClock(now)
	pk := testcrypto.MustCreatePEMPrivateKey(t)

	crt := &cmapi.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "c",
			Namespace: "a",
			Annotations: map[string]string{
				cmapi.IssueTemporaryCertificateAnnotation: "true",
			},
		},
		Spec: cmapi.CertificateSpec{
			CommonName: "x2.example",
			DNSNames:   []string{"x2.example"},
			SecretName: "s",
			IssuerRef:  cmmeta.IssuerReference{Name: "ca", Kind: "Issuer"},
		},
	}
	tmpCert, err := pki.GenerateLocallySignedTemporaryCertificate(crt, pk)
	if err != nil {
		t.Fatalf("failed to generate temporary certificate: %v", err)
	}

	caKey, err := pki.GenerateECPrivateKey(pki.ECCurve256)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}
	caTmpl, err := pki.CertificateTemplateFromCertificate(&cmapi.Certificate{
		Spec: cmapi.CertificateSpec{CommonName: "real-ca", IsCA: true},
	})
	if err != nil {
		t.Fatalf("failed to build CA template: %v", err)
	}
	_, caCert, err := pki.SignCertificate(caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("failed to sign CA cert: %v", err)
	}
	leafTmpl, err := pki.CertificateTemplateFromCertificate(crt)
	if err != nil {
		t.Fatalf("failed to build leaf template: %v", err)
	}
	signer, err := pki.DecodePrivateKeyBytes(pk)
	if err != nil {
		t.Fatalf("failed to decode private key: %v", err)
	}
	realCert, _, err := pki.SignCertificate(leafTmpl, caCert, signer.Public(), caKey)
	if err != nil {
		t.Fatalf("failed to sign real cert: %v", err)
	}

	tmpSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "s", Namespace: "a",
			Annotations: map[string]string{cmapi.CertificateNameKey: "c"},
		},
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: pk,
			corev1.TLSCertKey:       tmpCert,
		},
	}
	realSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: "s", Namespace: "a",
			Annotations: map[string]string{
				cmapi.CertificateNameKey:      "c",
				cmapi.IssuerNameAnnotationKey: "ca",
			},
		},
		Data: map[string][]byte{
			corev1.TLSPrivateKeyKey: pk,
			corev1.TLSCertKey:       realCert,
		},
	}

	t.Run("NewReadinessPolicyChain rejects temporary certificate", func(t *testing.T) {
		reason, msg, violation := NewReadinessPolicyChain(fakeClock).Evaluate(Input{
			Certificate: crt,
			Secret:      tmpSecret,
		})
		assert.True(t, violation)
		assert.Equal(t, TemporaryCertificate, reason)
		assert.Equal(t, "Issuing certificate as Secret contains a temporary certificate", msg)
	})

	t.Run("NewTriggerPolicyChain triggers issuance for temporary certificate", func(t *testing.T) {
		reason, msg, violation := NewTriggerPolicyChain(fakeClock).Evaluate(Input{
			Certificate: crt,
			Secret:      tmpSecret,
		})
		assert.True(t, violation)
		assert.Equal(t, TemporaryCertificate, reason)
		assert.Equal(t, "Issuing certificate as Secret contains a temporary certificate", msg)
	})

	t.Run("NewTemporaryCertificatePolicyChain accepts temporary certificate to prevent overwrite loop", func(t *testing.T) {
		reason, msg, violation := NewTemporaryCertificatePolicyChain().Evaluate(Input{
			Certificate: crt,
			Secret:      tmpSecret,
		})
		assert.False(t, violation, "unexpected violation reason=%q msg=%q", reason, msg)
		assert.Empty(t, reason)
		assert.Empty(t, msg)
	})

	t.Run("NewReadinessPolicyChain accepts real CA-signed certificate", func(t *testing.T) {
		reason, msg, violation := NewReadinessPolicyChain(fakeClock).Evaluate(Input{
			Certificate: crt,
			Secret:      realSecret,
		})
		assert.False(t, violation, "unexpected violation reason=%q msg=%q", reason, msg)
		assert.Empty(t, reason)
		assert.Empty(t, msg)
	})

	t.Run("NewReadinessPolicyChain handles missing and malformed tls.crt via earlier checks", func(t *testing.T) {
		missingReason, _, missingViolation := NewReadinessPolicyChain(fakeClock).Evaluate(Input{
			Certificate: crt,
			Secret: &corev1.Secret{
				Data: map[string][]byte{corev1.TLSPrivateKeyKey: pk},
			},
		})
		assert.True(t, missingViolation)
		assert.Equal(t, MissingData, missingReason)

		malformedReason, _, malformedViolation := NewReadinessPolicyChain(fakeClock).Evaluate(Input{
			Certificate: crt,
			Secret: &corev1.Secret{
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pk,
					corev1.TLSCertKey:       []byte("garbage"),
				},
			},
		})
		assert.True(t, malformedViolation)
		assert.Equal(t, InvalidCertificate, malformedReason)
	})
}
