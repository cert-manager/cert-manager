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

package readiness

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"
	featuregatetesting "k8s.io/component-base/featuregate/testing"
	"k8s.io/utils/clock"
	fakeclock "k8s.io/utils/clock/testing"

	"github.com/cert-manager/cert-manager/internal/controller/certificates/policies"
	"github.com/cert-manager/cert-manager/internal/controller/feature"
	"github.com/cert-manager/cert-manager/internal/test/testutil"
	"github.com/cert-manager/cert-manager/pkg/acme/accounts"
	accountstest "github.com/cert-manager/cert-manager/pkg/acme/accounts/test"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	"github.com/cert-manager/cert-manager/pkg/scheduler"
	schedulertest "github.com/cert-manager/cert-manager/pkg/scheduler/test"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	testcrypto "github.com/cert-manager/cert-manager/test/unit/crypto"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

// policyEvaluatorBuilder returns a fake readyConditionFunc for ReadinessController.
func policyEvaluatorBuilder(c cmapi.CertificateCondition) policyEvaluatorFunc {
	return func(chain policies.Chain, input policies.Input) cmapi.CertificateCondition {
		return c
	}
}

// renewalTimeBuilder returns a fake renewalTimeFunc for ReadinessController.
func renewalTimeBuilder(rt *metav1.Time, err error) pki.RenewalTimeFunc {
	return func(notBefore, notAfter time.Time, renewBefore *metav1.Duration, renewBeforePercentage *int32, renewalSpec *cmapi.CertificateRenewal, opts ...pki.RenewalTimeOptions) (*metav1.Time, error) {
		return rt, err
	}
}

func TestProcessItem(t *testing.T) {
	// now time is the current UTC time at the start of the test
	now := time.Now().UTC()
	metaNow := metav1.NewTime(now)
	// private key to be used to generate X509 certificate
	privKey := testcrypto.MustCreatePEMPrivateKey(t)
	cert := &cmapi.Certificate{
		Namespace: "testns",
		Name:      "test",
		Spec: cmapi.CertificateSpec{
			SecretName: "test-secret",
			DNSNames:   []string{"example.com"},
		},
	}
	// base Secret to be used in tests
	secret := &corev1.Secret{
		Namespace: "testns",
		Name:      "test-secret",
	}
	tests := map[string]struct {
		// key that should be passed to ProcessItem.
		// if not set, the 'namespace/name' of the 'Certificate' field will be used.
		// if neither is set, the key will be "".
		key types.NamespacedName

		// cert to be loaded to fake clientset
		cert *cmapi.Certificate

		// whether we expect an update action against the Certificate
		certShouldUpdate bool

		// Certificate's Ready condition to be applied with the update
		condition cmapi.CertificateCondition

		// whether secret should be loaded into the fake clientset
		// if notAfter, notBefore and renewalTime are set, an X509 cert will also be built and
		// added as tls.crt value to the secret data
		secretShouldExist bool

		// notAfter will be used to build the X509 cert and
		// as the updated Certificate's status.notAfter
		notAfter *metav1.Time

		// notBefore will be used to build the X509 cert and
		// as the updated Certificate's status.notBefore
		notBefore *metav1.Time

		// renewalTime will be the updated Certificate's status.renewalTime
		renewalTime *metav1.Time

		// renewalTimeError will be the error that should be returned from the renewal function
		renewalTimeError error

		wantsErr bool

		// evaluatorCondition, when set, is what the fake policy evaluator
		// returns instead of condition. Lets a scenario assert that the
		// final condition differs from the policy chain's result.
		evaluatorCondition *cmapi.CertificateCondition
	}{
		"do nothing if an empty 'key' is used": {},
		"do nothing if an invalid 'key' is used": {
			key: types.NamespacedName{
				Namespace: "abc",
				Name:      "def/ghi",
			},
		},
		"do nothing if a key references a Certificate that does not exist": {
			key: types.NamespacedName{
				Namespace: "namespace",
				Name:      "name",
			},
		},
		"update status for a Certificate that is evaluated as Ready and whose spec.secretName secret contains a valid X509 cert": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			renewalTime:       func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour))),
		},
		"update status for a Certificate that is evaluated as not Ready and whose spec.secretName secret contains a valid X509 cert": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "some reason",
				Message:            "some message",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			renewalTime:       func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour))),
		},
		"update status for a Certificate whose spec.secretName secret does not exist": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "some reason",
				Message:            "some message",
				LastTransitionTime: &metaNow,
			},
			cert: gen.CertificateFrom(cert),

			certShouldUpdate: true,
		},
		"update status for a Certificate whose spec.secretName secret does not contain a TLS certificate": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "some reason",
				Message:            "some message",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
		},
		"update status for a Certificate that currently has Ready condition false, but policy evaluates to True": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaNow,
			},
			cert: gen.CertificateFrom(cert, gen.SetCertificateStatusCondition(
				cmapi.CertificateCondition{
					Type:    cmapi.CertificateConditionReady,
					Status:  cmmeta.ConditionFalse,
					Reason:  "some reason",
					Message: "some message",
				})),
			certShouldUpdate:  true,
			secretShouldExist: true,
		},
		"update status for a Certificate that already has some other condition": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "some reason",
				Message:            "some message",
				LastTransitionTime: &metaNow,
			},
			cert: gen.CertificateFrom(cert, gen.SetCertificateStatusCondition(
				cmapi.CertificateCondition{
					Type:    cmapi.CertificateConditionIssuing,
					Status:  cmmeta.ConditionTrue,
					Reason:  "some reason",
					Message: "some message",
				})),
			certShouldUpdate: true,
		},
		"update status for a Certificate that has Ready condition set to true, but policy evaluator fails": {
			certShouldUpdate: true,
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "some reason",
				Message:            "some message",
				LastTransitionTime: &metaNow,
			},
			cert: gen.CertificateFrom(cert, gen.SetCertificateStatusCondition(
				cmapi.CertificateCondition{
					Type:    cmapi.CertificateConditionReady,
					Status:  cmmeta.ConditionTrue,
					Reason:  ReadyReason,
					Message: "ready message",
				})),
		},
		"update status for a Certificate that has a Ready condition and the policy evaluates to True - should remain True": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaNow,
			},
			cert: gen.CertificateFrom(cert, gen.SetCertificateStatusCondition(
				cmapi.CertificateCondition{
					Type:               cmapi.CertificateConditionReady,
					Status:             cmmeta.ConditionTrue,
					Reason:             ReadyReason,
					Message:            "ready message",
					LastTransitionTime: &metaNow,
				})),
			secretShouldExist: true,
			certShouldUpdate:  false,
		},
		"update status as not ready (Ready=False) with the fallback renewal time on a window error": {
			// The policy chain finds no violation; the window error alone
			// flips Ready to False.
			evaluatorCondition: &cmapi.CertificateCondition{
				Type:    cmapi.CertificateConditionReady,
				Status:  cmmeta.ConditionTrue,
				Reason:  ReadyReason,
				Message: "ready message",
			},
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             policies.WindowError,
				Message:            "Could not calculate renewal time: cannot find a time with the given windows",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			// RenewalTime returns a usable fallback time alongside a window
			// error; the controller must record it in Status.RenewalTime while
			// still setting Ready=False with WindowError.
			renewalTime:      func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour))),
			renewalTimeError: fmt.Errorf("cannot find a time with the given windows"),
		},
		"keep the policy chain's not-ready reason when the renewal config is also invalid": {
			// The chain's violation is more actionable than the window
			// error, so the WindowError override must not replace it. The
			// window error is still surfaced as a Warning event and the
			// fallback renewal time is still recorded.
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionFalse,
				Reason:             "SecretMismatch",
				Message:            "Existing issued Secret does not match requested certificate",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			renewalTime:       func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour))),
			renewalTimeError:  fmt.Errorf("cannot find a time with the given windows"),
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			// Create and initialise a new unit test builder.
			builder := &testpkg.Builder{
				T: t,
				// Fix the clock to be able to set lastTransitionTime on Certificate's Ready condition.
				Clock: fakeclock.NewFakeClock(now),
			}
			if test.cert != nil {
				// Ensures cert is loaded into the builder's fake clientset.
				builder.CertManagerObjects = append(builder.CertManagerObjects, test.cert)
			}

			if test.secretShouldExist {
				mods := make([]gen.SecretModifier, 0)
				// If the test scenario needs a secret with a valid X509 cert.
				if test.notBefore != nil && test.notAfter != nil {
					x509Bytes := testcrypto.MustCreateCertWithNotBeforeAfter(t, privKey, cert, test.notBefore.Time, test.notAfter.Time)
					mods = append(mods,
						gen.SetSecretData(map[string][]byte{
							"tls.crt": x509Bytes,
						}))
				}
				// Ensure secret is loaded into the builder's fake clientset.
				builder.KubeObjects = append(builder.KubeObjects,
					gen.SecretFrom(secret, mods...))
			}

			builder.Init()

			// Register informers used by the controller using the registration wrapper.
			w := &controllerWrapper{}
			_, _, err := w.Register(builder.Context)
			if err != nil {
				t.Fatal(err)
			}

			// Override controller's readyCondition func with a fake that returns test.condition,
			// or test.evaluatorCondition when the scenario needs them to differ.
			evaluatorCondition := test.condition
			if test.evaluatorCondition != nil {
				evaluatorCondition = *test.evaluatorCondition
			}
			w.controller.policyEvaluator = policyEvaluatorBuilder(evaluatorCondition)

			// Override controller's renewalTime func with a fake that returns test.renewalTime.
			w.controller.renewalTimeCalculator = renewalTimeBuilder(test.renewalTime, test.renewalTimeError)

			// Override controller's event recorder with a fake recorder to capture some events.
			w.controller.recorder = new(testpkg.FakeRecorder)

			// If Certificate's status should be updated,
			// build the expected Certificate and use it to set the expected update action on builder.
			if test.certShouldUpdate {
				c := gen.CertificateFrom(test.cert,
					gen.SetCertificateStatusCondition(test.condition))

				// gen package functions don't accept pointers - we need to test setting these values to nil in some scenarios.
				c.Status.NotAfter = test.notAfter
				c.Status.NotBefore = test.notBefore
				c.Status.RenewalTime = test.renewalTime

				builder.ExpectedActions = append(builder.ExpectedActions,
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
						cmapi.SchemeGroupVersion.WithResource("certificates"),
						"status",
						c.Namespace,
						c)))
			}

			// Start the informers and begin processing updates.
			builder.Start()
			defer builder.Stop()

			key := test.key
			if key == (types.NamespacedName{}) && cert != nil {
				key = types.NamespacedName{
					Name:      cert.Name,
					Namespace: cert.Namespace,
				}
			}

			// Call ProcessItem
			err = w.controller.ProcessItem(t.Context(), key)
			if test.wantsErr != (err != nil) {
				t.Errorf("expected error: %v, got : %v", test.wantsErr, err)
			}

			if err := builder.AllActionsExecuted(); err != nil {
				builder.T.Error(err)
			}
		})
	}
}

// Test the evaluation of the ordered policy chain as a whole.
func TestNewReadinessPolicyChain(t *testing.T) {
	clock := &fakeclock.FakeClock{}
	privKey := testcrypto.MustCreatePEMPrivateKey(t)
	tests := map[string]struct {
		// policy inputs
		cert   *cmapi.Certificate
		cr     *cmapi.CertificateRequest
		secret *corev1.Secret

		// expected outputs
		reason, message string
		violationFound  bool
	}{
		"Certificate not Ready if Secret is missing": {
			cert:           gen.Certificate("test", gen.SetCertificateSecretName("something")),
			reason:         policies.DoesNotExist,
			message:        "Issuing certificate as Secret does not exist",
			violationFound: true,
		},
		"Certificate not Ready as Secret does not contain any data": {
			cert:           gen.Certificate("test", gen.SetCertificateSecretName("something")),
			secret:         gen.Secret("something"),
			reason:         policies.MissingData,
			message:        "Issuing certificate as Secret does not contain any data",
			violationFound: true,
		},
		"Certificate not Ready as Secret is missing private key": {
			cert:           gen.Certificate("test", gen.SetCertificateSecretName("something")),
			secret:         gen.Secret("something", gen.SetSecretData(map[string][]byte{corev1.TLSCertKey: []byte("test")})),
			reason:         policies.MissingData,
			message:        "Issuing certificate as Secret does not contain a private key",
			violationFound: true,
		},
		"Certificate not Ready as Secret is missing certificate": {
			cert:           gen.Certificate("test", gen.SetCertificateSecretName("something")),
			secret:         gen.Secret("something", gen.SetSecretData(map[string][]byte{corev1.TLSPrivateKeyKey: []byte("test")})),
			reason:         policies.MissingData,
			message:        "Issuing certificate as Secret does not contain a certificate",
			violationFound: true,
		},
		"Certificate not Ready as Secret contains corrupt private key and certificate data": {
			cert: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: gen.Secret("something", gen.SetSecretData(
				map[string][]byte{
					corev1.TLSPrivateKeyKey: []byte("test"),
					corev1.TLSCertKey:       []byte("test"),
				})),
			reason:         policies.InvalidKeyPair,
			message:        "Issuing certificate as Secret contains invalid private key data: error decoding private key PEM block: no PEM data was found in given input",
			violationFound: true,
		},
		"Certificate not Ready as Secret contains corrupt certificate data": {
			cert: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: gen.Secret("something", gen.SetSecretData(
				map[string][]byte{
					corev1.TLSPrivateKeyKey: privKey,
					corev1.TLSCertKey:       []byte("test"),
				})),
			reason:         policies.InvalidCertificate,
			message:        "Issuing certificate as Secret contains an invalid certificate: error decoding certificate PEM block: no valid certificates found",
			violationFound: true,
		},
		"Certificate not Ready as Secret contains a non-matching key-pair": {
			cert: &cmapi.Certificate{Spec: cmapi.CertificateSpec{SecretName: "something"}},
			secret: gen.Secret("something", gen.SetSecretData(
				map[string][]byte{
					corev1.TLSPrivateKeyKey: privKey,
					// generate a different private key
					corev1.TLSCertKey: testcrypto.MustCreateCert(t, testcrypto.MustCreatePEMPrivateKey(t),
						gen.Certificate("something else", gen.SetCertificateCommonName("example.com"))),
				})),
			reason:         policies.InvalidKeyPair,
			message:        "Issuing certificate as Secret contains a private key that does not match the certificate",
			violationFound: true,
		},
		"Certificate not Ready as Secret contains a temporary certificate": {
			cert: gen.Certificate("something",
				gen.SetCertificateSecretName("something"),
				gen.SetCertificateCommonName("example.com"),
				gen.SetCertificateIssuer(cmmeta.IssuerReference{Name: "testissuer"})),
			secret: gen.Secret("something",
				gen.SetSecretAnnotations(map[string]string{
					cmapi.CertificateNameKey: "something",
				}),
				gen.SetSecretData(map[string][]byte{
					corev1.TLSPrivateKeyKey: privKey,
					corev1.TLSCertKey: func() []byte {
						b, err := pki.GenerateLocallySignedTemporaryCertificate(
							gen.Certificate("something", gen.SetCertificateCommonName("example.com")),
							privKey,
						)
						if err != nil {
							t.Fatal(err)
						}
						return b
					}(),
				})),
			reason:         policies.TemporaryCertificate,
			message:        "Issuing certificate as Secret contains a temporary certificate",
			violationFound: true,
		},
		"Certificate not Ready when CertificateRequest does not match certificate spec": {
			cert: gen.Certificate("something",
				gen.SetCertificateCommonName("new.example.com"),
				gen.SetCertificateIssuer(
					cmmeta.IssuerReference{Name: "testissuer", Kind: "IssuerKind", Group: "group.example.com"})),
			secret: gen.Secret("something",
				gen.SetSecretAnnotations(
					map[string]string{
						cmapi.IssuerNameAnnotationKey:  "testissuer",
						cmapi.IssuerKindAnnotationKey:  "IssuerKind",
						cmapi.IssuerGroupAnnotationKey: "group.example.com",
					},
				),
				gen.SetSecretData(
					map[string][]byte{
						corev1.TLSPrivateKeyKey: privKey,
						corev1.TLSCertKey: testcrypto.MustCreateCert(t, privKey,
							gen.Certificate("something else", gen.SetCertificateCommonName("old.example.com"))),
					},
				),
			),
			cr: gen.CertificateRequest("something",
				gen.SetCertificateRequestIssuer(
					cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
				),
				gen.SetCertificateRequestCSR(
					testcrypto.MustGenerateCSRImpl(t, privKey,
						gen.Certificate("somethingelse",
							gen.SetCertificateCommonName("old.example.com"))))),
			reason:         policies.RequestChanged,
			message:        "Fields on existing CertificateRequest resource not up to date: [spec.commonName]",
			violationFound: true,
		},
		"Certificate is not Ready when it has expired": {
			cert: gen.Certificate("something",
				gen.SetCertificateCommonName("new.example.com"),
				gen.SetCertificateIssuer(cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				})),
			secret: gen.Secret("something",
				gen.SetSecretAnnotations(map[string]string{
					cmapi.IssuerNameAnnotationKey:  "testissuer",
					cmapi.IssuerKindAnnotationKey:  "IssuerKind",
					cmapi.IssuerGroupAnnotationKey: "group.example.com",
				}),
				gen.SetSecretData(
					map[string][]byte{
						corev1.TLSPrivateKeyKey: privKey,
						corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, privKey,
							gen.Certificate("something", gen.SetCertificateCommonName("new.example.com")),
							clock.Now().Add(-3*time.Hour), clock.Now().Add(-1*time.Hour),
						),
					},
				)),
			cr: gen.CertificateRequest("something",
				gen.SetCertificateRequestIssuer(cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				}),
				gen.SetCertificateRequestCSR(testcrypto.MustGenerateCSRImpl(t, privKey,
					gen.Certificate("something",
						gen.SetCertificateCommonName("new.example.com")))),
			),
			reason:         policies.Expired,
			message:        "Certificate expired on Sun, 31 Dec 0000 23:00:00 UTC",
			violationFound: true,
		},
		"Certificate is Ready, no policy violations found": {
			cert: gen.Certificate("something",
				gen.SetCertificateCommonName("new.example.com"),
				gen.SetCertificateIssuer(cmmeta.IssuerReference{
					Name:  "testissuer",
					Kind:  "IssuerKind",
					Group: "group.example.com",
				})),
			secret: gen.Secret("something",
				gen.SetSecretAnnotations(
					map[string]string{
						cmapi.IssuerNameAnnotationKey:  "testissuer",
						cmapi.IssuerKindAnnotationKey:  "IssuerKind",
						cmapi.IssuerGroupAnnotationKey: "group.example.com",
					}),
				gen.SetSecretData(
					map[string][]byte{
						corev1.TLSPrivateKeyKey: privKey,
						corev1.TLSCertKey: testcrypto.MustCreateCertWithNotBeforeAfter(t, privKey,
							&cmapi.Certificate{Spec: cmapi.CertificateSpec{CommonName: "new.example.com"}},
							clock.Now(), clock.Now().Add(time.Hour*3),
						),
					},
				)),
			cr: gen.CertificateRequest("something",
				gen.SetCertificateRequestIssuer(
					cmmeta.IssuerReference{
						Name:  "testissuer",
						Kind:  "IssuerKind",
						Group: "group.example.com",
					},
				),
				gen.SetCertificateRequestCSR(testcrypto.MustGenerateCSRImpl(t, privKey,
					gen.Certificate("something",
						gen.SetCertificateCommonName("new.example.com")))),
			),
			reason:  "",
			message: "",
		},
	}
	policyChain := policies.NewReadinessPolicyChain(clock)
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			reason, message, violationFound := policyChain.Evaluate(policies.Input{
				Certificate:            test.cert,
				CurrentRevisionRequest: test.cr,
				Secret:                 test.secret,
			})
			if test.reason != reason {
				t.Errorf("unexpected 'reason' exp=%s, got=%s", test.reason, reason)
			}
			if test.message != message {
				t.Errorf("unexpected 'message' exp=%s, got=%s", test.message, message)
			}
			if test.violationFound != violationFound {
				t.Errorf("unexpected 'violationFound' exp=%v, got=%v", test.violationFound, violationFound)
			}
		})
	}
}

func TestReadinessForARI(t *testing.T) {
	now := time.Now().UTC()
	metaNow := metav1.NewTime(now)
	cert := &cmapi.Certificate{
		Namespace: "testns",
		Name:      "test",
		Spec: cmapi.CertificateSpec{
			SecretName: "test-secret",
			DNSNames:   []string{"example.com"},
			IssuerRef: cmmeta.IssuerReference{
				Name:  "test-issuer",
				Kind:  cmapi.IssuerKind,
				Group: "cert-manager.io",
			},
		},
	}

	// base Secret to be used in tests
	secret := &corev1.Secret{
		Namespace: "testns",
		Name:      "test-secret",
	}

	tests := map[string]struct {
		// key that should be passed to ProcessItem.
		// if not set, the 'namespace/name' of the 'Certificate' field will be used.
		// if neither is set, the key will be "".
		key types.NamespacedName

		// cert to be loaded to fake clientset
		cert *cmapi.Certificate

		// whether we expect an update action against the Certificate
		certShouldUpdate bool

		// Certificate's Ready condition to be applied with the update
		condition cmapi.CertificateCondition

		// whether secret should be loaded into the fake clientset
		// if notAfter, notBefore and renewalTime are set, an X509 cert will also be built and
		// added as tls.crt value to the secret data
		secretShouldExist bool

		// notAfter will be used to build the X509 cert and
		// as the updated Certificate's status.notAfter
		notAfter *metav1.Time

		// notBefore will be used to build the X509 cert and
		// as the updated Certificate's status.notBefore
		notBefore *metav1.Time

		// renewalTime will be the updated Certificate's status.renewalTime
		renewalTime *metav1.Time

		// renewalTimeError will be the error that should be returned from the renewal function
		renewalTimeError error

		wantsErr bool

		acmeClient acmecl.Interface

		issuer *cmapi.Issuer
	}{
		"update status for a Certificate that is evaluated as Ready with ARI and whose spec.secretName secret contains a valid X509 cert": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			acmeClient: &acmecl.FakeACME{
				FakeGetRenewalInfo: func(ctx context.Context, cert *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
					return &acmeapi.RenewalInfoResponse{
						SuggestedWindow: acmeapi.RenewalInfoWindow{
							Start: now.Add(24 * time.Hour),
							End:   now.Add(48 * time.Hour),
						},
						ExplanationURL: "example.com/explanation",
					}, nil
				},
			},
			issuer: gen.Issuer("test-issuer",
				gen.SetIssuerNamespace("testns"),
				gen.SetIssuerACME(cmacme.ACMEIssuer{
					RenewalInformationSource: cmacme.ACMERenewalInformationSourceARI,
				}),
			),
		},
		"skip ARI if issuer has it disabled": {
			condition: cmapi.CertificateCondition{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaNow,
			},
			cert:              gen.CertificateFrom(cert),
			certShouldUpdate:  true,
			secretShouldExist: true,
			notAfter:          func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour * 2).Truncate(time.Second))),
			notBefore:         func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Truncate(time.Second))),
			renewalTime:       func(m metav1.Time) *metav1.Time { return &m }(metav1.NewTime(now.Add(time.Hour))),
			acmeClient: &acmecl.FakeACME{
				FakeGetRenewalInfo: func(ctx context.Context, cert *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
					return &acmeapi.RenewalInfoResponse{
						SuggestedWindow: acmeapi.RenewalInfoWindow{
							Start: now.Add(24 * time.Hour),
							End:   now.Add(48 * time.Hour),
						},
						ExplanationURL: "example.com/explanation",
					}, nil
				},
			},
			issuer: gen.Issuer("test-issuer",
				gen.SetIssuerNamespace("testns"),
				gen.SetIssuerACME(cmacme.ACMEIssuer{
					RenewalInformationSource: cmacme.ACMERenewalInformationSourceNone,
				}),
			),
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			// Enable the ACMEUseARI feature gate so the readiness
			// controller exercises the ARI code path under test.
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.ACMEUseARI, true)

			builder := &testpkg.Builder{
				T: t,
				// Fix the clock to be able to set lastTransitionTime on Certificate's Ready condition.
				Clock: fakeclock.NewFakeClock(now),
			}
			if test.cert != nil {
				// Ensures cert is loaded into the builder's fake clientset.
				builder.CertManagerObjects = append(builder.CertManagerObjects, test.cert)
			}
			builder.CertManagerObjects = append(builder.CertManagerObjects, test.issuer)

			var leafCertID string
			if test.secretShouldExist {
				mods := make([]gen.SecretModifier, 0)
				// If the test scenario needs a secret with a valid X509 cert.
				if test.notBefore != nil && test.notAfter != nil {
					// The leaf must carry an AKI: without one no ARI CertID
					// can be computed and the controller clears the ACME
					// status entirely instead of fetching renewal info.
					leaf, certID := mustLeafWithAKI(t, test.notBefore.Time, test.notAfter.Time, 41)
					leafCertID = certID
					x509Bytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
					mods = append(mods,
						gen.SetSecretData(map[string][]byte{
							"tls.crt": x509Bytes,
						}))
				}
				// Ensure secret is loaded into the builder's fake clientset.
				builder.KubeObjects = append(builder.KubeObjects,
					gen.SecretFrom(secret, mods...))
			}

			builder.Init()

			// Register informers used by the controller using the registration wrapper.
			w := &controllerWrapper{}
			_, _, err := w.Register(builder.Context)
			if err != nil {
				t.Fatal(err)
			}

			// Override controller's readyCondition func with a fake that returns test.condition.
			w.controller.policyEvaluator = policyEvaluatorBuilder(test.condition)

			// Override controller's event recorder with a fake recorder to capture some events.
			w.controller.recorder = new(testpkg.FakeRecorder)

			w.controller.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(uid string) (acmecl.Interface, error) {
					return test.acmeClient, nil
				},
			}

			var expectedRenewalTime *metav1.Time
			var ariInfo *acmeapi.RenewalInfoResponse
			if test.renewalTime != nil {
				expectedRenewalTime = test.renewalTime
			} else {
				ariInfo, _ = test.acmeClient.GetRenewalInfo(t.Context(), nil)
				// Pre-compute renewal time once. pki.RenewalTime selects a random
				// instant within the ARI SuggestedWindow, so we must compute the
				// expected value here and have the override return the same
				// deterministic value when invoked by the controller.
				expectedRenewalTime, err := pki.RenewalTime(test.notBefore.Time, test.notAfter.Time, nil, nil, nil, pki.WithARIInfo(ariInfo))
				if err != nil {
					t.Fatal(err)
				}

				if expectedRenewalTime.Time.Before(ariInfo.SuggestedWindow.Start) || expectedRenewalTime.After(ariInfo.SuggestedWindow.End) {
					t.Fatalf("expected renewal time %v to be within the ARI suggested window (%v - %v)", expectedRenewalTime, ariInfo.SuggestedWindow.Start, ariInfo.SuggestedWindow.End)
				}
			}

			w.controller.renewalTimeCalculator = func(t1, t2 time.Time, d *metav1.Duration, i *int32, cr *cmapi.CertificateRenewal, rto ...pki.RenewalTimeOptions) (*metav1.Time, error) {
				return expectedRenewalTime, nil
			}

			if test.certShouldUpdate {
				c := gen.CertificateFrom(test.cert,
					gen.SetCertificateStatusCondition(test.condition))

				// gen package functions don't accept pointers - we need to test setting these values to nil in some scenarios.
				c.Status.NotAfter = test.notAfter
				c.Status.NotBefore = test.notBefore
				c.Status.RenewalTime = expectedRenewalTime

				if ariInfo != nil {
					// Expected ACME ARI status populated by the controller
					// when ACMEUseARI is enabled. LastChecked is set to the
					// fake clock's "now" by the controller. NextCheck is
					// computed with random jitter so it is ignored in the
					// match below.
					c.Status.ACME = &cmapi.CertificateACMEStatus{
						ARI: &cmapi.CertificateACMEARIStatus{
							CertID:         leafCertID,
							ExplanationURL: ariInfo.ExplanationURL,
							SuggestedWindow: &cmapi.ACMERenewalWindow{
								Start: &metav1.Time{Time: ariInfo.SuggestedWindow.Start},
								End:   &metav1.Time{Time: ariInfo.SuggestedWindow.End},
							},
							LastChecked: &metaNow,
						},
					}
				}

				builder.ExpectedActions = append(builder.ExpectedActions,
					testpkg.NewCustomMatch(
						coretesting.NewUpdateSubresourceAction(
							cmapi.SchemeGroupVersion.WithResource("certificates"),
							"status",
							c.Namespace,
							c),
						func(expected, actual coretesting.Action) error {
							return testutil.Diff(expected, actual,
								cmp.FilterPath(func(p cmp.Path) bool {
									return p.Last().String() == ".ManagedFields"
								}, cmp.Ignore()),
								// NextCheck includes random jitter so cannot be deterministic.
								cmpopts.IgnoreFields(cmapi.CertificateACMEARIStatus{}, "NextCheck"),
							)
						},
					))
			}

			// Start the informers and begin processing updates.
			builder.Start()
			defer builder.Stop()

			key := test.key
			if key == (types.NamespacedName{}) && cert != nil {
				key = types.NamespacedName{
					Name:      cert.Name,
					Namespace: cert.Namespace,
				}
			}

			// Call ProcessItem
			err = w.controller.ProcessItem(t.Context(), key)
			if test.wantsErr != (err != nil) {
				t.Errorf("expected error: %v, got : %v", test.wantsErr, err)
			}

			if err := builder.AllActionsExecuted(); err != nil {
				builder.T.Error(err)
			}
		})
	}
}

// mustLeafWithAKI returns a leaf certificate signed by a throwaway CA, together
// with its ARI CertID.
func mustLeafWithAKI(t *testing.T, notBefore, notAfter time.Time, serial int64) (*x509.Certificate, string) {
	t.Helper()

	caPK, err := pki.GenerateECPrivateKey(256)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		BasicConstraintsValid: true,
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             notBefore.Add(-time.Hour),
		NotAfter:              notAfter.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		PublicKey:             caPK.Public(),
		IsCA:                  true,
	}
	_, caCert, err := pki.SignCertificate(caTmpl, caTmpl, caPK.Public(), caPK)
	if err != nil {
		t.Fatal(err)
	}

	leafPK, err := pki.GenerateECPrivateKey(256)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		PublicKey:    leafPK.Public(),
	}
	_, leaf, err := pki.SignCertificate(leafTmpl, caCert, leafPK.Public(), caPK)
	if err != nil {
		t.Fatal(err)
	}

	certID, err := acmeapi.CertificateARIID(leaf)
	if err != nil {
		t.Fatalf("test fixture leaf has no usable ARI CertID: %v", err)
	}
	return leaf, certID
}

// mustLeafWithoutAKI returns a self-signed, non-CA leaf. acmeapi.CertificateARIID
// cannot derive a CertID for it.
func mustLeafWithoutAKI(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()

	pk, err := pki.GenerateECPrivateKey(256)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		PublicKey:    pk.Public(),
	}
	_, leaf, err := pki.SignCertificate(tmpl, tmpl, pk.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acmeapi.CertificateARIID(leaf); err == nil {
		t.Fatal("expected fixture leaf to have no usable ARI CertID")
	}
	return leaf
}

// TestUseARIForRenewalStaleness covers the decision of whether the ARI block in
// status still describes the certificate currently held in the Secret.
//
// See https://github.com/cert-manager/cert-manager/issues/8993.
func TestUseARIForRenewalStaleness(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// ACME CAs backdate NotBefore (Let's Encrypt by an hour). Every fixture
	// here does the same, because backdating is what defeats a staleness check
	// based on comparing timestamps against NotBefore.
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(89 * 24 * time.Hour)

	currentLeaf, currentCertID := mustLeafWithAKI(t, notBefore, notAfter, 2)
	_, previousCertID := mustLeafWithAKI(t, now.Add(-90*24*time.Hour), now.Add(time.Hour), 3)
	noAKILeaf := mustLeafWithoutAKI(t, notBefore, notAfter)

	// A window belonging to the *previous* certificate: it opened shortly
	// before the renewal that produced currentLeaf, so its start still falls
	// after currentLeaf's backdated NotBefore.
	staleWindow := &cmapi.ACMERenewalWindow{
		Start: &metav1.Time{Time: now.Add(-30 * time.Minute)},
		End:   &metav1.Time{Time: now.Add(-10 * time.Minute)},
	}
	if !staleWindow.Start.Time.After(notBefore) {
		t.Fatal("fixture error: stale window must start after the current cert's backdated NotBefore")
	}

	freshWindow := acmeapi.RenewalInfoWindow{
		Start: now.Add(24 * time.Hour),
		End:   now.Add(48 * time.Hour),
	}

	issuer := gen.Issuer("test-issuer",
		gen.SetIssuerNamespace("testns"),
		gen.SetIssuerACME(cmacme.ACMEIssuer{
			RenewalInformationSource: cmacme.ACMERenewalInformationSourceARI,
		}),
	)
	secret := gen.Secret("test-secret",
		gen.SetSecretNamespace("testns"),
		gen.SetSecretAnnotations(map[string]string{
			cmapi.IssuerNameAnnotationKey:  "test-issuer",
			cmapi.IssuerKindAnnotationKey:  cmapi.IssuerKind,
			cmapi.IssuerGroupAnnotationKey: "cert-manager.io",
		}),
	)

	tests := map[string]struct {
		leaf *x509.Certificate

		// ari is the pre-existing status.acme.ari block, if any.
		ari *cmapi.CertificateACMEARIStatus

		// fetchErr, when set, is returned by the fake GetRenewalInfo.
		fetchErr error

		// registryErr, when set, is returned instead of an ACME client, so no
		// request is made at all.
		registryErr error

		// runs controls how many times useARIForRenewal is invoked against the
		// same controller instance; the zero value means exactly once.
		runs              int
		wantFetches       int
		wantNoEvents      bool
		wantRequeueAfters []time.Duration
		check             func(t *testing.T, ari *cmapi.CertificateACMEARIStatus)
		allowNoARIStatus  bool
	}{
		"fetches when no ARI information has been recorded yet": {
			leaf:        currentLeaf,
			wantFetches: 1,
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari == nil {
					t.Fatal("expected an ARI status block to be populated")
				}
				if ari.CertID != currentCertID {
					t.Errorf("CertID = %q, want %q", ari.CertID, currentCertID)
				}
				if ari.SuggestedWindow == nil || !ari.SuggestedWindow.Start.Time.Equal(freshWindow.Start) {
					t.Errorf("SuggestedWindow = %v, want start %v", ari.SuggestedWindow, freshWindow.Start)
				}
			},
		},
		"does not refetch while the CertID matches and nextCheck is in the future": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:      currentCertID,
				NextCheck:   &metav1.Time{Time: now.Add(time.Hour)},
				LastChecked: &metav1.Time{Time: now.Add(-time.Minute)},
				SuggestedWindow: &cmapi.ACMERenewalWindow{
					Start: &metav1.Time{Time: freshWindow.Start},
					End:   &metav1.Time{Time: freshWindow.End},
				},
			},
			wantFetches:       0,
			wantRequeueAfters: []time.Duration{1 * time.Hour},
		},
		"refetches when the recorded CertID belongs to a previous certificate": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:          previousCertID,
				NextCheck:       &metav1.Time{Time: now.Add(time.Hour)},
				LastChecked:     &metav1.Time{Time: now.Add(-time.Minute)},
				SuggestedWindow: staleWindow,
			},
			wantFetches: 1,
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari.CertID != currentCertID {
					t.Errorf("CertID = %q, want it restamped to %q", ari.CertID, currentCertID)
				}
				if ari.SuggestedWindow == nil || !ari.SuggestedWindow.Start.Time.Equal(freshWindow.Start) {
					t.Errorf("SuggestedWindow = %v, want it replaced with start %v", ari.SuggestedWindow, freshWindow.Start)
				}
			},
		},
		"refetches once nextCheck has elapsed": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:      currentCertID,
				NextCheck:   &metav1.Time{Time: now.Add(-time.Minute)},
				LastChecked: &metav1.Time{Time: now.Add(-6 * time.Hour)},
				SuggestedWindow: &cmapi.ACMERenewalWindow{
					Start: &metav1.Time{Time: freshWindow.Start},
					End:   &metav1.Time{Time: freshWindow.End},
				},
			},
			wantFetches: 1,
		},
		// A failed fetch must not leave a window describing a superseded
		// certificate next to a freshly bumped lastChecked - that is the
		// inconsistency reported in the issue.
		"a failed fetch does not leave a window from a previous certificate": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:          previousCertID,
				NextCheck:       &metav1.Time{Time: now.Add(time.Hour)},
				LastChecked:     &metav1.Time{Time: now.Add(-time.Minute)},
				SuggestedWindow: staleWindow,
			},
			fetchErr:    errors.New("simulated ARI fetch failure"),
			wantFetches: 1,
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari.LastError == "" {
					t.Error("expected LastError to be recorded")
				}
				if ari.SuggestedWindow != nil {
					t.Errorf("SuggestedWindow = %v, want nil so status cannot contradict itself", ari.SuggestedWindow)
				}
			},
		},
		"the retry for a missing client backs off exponentially": {
			leaf:              currentLeaf,
			registryErr:       accounts.ErrNotFound,
			wantFetches:       0,
			wantNoEvents:      true,
			allowNoARIStatus:  true,
			runs:              2,
			wantRequeueAfters: []time.Duration{ariRegistryRetry, 2 * ariRegistryRetry},
		},
		"a client that is not registered yet records nothing": {
			leaf:              currentLeaf,
			registryErr:       accounts.ErrNotFound,
			wantFetches:       0,
			wantNoEvents:      true,
			wantRequeueAfters: []time.Duration{1 * time.Minute},
			allowNoARIStatus:  true,
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari != nil {
					t.Errorf("expected no status.acme.ari block to be created, got %v", ari)
				}
			},
		},
		"a client that is not registered yet leaves a recorded window in place": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:      currentCertID,
				NextCheck:   &metav1.Time{Time: now.Add(-time.Minute)},
				LastChecked: &metav1.Time{Time: now.Add(-6 * time.Hour)},
				SuggestedWindow: &cmapi.ACMERenewalWindow{
					Start: &metav1.Time{Time: freshWindow.Start},
					End:   &metav1.Time{Time: freshWindow.End},
				},
			},
			registryErr:       accounts.ErrNotFound,
			wantFetches:       0,
			wantNoEvents:      true,
			wantRequeueAfters: []time.Duration{1 * time.Minute},
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari.LastError != "" {
					t.Errorf("LastError = %q, want nothing recorded for a fetch that never happened", ari.LastError)
				}
				if ari.LastChecked == nil || !ari.LastChecked.Time.Equal(now.Add(-6*time.Hour)) {
					t.Errorf("LastChecked = %v, want the previous check time kept", ari.LastChecked)
				}
				if ari.NextCheck == nil || !ari.NextCheck.Time.Equal(now.Add(-time.Minute)) {
					t.Errorf("NextCheck = %v, want the previous poll time kept", ari.NextCheck)
				}
				if ari.SuggestedWindow == nil || !ari.SuggestedWindow.Start.Time.Equal(freshWindow.Start) {
					t.Errorf("SuggestedWindow = %v, want the recorded window kept", ari.SuggestedWindow)
				}
			},
		},
		"a client that is not registered yet drops a stale window from a previous certificate": {
			leaf: currentLeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:          previousCertID,
				NextCheck:       &metav1.Time{Time: now.Add(-time.Minute)},
				LastChecked:     &metav1.Time{Time: now.Add(-6 * time.Hour)},
				SuggestedWindow: staleWindow,
				ExplanationURL:  "https://example.com/why",
			},
			registryErr:       accounts.ErrNotFound,
			wantFetches:       0,
			wantNoEvents:      true,
			wantRequeueAfters: []time.Duration{1 * time.Minute},
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari.SuggestedWindow != nil {
					t.Errorf("SuggestedWindow = %v, want it dropped with the previous certificate", ari.SuggestedWindow)
				}
				if ari.ExplanationURL != "" {
					t.Errorf("ExplanationURL = %q, want it cleared with the previous certificate", ari.ExplanationURL)
				}
				if ari.CertID != previousCertID {
					t.Errorf("CertID = %q, want the previous ID kept until the next fetch", ari.CertID)
				}
				if ari.LastChecked == nil || !ari.LastChecked.Time.Equal(now.Add(-6*time.Hour)) {
					t.Errorf("LastChecked = %v, want the previous check time kept", ari.LastChecked)
				}
			},
		},
		"clears the ARI info when the certificate has no usable CertID": {
			leaf: noAKILeaf,
			ari: &cmapi.CertificateACMEARIStatus{
				CertID:          currentCertID,
				NextCheck:       &metav1.Time{Time: now.Add(time.Hour)},
				LastChecked:     &metav1.Time{Time: now.Add(-time.Minute)},
				SuggestedWindow: staleWindow,
				ExplanationURL:  "https://example.com/why",
			},
			wantFetches:      0,
			allowNoARIStatus: true,
			check: func(t *testing.T, ari *cmapi.CertificateACMEARIStatus) {
				if ari != nil {
					t.Errorf("expected status.acme.ari to be cleared, got %v", ari)
				}
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.ACMEUseARI, true)

			var fetches int
			acmeClient := &acmecl.FakeACME{
				FakeGetRenewalInfo: func(_ context.Context, _ *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
					fetches++
					if test.fetchErr != nil {
						return nil, test.fetchErr
					}
					return &acmeapi.RenewalInfoResponse{
						SuggestedWindow: freshWindow,
						ExplanationURL:  "https://example.com/explanation",
						RetryAfter:      6 * time.Hour,
					}, nil
				},
			}

			builder := &testpkg.Builder{
				T:     t,
				Clock: fakeclock.NewFakeClock(now),
			}
			builder.CertManagerObjects = append(builder.CertManagerObjects, issuer)
			builder.KubeObjects = append(builder.KubeObjects, secret)
			builder.Init()
			defer builder.Stop()

			// Register before Start so the informers it requests are synced.
			w := &controllerWrapper{}
			if _, _, err := w.Register(builder.Context); err != nil {
				t.Fatal(err)
			}
			recorder := new(testpkg.FakeRecorder)
			w.controller.recorder = recorder
			w.controller.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(string) (acmecl.Interface, error) {
					if test.registryErr != nil {
						return nil, test.registryErr
					}
					return acmeClient, nil
				},
			}
			var requeueAfters []time.Duration
			w.controller.scheduledWorkQueue = &schedulertest.FakeScheduler{
				AddFunc: func(_ types.NamespacedName, after time.Duration) {
					requeueAfters = append(requeueAfters, after)
				},
			}
			w.controller.renewalTimeCalculator = renewalTimeBuilder(&metav1.Time{Time: now.Add(24 * time.Hour)}, nil)

			builder.Start()

			crt := &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				Spec: cmapi.CertificateSpec{
					SecretName: "test-secret",
					DNSNames:   []string{"example.com"},
					IssuerRef: cmmeta.IssuerReference{
						Name:  "test-issuer",
						Kind:  cmapi.IssuerKind,
						Group: "cert-manager.io",
					},
				},
			}
			if test.ari != nil {
				crt.Status.ACME = &cmapi.CertificateACMEStatus{ARI: test.ari.DeepCopy()}
			}

			key := types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name}
			for range max(test.runs, 1) {
				w.controller.useARIForRenewal(t.Context(), crt, test.leaf, secret, key)
			}

			if fetches != test.wantFetches {
				t.Errorf("GetRenewalInfo called %d times, want %d", fetches, test.wantFetches)
			}

			if test.wantNoEvents && len(recorder.Events) != 0 {
				t.Errorf("unexpected events recorded: %v", recorder.Events)
			}

			// A nil wantRequeueAfters skips the check: requeues after a fetch
			// carry the poll jitter from computeNextCheck.
			if test.wantRequeueAfters != nil && !slices.Equal(requeueAfters, test.wantRequeueAfters) {
				t.Errorf("scheduled requeues were %v, want %v", requeueAfters, test.wantRequeueAfters)
			}

			if test.check != nil {
				var got *cmapi.CertificateACMEARIStatus
				if crt.Status.ACME != nil {
					got = crt.Status.ACME.ARI
				}
				if got == nil && !test.allowNoARIStatus {
					t.Fatal("expected status.acme.ari to be present")
				}
				test.check(t, got)
			}
		})
	}
}

// TestARIRenewalTimeFromStatus covers the decision of whether the renewal time
// already recorded in status was derived from the ARI window of the certificate
// currently held in the Secret, and can therefore be kept instead of being
// overwritten by the plain renewBefore calculation.
func TestARIRenewalTimeFromStatus(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(89 * 24 * time.Hour)

	currentLeaf, currentCertID := mustLeafWithAKI(t, notBefore, notAfter, 11)
	_, previousCertID := mustLeafWithAKI(t, now.Add(-90*24*time.Hour), now.Add(time.Hour), 12)
	noAKILeaf := mustLeafWithoutAKI(t, notBefore, notAfter)

	windowStart := &metav1.Time{Time: now.Add(24 * time.Hour)}
	windowEnd := &metav1.Time{Time: now.Add(48 * time.Hour)}
	window := &cmapi.ACMERenewalWindow{Start: windowStart, End: windowEnd}
	inWindow := &metav1.Time{Time: now.Add(36 * time.Hour)}

	crt := func(ari *cmapi.CertificateACMEARIStatus, renewalTime *metav1.Time) *cmapi.Certificate {
		c := &cmapi.Certificate{}
		if ari != nil {
			c.Status.ACME = &cmapi.CertificateACMEStatus{ARI: ari}
		}
		c.Status.RenewalTime = renewalTime
		return c
	}

	tests := map[string]struct {
		crt  *cmapi.Certificate
		leaf *x509.Certificate
		want *metav1.Time
	}{
		"returns the stored renewal time when it falls inside the window of the current certificate": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, inWindow),
			leaf: currentLeaf,
			want: inWindow,
		},
		"nil when no ACME status has been recorded": {
			crt:  crt(nil, inWindow),
			leaf: currentLeaf,
		},
		"nil when no window has been recorded": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID}, inWindow),
			leaf: currentLeaf,
		},
		"nil when the recorded window has no end": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: &cmapi.ACMERenewalWindow{Start: windowStart}}, inWindow),
			leaf: currentLeaf,
		},
		"nil when no CertID has been recorded": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{SuggestedWindow: window}, inWindow),
			leaf: currentLeaf,
		},
		"nil when the recorded CertID belongs to a previous certificate": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: previousCertID, SuggestedWindow: window}, inWindow),
			leaf: currentLeaf,
		},
		"nil when the current certificate has no usable CertID": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, inWindow),
			leaf: noAKILeaf,
		},
		"nil when no renewal time has been recorded": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, nil),
			leaf: currentLeaf,
		},
		"nil when the stored renewal time is before the window opens": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, &metav1.Time{Time: now.Add(12 * time.Hour)}),
			leaf: currentLeaf,
		},
		"nil when the stored renewal time is after the window closes": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, &metav1.Time{Time: now.Add(72 * time.Hour)}),
			leaf: currentLeaf,
		},
		"nil when the stored renewal time does not postdate the certificate": {
			crt:  crt(&cmapi.CertificateACMEARIStatus{CertID: currentCertID, SuggestedWindow: window}, &metav1.Time{Time: notBefore}),
			leaf: currentLeaf,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			got := ariRenewalTimeFromStatus(test.crt, test.leaf)
			if (got == nil) != (test.want == nil) || (got != nil && !got.Time.Equal(test.want.Time)) {
				t.Errorf("ariRenewalTimeFromStatus() = %v, want %v", got, test.want)
			}
		})
	}
}

// TestProcessItemARIRenewalTimePersistence verifies that once the readiness
// controller has written an ARI-derived renewal time to status, the reconciles
// between ARI fetches keep it instead of overwriting it with the plain
// renewBefore calculation (which would bounce status.renewalTime on the
// re-enqueue that follows every ARI fetch).
func TestProcessItemARIRenewalTimePersistence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	metaNow := metav1.NewTime(now)

	leaf, leafCertID := mustLeafWithAKI(t, now.Add(-time.Hour), now.Add(89*24*time.Hour), 21)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	window := &cmapi.ACMERenewalWindow{
		Start: &metav1.Time{Time: now.Add(24 * time.Hour)},
		End:   &metav1.Time{Time: now.Add(48 * time.Hour)},
	}
	// The jittered pick the controller made inside the window on the reconcile
	// that fetched ARI.
	ariPickedTime := metav1.NewTime(now.Add(36 * time.Hour))
	calculatorTime := metav1.NewTime(now.Add(30 * 24 * time.Hour))

	readyCondition := cmapi.CertificateCondition{
		Type:               cmapi.CertificateConditionReady,
		Status:             cmmeta.ConditionTrue,
		Reason:             ReadyReason,
		Message:            "ready message",
		LastTransitionTime: &metaNow,
	}

	newCert := func(renewalTime *metav1.Time) *cmapi.Certificate {
		return &cmapi.Certificate{
			Namespace: "testns",
			Name:      "test",
			Spec: cmapi.CertificateSpec{
				SecretName: "test-secret",
				DNSNames:   []string{"example.com"},
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  cmapi.IssuerKind,
					Group: "cert-manager.io",
				},
			},
			Status: cmapi.CertificateStatus{
				Conditions:  []cmapi.CertificateCondition{readyCondition},
				NotBefore:   &metav1.Time{Time: leaf.NotBefore},
				NotAfter:    &metav1.Time{Time: leaf.NotAfter},
				RenewalTime: renewalTime,
				ACME: &cmapi.CertificateACMEStatus{
					ARI: &cmapi.CertificateACMEARIStatus{
						CertID:          leafCertID,
						LastChecked:     &metav1.Time{Time: now.Add(-time.Hour)},
						NextCheck:       &metav1.Time{Time: now.Add(5 * time.Hour)},
						SuggestedWindow: window.DeepCopy(),
					},
				},
			},
		}
	}

	issuer := gen.Issuer("test-issuer",
		gen.SetIssuerNamespace("testns"),
		gen.SetIssuerACME(cmacme.ACMEIssuer{
			RenewalInformationSource: cmacme.ACMERenewalInformationSourceARI,
		}),
	)
	secret := gen.Secret("test-secret",
		gen.SetSecretNamespace("testns"),
		gen.SetSecretAnnotations(map[string]string{
			cmapi.IssuerNameAnnotationKey:  "test-issuer",
			cmapi.IssuerKindAnnotationKey:  cmapi.IssuerKind,
			cmapi.IssuerGroupAnnotationKey: "cert-manager.io",
		}),
		gen.SetSecretData(map[string][]byte{corev1.TLSCertKey: leafPEM}),
	)

	tests := map[string]struct {
		// renewalTime is status.renewalTime going into the reconcile.
		renewalTime *metav1.Time

		wantCalculatorCalls int

		// wantUpdatedRenewalTime, when set, is the renewal time expected in a
		// status update. When nil, no status update must happen at all.
		wantUpdatedRenewalTime *metav1.Time
	}{
		"keeps the ARI-derived renewal time between fetches without writing status": {
			renewalTime:         &ariPickedTime,
			wantCalculatorCalls: 0,
		},
		"recalculates when the stored renewal time falls outside the suggested window": {
			renewalTime:            &metav1.Time{Time: now.Add(72 * time.Hour)},
			wantCalculatorCalls:    1,
			wantUpdatedRenewalTime: &calculatorTime,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.ACMEUseARI, true)

			crt := newCert(test.renewalTime)

			builder := &testpkg.Builder{
				T:                  t,
				Clock:              fakeclock.NewFakeClock(now),
				CertManagerObjects: []runtime.Object{crt, issuer},
				KubeObjects:        []runtime.Object{secret},
			}
			builder.Init()
			defer builder.Stop()

			// Register before Start so the informers it requests are synced.
			w := &controllerWrapper{}
			if _, _, err := w.Register(builder.Context); err != nil {
				t.Fatal(err)
			}
			w.controller.policyEvaluator = policyEvaluatorBuilder(readyCondition)
			w.controller.recorder = new(testpkg.FakeRecorder)
			w.controller.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(string) (acmecl.Interface, error) {
					return &acmecl.FakeACME{
						FakeGetRenewalInfo: func(context.Context, *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
							t.Error("GetRenewalInfo called; nextCheck is in the future and the CertID matches, so no fetch is expected")
							return nil, errors.New("unexpected ARI fetch")
						},
					}, nil
				},
			}
			var calculatorCalls int
			w.controller.renewalTimeCalculator = func(notBefore, notAfter time.Time, renewBefore *metav1.Duration, renewBeforePercentage *int32, renewalSpec *cmapi.CertificateRenewal, opts ...pki.RenewalTimeOptions) (*metav1.Time, error) {
				calculatorCalls++
				return &calculatorTime, nil
			}

			if test.wantUpdatedRenewalTime != nil {
				expCrt := newCert(test.wantUpdatedRenewalTime)
				builder.ExpectedActions = append(builder.ExpectedActions,
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
						cmapi.SchemeGroupVersion.WithResource("certificates"),
						"status",
						expCrt.Namespace,
						expCrt,
					)),
				)
			}

			builder.Start()

			key := types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name}
			if err := w.controller.ProcessItem(t.Context(), key); err != nil {
				t.Fatalf("ProcessItem() error = %v", err)
			}

			if calculatorCalls != test.wantCalculatorCalls {
				t.Errorf("renewalTimeCalculator called %d times, want %d", calculatorCalls, test.wantCalculatorCalls)
			}
			// With no expected actions this also fails on any unexpected
			// status write - a reconcile between fetches must not touch the
			// Certificate at all.
			if err := builder.AllActionsExecuted(); err != nil {
				t.Error(err)
			}
		})
	}
}

// TestScheduleRecheckAtExpiry drives a real ScheduledWorkQueue and workqueue
// inside a synctest bubble, so the assertions are on when the re-check fires
// and when the Certificate is queued again.
func TestScheduleRecheckAtExpiry(t *testing.T) {
	key := types.NamespacedName{Namespace: "testns", Name: "test"}

	tests := map[string]struct {
		notAfter func(now time.Time) *metav1.Time
		// ready is whether the reconcile just published Ready=True.
		ready bool
		// wantRecheckAfter is the offset from now at which the expiry re-check
		// must fire. Zero means it must not fire during the test.
		wantRecheckAfter time.Duration
		// wantRequeue is whether the key must be handed back to the
		// controller's workqueue after a second. That is the case when the
		// expiry passed while the reconcile was running and left Ready=True
		// stale.
		wantRequeue bool
	}{
		"fires one second after a future expiry": {
			notAfter:         func(now time.Time) *metav1.Time { return &metav1.Time{Time: now.Add(time.Hour)} },
			ready:            true,
			wantRecheckAfter: time.Hour + time.Second,
		},
		"arms the re-check when not Ready": {
			notAfter:         func(now time.Time) *metav1.Time { return &metav1.Time{Time: now.Add(time.Hour)} },
			wantRecheckAfter: time.Hour + time.Second,
		},
		"requeues an expired certificate that is still Ready": {
			notAfter:    func(now time.Time) *metav1.Time { return &metav1.Time{Time: now.Add(-time.Hour)} },
			ready:       true,
			wantRequeue: true,
		},
		// Ready is already False, so expiry cannot make it more wrong.
		"does nothing for an expired certificate that is not Ready": {
			notAfter: func(now time.Time) *metav1.Time { return &metav1.Time{Time: now.Add(-time.Hour)} },
		},
		"does nothing when the expiry is unknown": {
			notAfter: func(time.Time) *metav1.Time { return nil },
			ready:    true,
		},
		// time.Time.Sub saturates at math.MaxInt64 for a NotAfter this far
		// away. If the buffer were added after Sub, the result would wrap
		// negative and look like an expired certificate.
		"does not mistake an expiry centuries away for an expired one": {
			notAfter: func(time.Time) *metav1.Time {
				return &metav1.Time{Time: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)}
			},
			ready: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()

				// The timer goroutine writes and the test goroutine reads, and
				// synctest.Wait does not order the two for the race detector.
				var mu sync.Mutex
				var fired []time.Duration
				firedAt := func() []time.Duration {
					mu.Lock()
					defer mu.Unlock()
					return append([]time.Duration(nil), fired...)
				}

				queue := workqueue.NewTypedRateLimitingQueue(workqueue.DefaultTypedControllerRateLimiter[types.NamespacedName]())
				defer queue.ShutDown()

				c := &controller{
					clock: clock.RealClock{},
					queue: queue,
					expiryWorkQueue: scheduler.NewScheduledWorkQueue(clock.RealClock{}, func(types.NamespacedName) {
						mu.Lock()
						defer mu.Unlock()
						fired = append(fired, time.Since(start))
					}),
				}
				defer c.expiryWorkQueue.Forget(key)

				c.scheduleRecheckAtExpiry(logr.Discard(), key, test.notAfter(start), test.ready)

				time.Sleep(time.Second - time.Nanosecond)
				synctest.Wait()
				if queue.Len() != 0 {
					t.Fatalf("requeued early: queue length %d", queue.Len())
				}

				time.Sleep(time.Nanosecond)
				synctest.Wait()
				wantLen := 0
				if test.wantRequeue {
					wantLen = 1
				}
				if queue.Len() != wantLen {
					t.Fatalf("expected queue length %d one second in, got %d", wantLen, queue.Len())
				}

				if test.wantRecheckAfter == 0 {
					time.Sleep(time.Hour)
					synctest.Wait()
					if got := firedAt(); len(got) != 0 {
						t.Fatalf("expected no re-check, but it fired at %v", got)
					}
					return
				}

				time.Sleep(test.wantRecheckAfter - time.Second - time.Nanosecond)
				synctest.Wait()
				if got := firedAt(); len(got) != 0 {
					t.Fatalf("re-check fired early at %v", got)
				}

				time.Sleep(time.Nanosecond)
				synctest.Wait()
				if got := firedAt(); len(got) != 1 || got[0] != test.wantRecheckAfter {
					t.Fatalf("expected one re-check at %v, got %v", test.wantRecheckAfter, got)
				}
			})
		})
	}
}

// TestProcessItemARIWindowErrorKeepsARITime verifies that a reconcile which
// fetches ARI uses only the ARI schedule, like the trigger controller. When
// the ARI-based calculation fails, the ARI-derived time is kept in
// status.renewalTime and the error is recorded in the ARI status. The
// renewBefore-based time is not calculated, so the Certificate gets no
// WindowError condition.
func TestProcessItemARIWindowErrorKeepsARITime(t *testing.T) {
	for name, hasStoredTime := range map[string]bool{
		"no stored renewal time, so the calculated ARI time is used":       false,
		"stored renewal time inside the suggested window, so it is reused": true,
	} {
		t.Run(name, func(t *testing.T) {
			testProcessItemARIWindowError(t, hasStoredTime)
		})
	}
}

func testProcessItemARIWindowError(t *testing.T, hasStoredTime bool) {
	now := time.Now().UTC().Truncate(time.Second)
	metaNow := metav1.NewTime(now)
	metaHourAgo := metav1.NewTime(now.Add(-time.Hour))

	leaf, leafCertID := mustLeafWithAKI(t, now.Add(-time.Hour), now.Add(89*24*time.Hour), 22)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

	windowStart := now.Add(24 * time.Hour)
	windowEnd := now.Add(48 * time.Hour)
	// The jittered pick inside the ARI window, returned by the calculator
	// alongside the window error.
	ariPickedTime := metav1.NewTime(now.Add(36 * time.Hour))
	windowErr := errors.New(`windowDuration must be a positive duration in window with cron "* * * * *"`)
	// The renewal time expected in status after the reconcile.
	wantRenewalTime := ariPickedTime
	var storedTime *metav1.Time
	if hasStoredTime {
		wantRenewalTime = metav1.NewTime(now.Add(30 * time.Hour))
		storedTime = &wantRenewalTime
	}

	crt := &cmapi.Certificate{
		Namespace: "testns",
		Name:      "test",
		Spec: cmapi.CertificateSpec{
			SecretName: "test-secret",
			DNSNames:   []string{"example.com"},
			IssuerRef: cmmeta.IssuerReference{
				Name:  "test-issuer",
				Kind:  cmapi.IssuerKind,
				Group: "cert-manager.io",
			},
		},
		Status: cmapi.CertificateStatus{
			Conditions: []cmapi.CertificateCondition{{
				Type:               cmapi.CertificateConditionReady,
				Status:             cmmeta.ConditionTrue,
				Reason:             ReadyReason,
				Message:            "ready message",
				LastTransitionTime: &metaHourAgo,
			}},
			NotBefore:   &metav1.Time{Time: leaf.NotBefore},
			NotAfter:    &metav1.Time{Time: leaf.NotAfter},
			RenewalTime: storedTime,
			ACME: &cmapi.CertificateACMEStatus{
				ARI: &cmapi.CertificateACMEARIStatus{
					CertID:      leafCertID,
					LastChecked: &metaHourAgo,
					// NextCheck in the past makes this reconcile fetch ARI.
					NextCheck: &metaHourAgo,
				},
			},
		},
	}

	issuer := gen.Issuer("test-issuer",
		gen.SetIssuerNamespace("testns"),
		gen.SetIssuerACME(cmacme.ACMEIssuer{
			RenewalInformationSource: cmacme.ACMERenewalInformationSourceARI,
		}),
	)
	secret := gen.Secret("test-secret",
		gen.SetSecretNamespace("testns"),
		gen.SetSecretAnnotations(map[string]string{
			cmapi.IssuerNameAnnotationKey:  "test-issuer",
			cmapi.IssuerKindAnnotationKey:  cmapi.IssuerKind,
			cmapi.IssuerGroupAnnotationKey: "cert-manager.io",
		}),
		gen.SetSecretData(map[string][]byte{corev1.TLSCertKey: leafPEM}),
	)

	featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.ACMEUseARI, true)

	builder := &testpkg.Builder{
		T:                  t,
		Clock:              fakeclock.NewFakeClock(now),
		CertManagerObjects: []runtime.Object{crt, issuer},
		KubeObjects:        []runtime.Object{secret},
	}
	builder.Init()
	defer builder.Stop()

	w := &controllerWrapper{}
	if _, _, err := w.Register(builder.Context); err != nil {
		t.Fatal(err)
	}
	w.controller.policyEvaluator = policyEvaluatorBuilder(cmapi.CertificateCondition{
		Type:    cmapi.CertificateConditionReady,
		Status:  cmmeta.ConditionTrue,
		Reason:  ReadyReason,
		Message: "ready message",
	})
	w.controller.recorder = new(testpkg.FakeRecorder)
	w.controller.accountRegistry = &accountstest.FakeRegistry{
		GetClientFunc: func(string) (acmecl.Interface, error) {
			return &acmecl.FakeACME{
				FakeGetRenewalInfo: func(context.Context, *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
					return &acmeapi.RenewalInfoResponse{
						SuggestedWindow: acmeapi.RenewalInfoWindow{
							Start: windowStart,
							End:   windowEnd,
						},
						ExplanationURL: "example.com/explanation",
					}, nil
				},
			}, nil
		},
	}
	w.controller.renewalTimeCalculator = func(notBefore, notAfter time.Time, renewBefore *metav1.Duration, renewBeforePercentage *int32, renewalSpec *cmapi.CertificateRenewal, opts ...pki.RenewalTimeOptions) (*metav1.Time, error) {
		if len(opts) == 0 {
			t.Error("the renewBefore-based time was calculated although an ARI time is in use")
		}
		return &ariPickedTime, windowErr
	}

	expCrt := crt.DeepCopy()
	expCrt.Status.RenewalTime = &wantRenewalTime
	expCrt.Status.ACME = &cmapi.CertificateACMEStatus{
		ARI: &cmapi.CertificateACMEARIStatus{
			CertID:         leafCertID,
			ExplanationURL: "example.com/explanation",
			SuggestedWindow: &cmapi.ACMERenewalWindow{
				Start: &metav1.Time{Time: windowStart},
				End:   &metav1.Time{Time: windowEnd},
			},
			LastChecked: &metaNow,
			LastError:   windowErr.Error(),
		},
	}
	builder.ExpectedActions = append(builder.ExpectedActions,
		testpkg.NewCustomMatch(
			coretesting.NewUpdateSubresourceAction(
				cmapi.SchemeGroupVersion.WithResource("certificates"),
				"status",
				expCrt.Namespace,
				expCrt),
			func(expected, actual coretesting.Action) error {
				return testutil.Diff(expected, actual,
					cmp.FilterPath(func(p cmp.Path) bool {
						return p.Last().String() == ".ManagedFields"
					}, cmp.Ignore()),
					// NextCheck includes random jitter so cannot be deterministic.
					cmpopts.IgnoreFields(cmapi.CertificateACMEARIStatus{}, "NextCheck"),
				)
			},
		))

	builder.Start()

	key := types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name}
	if err := w.controller.ProcessItem(t.Context(), key); err != nil {
		t.Fatalf("ProcessItem() error = %v", err)
	}

	if err := builder.AllActionsExecuted(); err != nil {
		t.Error(err)
	}
}

// TestProcessItemARISuggestedWindowMissesRenewalWindows asserts the baseline behaviour
// for issue #9639 when an ARI suggested window misses every spec.renewal.windows window.
// See https://github.com/cert-manager/cert-manager/issues/9639
func TestProcessItemARISuggestedWindowMissesRenewalWindows(t *testing.T) {
	featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.ACMEUseARI, true)

	tests := map[string]struct {
		notBefore          time.Time
		certLifetime       time.Duration
		renewBefore        time.Duration
		renewalWindow      cmapi.CertificateRenewalWindows
		ariWindowStart     time.Duration
		ariWindowEnd       time.Duration
		expectedNonARITime time.Time
	}{
		"90-day certificate with day-30 window and day 60-65 ARI window": {
			notBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			certLifetime: 90 * 24 * time.Hour,
			renewBefore:  70 * 24 * time.Hour, // day 20
			renewalWindow: cmapi.CertificateRenewalWindows{
				Timezone:       "UTC",
				WindowDuration: &metav1.Duration{Duration: 2 * time.Hour},
				Cron:           "0 12 31 1 *", // Jan 31 12:00 (day 30 for notBefore=Jan 1)
			},
			ariWindowStart:     60 * 24 * time.Hour,
			ariWindowEnd:       65 * 24 * time.Hour,
			expectedNonARITime: time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC),
		},
		"6-day short-lived certificate with weekly window that misses ARI window": {
			notBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), // Thursday
			certLifetime: 6 * 24 * time.Hour,
			renewBefore:  5 * 24 * time.Hour, // day 1 (Jan 2 00:00)
			renewalWindow: cmapi.CertificateRenewalWindows{
				Timezone:       "UTC",
				WindowDuration: &metav1.Duration{Duration: 2 * time.Hour},
				Cron:           "0 10 * * 5", // Friday 10:00 (day 1 for notBefore=Jan 1 Thursday)
			},
			ariWindowStart:     4 * 24 * time.Hour, // day 4 (Jan 5 Monday)
			ariWindowEnd:       5 * 24 * time.Hour, // day 5 (Jan 6 Tuesday)
			expectedNonARITime: time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC),
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			now := tc.notBefore
			notAfter := tc.notBefore.Add(tc.certLifetime)
			renewBefore := &metav1.Duration{Duration: tc.renewBefore}
			renewalSpec := &cmapi.CertificateRenewal{
				Policy:  cmapi.CertificateRenewalPolicyRenewBefore,
				Windows: []cmapi.CertificateRenewalWindows{tc.renewalWindow},
			}

			// 1. Verify that standard non-ARI calculation succeeds and lands on the expected window.
			nonARITime, err := pki.RenewalTime(tc.notBefore, notAfter, renewBefore, nil, renewalSpec)
			if err != nil {
				t.Fatalf("expected non-ARI renewal time calculation to succeed, got: %v", err)
			}
			if !nonARITime.Time.Equal(tc.expectedNonARITime) {
				t.Fatalf("expected non-ARI renewal time %v, got %v", tc.expectedNonARITime, nonARITime.Time)
			}

			// 2. Setup certificate, secret, issuer and ACME client.
			leaf, leafCertID := mustLeafWithAKI(t, tc.notBefore, notAfter, 55)
			leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})

			ariStart := tc.notBefore.Add(tc.ariWindowStart)
			ariEnd := tc.notBefore.Add(tc.ariWindowEnd)

			crt := &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				Spec: cmapi.CertificateSpec{
					SecretName:  "test-secret",
					DNSNames:    []string{"example.com"},
					RenewBefore: renewBefore,
					Renewal:     renewalSpec,
					IssuerRef: cmmeta.IssuerReference{
						Name:  "test-issuer",
						Kind:  cmapi.IssuerKind,
						Group: "cert-manager.io",
					},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{{
						Type:               cmapi.CertificateConditionReady,
						Status:             cmmeta.ConditionTrue,
						Reason:             ReadyReason,
						Message:            "ready message",
						LastTransitionTime: &metav1.Time{Time: now},
					}},
					NotBefore: &metav1.Time{Time: tc.notBefore},
					NotAfter:  &metav1.Time{Time: notAfter},
				},
			}

			issuer := gen.Issuer("test-issuer",
				gen.SetIssuerNamespace("testns"),
				gen.SetIssuerACME(cmacme.ACMEIssuer{
					RenewalInformationSource: cmacme.ACMERenewalInformationSourceARI,
				}),
			)
			secret := gen.Secret("test-secret",
				gen.SetSecretNamespace("testns"),
				gen.SetSecretAnnotations(map[string]string{
					cmapi.IssuerNameAnnotationKey:  "test-issuer",
					cmapi.IssuerKindAnnotationKey:  cmapi.IssuerKind,
					cmapi.IssuerGroupAnnotationKey: "cert-manager.io",
				}),
				gen.SetSecretData(map[string][]byte{corev1.TLSCertKey: leafPEM}),
			)

			fakeClock := fakeclock.NewFakeClock(now)
			builder := &testpkg.Builder{
				T:                  t,
				Clock:              fakeClock,
				CertManagerObjects: []runtime.Object{crt, issuer},
				KubeObjects:        []runtime.Object{secret},
			}
			builder.Init()
			defer builder.Stop()

			w := &controllerWrapper{}
			if _, _, err := w.Register(builder.Context); err != nil {
				t.Fatal(err)
			}
			w.controller.policyEvaluator = policyEvaluatorBuilder(cmapi.CertificateCondition{
				Type:    cmapi.CertificateConditionReady,
				Status:  cmmeta.ConditionTrue,
				Reason:  ReadyReason,
				Message: "ready message",
			})
			recorder := new(testpkg.FakeRecorder)
			w.controller.recorder = recorder

			var fetches int
			w.controller.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(string) (acmecl.Interface, error) {
					return &acmecl.FakeACME{
						FakeGetRenewalInfo: func(context.Context, *x509.Certificate) (*acmeapi.RenewalInfoResponse, error) {
							fetches++
							return &acmeapi.RenewalInfoResponse{
								SuggestedWindow: acmeapi.RenewalInfoWindow{
									Start: ariStart,
									End:   ariEnd,
								},
								ExplanationURL: "example.com/explanation",
								RetryAfter:     24 * time.Hour,
							}, nil
						},
					}, nil
				},
			}

			builder.Start()

			key := types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name}

			// --- Phase 1: Initial reconcile with ARI fetch ---
			if err := w.controller.ProcessItem(t.Context(), key); err != nil {
				t.Fatalf("Phase 1: ProcessItem() error = %v", err)
			}

			if fetches != 1 {
				t.Errorf("Phase 1: expected 1 ARI fetch, got %d", fetches)
			}

			// Assert Warning event was emitted on ARI calculation failure
			if len(recorder.Events) != 1 {
				t.Fatalf("Phase 1: expected 1 Warning event, got %d: %v", len(recorder.Events), recorder.Events)
			}
			expectedEventPrefix := "Warning ARIError Could not calculate renewal time using ACME Renewal Information: cannot find a time with the given windows"
			if !strings.HasPrefix(recorder.Events[0], expectedEventPrefix) {
				t.Errorf("Phase 1: event = %q, want prefix %q", recorder.Events[0], expectedEventPrefix)
			}

			// Retrieve the updated Certificate from the fake client
			updatedCrt, err := builder.CMClient.CertmanagerV1().Certificates(crt.Namespace).Get(t.Context(), crt.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("Phase 1: failed to get Certificate: %v", err)
			}

			// Assert Certificate is still Ready=True
			if !apiutil.CertificateHasCondition(updatedCrt, cmapi.CertificateCondition{
				Type:   cmapi.CertificateConditionReady,
				Status: cmmeta.ConditionTrue,
			}) {
				t.Errorf("Phase 1: expected Ready=True, got %v", updatedCrt.Status.Conditions)
			}

			// Assert status.renewalTime is inside the ARI window (and outside the renewal window)
			if updatedCrt.Status.RenewalTime == nil {
				t.Fatal("Phase 1: expected status.renewalTime to be set")
			}
			p1Time := updatedCrt.Status.RenewalTime.Time
			if p1Time.Before(ariStart) || p1Time.After(ariEnd) {
				t.Errorf("Phase 1: renewalTime %v is not inside ARI window [%v, %v]", p1Time, ariStart, ariEnd)
			}

			// Assert status.acme.ari.lastError records the window calculation failure
			if updatedCrt.Status.ACME == nil || updatedCrt.Status.ACME.ARI == nil {
				t.Fatal("Phase 1: expected status.acme.ari to be set")
			}
			if updatedCrt.Status.ACME.ARI.CertID != leafCertID {
				t.Errorf("Phase 1: certID = %q, want %q", updatedCrt.Status.ACME.ARI.CertID, leafCertID)
			}
			if !strings.Contains(updatedCrt.Status.ACME.ARI.LastError, "cannot find a time with the given windows") {
				t.Errorf("Phase 1: lastError = %q, want it to contain 'cannot find a time with the given windows'", updatedCrt.Status.ACME.ARI.LastError)
			}

			nextCheck := updatedCrt.Status.ACME.ARI.NextCheck
			if nextCheck == nil {
				t.Fatal("Phase 1: expected nextCheck to be set")
			}

			// Update the informer store so subsequent ProcessItem calls see the updated status
			if err := builder.Context.SharedInformerFactory.Certmanager().V1().Certificates().Informer().GetStore().Update(updatedCrt); err != nil {
				t.Fatalf("failed to update informer store: %v", err)
			}

			// --- Phase 2: Intermediate reconcile before nextCheck ---
			fakeClock.SetTime(now.Add(1 * time.Hour))
			if err := w.controller.ProcessItem(t.Context(), key); err != nil {
				t.Fatalf("Phase 2: ProcessItem() error = %v", err)
			}

			// No new fetch should happen
			if fetches != 1 {
				t.Errorf("Phase 2: expected fetches to remain 1, got %d", fetches)
			}
			// No new events should be recorded
			if len(recorder.Events) != 1 {
				t.Errorf("Phase 2: expected no new events, total events = %d", len(recorder.Events))
			}

			updatedCrt2, err := builder.CMClient.CertmanagerV1().Certificates(crt.Namespace).Get(t.Context(), crt.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("Phase 2: failed to get Certificate: %v", err)
			}
			if !updatedCrt2.Status.RenewalTime.Time.Equal(p1Time) {
				t.Errorf("Phase 2: renewalTime changed from %v to %v", p1Time, updatedCrt2.Status.RenewalTime.Time)
			}
			if !apiutil.CertificateHasCondition(updatedCrt2, cmapi.CertificateCondition{
				Type:   cmapi.CertificateConditionReady,
				Status: cmmeta.ConditionTrue,
			}) {
				t.Errorf("Phase 2: expected Ready=True, got %v", updatedCrt2.Status.Conditions)
			}

			// --- Phase 3: Next ARI poll once nextCheck arrives ---
			fakeClock.SetTime(nextCheck.Time.Add(time.Second))
			if err := w.controller.ProcessItem(t.Context(), key); err != nil {
				t.Fatalf("Phase 3: ProcessItem() error = %v", err)
			}

			// ARI should be fetched again
			if fetches != 2 {
				t.Errorf("Phase 3: expected 2 ARI fetches, got %d", fetches)
			}
			// A second ARIError Warning event is emitted because calculation is repeated for its error
			if len(recorder.Events) != 2 {
				t.Errorf("Phase 3: expected 2 events, got %d: %v", len(recorder.Events), recorder.Events)
			} else if !strings.Contains(recorder.Events[1], "Warning ARIError") || !strings.Contains(recorder.Events[1], "cannot find a time with the given windows") {
				t.Errorf("Phase 3: unexpected second event: %q", recorder.Events[1])
			}

			updatedCrt3, err := builder.CMClient.CertmanagerV1().Certificates(crt.Namespace).Get(t.Context(), crt.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("Phase 3: failed to get Certificate: %v", err)
			}
			// renewalTime is preserved
			if !updatedCrt3.Status.RenewalTime.Time.Equal(p1Time) {
				t.Errorf("Phase 3: renewalTime changed from %v to %v", p1Time, updatedCrt3.Status.RenewalTime.Time)
			}
			// Ready=True persists
			if !apiutil.CertificateHasCondition(updatedCrt3, cmapi.CertificateCondition{
				Type:   cmapi.CertificateConditionReady,
				Status: cmmeta.ConditionTrue,
			}) {
				t.Errorf("Phase 3: expected Ready=True, got %v", updatedCrt3.Status.Conditions)
			}
			// status.acme.ari.lastError persists on the next ARI poll
			if !strings.Contains(updatedCrt3.Status.ACME.ARI.LastError, "cannot find a time with the given windows") {
				t.Errorf("Phase 3: expected lastError to persist with 'cannot find a time with the given windows', got %q", updatedCrt3.Status.ACME.ARI.LastError)
			}
		})
	}
}

// TestProcessItem_TemporaryCertificate reproduces issue #9695 end-to-end
// through the readiness controller using the real policy chain and evaluator.
func TestProcessItem_TemporaryCertificate(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	metaNow := metav1.NewTime(now)
	pkData := testcrypto.MustCreatePEMPrivateKey(t)

	crt := &cmapi.Certificate{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "c",
			Namespace: "testns",
			Annotations: map[string]string{
				cmapi.IssueTemporaryCertificateAnnotation: "true",
			},
		},
		Spec: cmapi.CertificateSpec{
			SecretName: "c-tls",
			CommonName: "x2.example",
			DNSNames:   []string{"x2.example"},
			IssuerRef: cmmeta.IssuerReference{
				Name: "ca",
			},
		},
		Status: cmapi.CertificateStatus{
			Conditions: []cmapi.CertificateCondition{
				{
					Type:               cmapi.CertificateConditionIssuing,
					Status:             cmmeta.ConditionTrue,
					Reason:             policies.DoesNotExist,
					Message:            "Issuing certificate as Secret does not exist",
					LastTransitionTime: &metaNow,
				},
			},
		},
	}

	tmpCertBytes, err := pki.GenerateLocallySignedTemporaryCertificate(crt, pkData)
	if err != nil {
		t.Fatalf("failed to generate temporary certificate: %v", err)
	}

	// Build a real CA-signed certificate for the control case.
	caKey, err := pki.GenerateECPrivateKey(pki.ECCurve256)
	if err != nil {
		t.Fatalf("failed to generate CA key: %v", err)
	}
	caTmpl, err := pki.CertificateTemplateFromCertificate(&cmapi.Certificate{
		Spec: cmapi.CertificateSpec{
			CommonName: "my-real-ca",
			IsCA:       true,
		},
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
	leafSigner, err := pki.DecodePrivateKeyBytes(pkData)
	if err != nil {
		t.Fatalf("failed to decode private key: %v", err)
	}
	realCertBytes, _, err := pki.SignCertificate(leafTmpl, caCert, leafSigner.Public(), caKey)
	if err != nil {
		t.Fatalf("failed to sign real cert: %v", err)
	}

	tests := map[string]struct {
		secret     *corev1.Secret
		wantStatus cmmeta.ConditionStatus
		wantReason string
	}{
		"temporary certificate in Secret keeps Ready=False": {
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "c-tls",
					Namespace: "testns",
					Annotations: map[string]string{
						cmapi.CertificateNameKey: "c",
					},
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pkData,
					corev1.TLSCertKey:       tmpCertBytes,
				},
			},
			wantStatus: cmmeta.ConditionFalse,
			wantReason: policies.TemporaryCertificate,
		},
		"real CA-signed certificate in Secret sets Ready=True": {
			secret: &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "c-tls",
					Namespace: "testns",
					Annotations: map[string]string{
						cmapi.CertificateNameKey:      "c",
						cmapi.IssuerNameAnnotationKey: "ca",
					},
				},
				Data: map[string][]byte{
					corev1.TLSPrivateKeyKey: pkData,
					corev1.TLSCertKey:       realCertBytes,
				},
			},
			wantStatus: cmmeta.ConditionTrue,
			wantReason: ReadyReason,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			builder := &testpkg.Builder{
				T:                  t,
				Clock:              fakeclock.NewFakeClock(now),
				CertManagerObjects: []runtime.Object{crt.DeepCopy()},
				KubeObjects:        []runtime.Object{tc.secret},
			}
			builder.Init()

			w := &controllerWrapper{}
			if _, _, err := w.Register(builder.Context); err != nil {
				t.Fatalf("Register() error = %v", err)
			}
			w.controller.recorder = new(testpkg.FakeRecorder)

			builder.Start()
			defer builder.Stop()

			key := types.NamespacedName{Namespace: crt.Namespace, Name: crt.Name}
			if err := w.controller.ProcessItem(t.Context(), key); err != nil {
				t.Fatalf("ProcessItem() error = %v", err)
			}

			gotCrt, err := builder.CMClient.CertmanagerV1().Certificates(crt.Namespace).Get(t.Context(), crt.Name, metav1.GetOptions{})
			if err != nil {
				t.Fatalf("Get Certificate error = %v", err)
			}
			var readyCond *cmapi.CertificateCondition
			for i := range gotCrt.Status.Conditions {
				if gotCrt.Status.Conditions[i].Type == cmapi.CertificateConditionReady {
					readyCond = &gotCrt.Status.Conditions[i]
					break
				}
			}
			if readyCond == nil {
				t.Fatalf("expected Ready condition to be set, got conditions: %+v", gotCrt.Status.Conditions)
			}
			if readyCond.Status != tc.wantStatus {
				t.Errorf("Ready.Status = %q, want %q (reason=%q, message=%q)", readyCond.Status, tc.wantStatus, readyCond.Reason, readyCond.Message)
			}
			if readyCond.Reason != tc.wantReason {
				t.Errorf("Ready.Reason = %q, want %q (message=%q)", readyCond.Reason, tc.wantReason, readyCond.Message)
			}
		})
	}
}
