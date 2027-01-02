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

package keymanager

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"
	featuregatetesting "k8s.io/component-base/featuregate/testing"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
)

func mustGenerateRSA(t *testing.T, keySize int) []byte {
	pk, err := pki.GenerateRSAPrivateKey(keySize)
	if err != nil {
		t.Fatal(err)
	}
	d, err := pki.EncodePKCS8PrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mustGenerateECDSA(t *testing.T, keySize int) []byte {
	pk, err := pki.GenerateECPrivateKey(keySize)
	if err != nil {
		t.Fatal(err)
	}
	d, err := pki.EncodePKCS8PrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mustGenerateMLDSA(t *testing.T, params mldsa.Parameters) []byte {
	pk, err := pki.GenerateMLDSAPrivateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	d, err := pki.EncodePKCS8PrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func relaxedSecretMatcher(l coretesting.Action, r coretesting.Action) error {
	objL := l.(coretesting.CreateAction).GetObject().(*corev1.Secret).DeepCopy()
	objR := r.(coretesting.CreateAction).GetObject().(*corev1.Secret).DeepCopy()
	for k := range objL.Data {
		objL.Data[k] = []byte("something")
	}
	for k := range objR.Data {
		objR.Data[k] = []byte("something")
	}
	if diff := cmp.Diff(objL, objR); diff != "" {
		return fmt.Errorf("unexpected difference between actions (-want +got):\n%s", diff)
	}
	return nil
}

func TestProcessItem(t *testing.T) {
	ownedSecretWithName := func(namespace, name, owner string, data map[string][]byte) *corev1.Secret {
		return &corev1.Secret{
			Namespace: namespace,
			Name:      name,
			Labels: map[string]string{
				cmapi.IsNextPrivateKeySecretLabelKey:      "true",
				cmapi.PartOfCertManagerControllerLabelKey: "true",
			},
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(&cmapi.Certificate{
					Namespace: "testns",
					Name:      owner,
					UID:       types.UID(owner),
				}, certificateGvk),
			},
			Data: data,
		}
	}
	ownerRefTo := func(name string) []metav1.OwnerReference {
		return []metav1.OwnerReference{*metav1.NewControllerRef(&cmapi.Certificate{
			Namespace: "testns",
			Name:      name,
			UID:       types.UID(name),
		}, certificateGvk)}
	}
	getCertificateAction := testpkg.NewAction(coretesting.NewGetAction(
		cmapi.SchemeGroupVersion.WithResource("certificates"),
		"testns",
		"test",
	))
	tests := map[string]struct {
		// key that should be passed to ProcessItem.
		// if not set, the 'namespace/name' of the 'Certificate' field will be used.
		// if neither is set, the key will be ""
		key types.NamespacedName

		// Certificate to be synced for the test.
		// if not set, the 'key' will be passed to ProcessItem instead.
		certificate *cmapi.Certificate

		secrets []runtime.Object

		// Request, if set, will exist in the apiserver before the test is run.
		requests []*cmapi.CertificateRequest

		expectedActions []testpkg.Action

		expectedEvents []string

		// err is the expected error text returned by the controller, if any.
		err string

		// mldsaFeatureEnabled is the state of the MLDSAPrivateKeys feature
		// gate during the test.
		mldsaFeatureEnabled bool

		certificateGetReactor coretesting.ReactionFunc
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
		"do nothing if Certificate has 'Issuing' condition set to 'false'": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionFalse,
						},
					},
				},
			},
		},
		"do nothing if Certificate has no 'Issuing' condition": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{},
				},
			},
		},
		"create a secret and record its name if issuing is true": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			expectedEvents: []string{`Normal Generated Stored new private key in temporary Secret resource "test-notrandom"`},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&cmapi.Certificate{Namespace: "testns", Name: "test"}, certificateGvk)},
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
			},
		},
		"create a secret with an ML-DSA private key if issuing is true and the MLDSAPrivateKeys feature gate is enabled": {
			certificate: &cmapi.Certificate{
				Namespace: "testns", Name: "test",
				Spec: cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			mldsaFeatureEnabled: true,
			expectedEvents:      []string{`Normal Generated Stored new private key in temporary Secret resource "test-notrandom"`},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns", Name: "test",
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&cmapi.Certificate{Namespace: "testns", Name: "test"}, certificateGvk)},
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
			},
		},
		"don't create a secret for an ML-DSA private key if the MLDSAPrivateKeys feature gate is disabled": {
			certificate: &cmapi.Certificate{
				Namespace: "testns", Name: "test",
				Spec: cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			expectedEvents: []string{"Warning MLDSAPrivateKeysDisabled Not generating an ML-DSA private key because the MLDSAPrivateKeys feature gate is disabled"},
		},
		"record an event and return an error if the private key can't be generated": {
			certificate: &cmapi.Certificate{
				Namespace: "testns", Name: "test",
				Spec: cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm, Size: 256},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			mldsaFeatureEnabled: true,
			expectedEvents:      []string{"Warning GenerateFailed Failed to generate private key: unsupported ML-DSA key size specified: 256"},
			err:                 "unsupported ML-DSA key size specified: 256",
		},
		"create a secret under a generated name if status.nextPrivateKeySecretName names a Secret that does not exist": {
			// The name must not be reused. It could be the spec.secretName of
			// another Certificate that has not issued yet; creating it here would
			// let this Certificate delete that Secret, or sign with its key.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			expectedEvents: []string{`Normal Generated Stored new private key in temporary Secret resource "test-notrandom"`},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewAction(coretesting.NewGetAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: ownerRefTo("test"),
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		// The name in status.nextPrivateKeySecretName cannot be trusted: writing
		// the certificates/status subresource is a weaker permission than
		// reading Secrets. The keymanager must not adopt a Secret it does not
		// own, and must not keep retrying the same name, because the consumers
		// of the field reject that Secret and issuance would never recover.
		"create a secret under a generated name if status.nextPrivateKeySecretName names a Secret not owned by the Certificate": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			// The Secret is labeled and owned by another Certificate, so only the
			// owner UID comparison rejects it.
			secrets: []runtime.Object{ownedSecretWithName("testns", "fixed-name", "other", nil)},
			expectedEvents: []string{
				`Warning NotOwned Ignoring status.nextPrivateKeySecretName "fixed-name": the Secret is not owned by this Certificate`,
				`Normal Generated Stored new private key in temporary Secret resource "test-notrandom"`,
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewAction(coretesting.NewGetAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: ownerRefTo("test"),
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
				// The status field is repointed at the new Secret, which is
				// what lets the requestmanager and issuing controllers proceed.
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"clear nextPrivateKeySecretName if rotationPolicy is Never and the existing key does not match the spec": {
			// The keymanager cannot make a next private key here, so a stale or
			// untrusted name must not stay in the status field.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Spec: cmapi.CertificateSpec{
					SecretName: "output",
					PrivateKey: &cmapi.CertificatePrivateKey{RotationPolicy: cmapi.RotationPolicyNever},
				},
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{&corev1.Secret{
				Namespace: "testns",
				Name:      "output",
				Data:      map[string][]byte{"tls.key": mustGenerateECDSA(t, pki.ECCurve256)},
			}},
			expectedEvents: []string{`Warning CannotRegenerateKey User intervention required: existing private key in Secret "output" does not match requirements on Certificate resource, mismatching fields: [spec.privateKey.algorithm], but cert-manager cannot create new private key as the Certificate's .spec.privateKey.rotationPolicy is set to 'Never'. To allow cert-manager to create a new private key you can set .spec.privateKey.rotationPolicy to 'Always' (this will result in the private key being regenerated every time a cert is renewed) `},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"reuse a stored P-256 key, and say so, if rotationPolicy is Never and the ECDSA size is left unset": {
			// A P-256 key written before the default was raised to P-384
			// still matches a spec which leaves size unset, so renewal is not
			// blocked. rotationPolicy Never forbids replacing it, so unlike a
			// Certificate with rotationPolicy Always this one will not move
			// to the current default by renewing; the extra event is the only
			// thing that reports that. See previousDefaultECDSAKeySizes in
			// pkg/util/pki.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Spec: cmapi.CertificateSpec{
					SecretName: "output",
					PrivateKey: &cmapi.CertificatePrivateKey{
						Algorithm:      cmapi.ECDSAKeyAlgorithm,
						RotationPolicy: cmapi.RotationPolicyNever,
					},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{&corev1.Secret{
				Namespace: "testns",
				Name:      "output",
				Data:      map[string][]byte{"tls.key": mustGenerateECDSA(t, pki.ECCurve256)},
			}},
			expectedEvents: []string{
				`Normal Reused Reusing private key stored in existing Secret resource "output"`,
				`Normal ReusedLegacyKey The private key in Secret "output" is a P-256 key, generated under a previous default for spec.privateKey.size; a new Certificate would get a P-384 key. It is still valid and cert-manager will keep using it, but will not replace it because spec.privateKey.rotationPolicy is 'Never'. To move to P-384, set spec.privateKey.rotationPolicy to 'Always'; the next renewal will then generate a new key. To stay on P-256, record that by setting spec.privateKey.size to 256`,
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: ownerRefTo("test"),
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"reuse a stored P-384 key if rotationPolicy is Never and the ECDSA size is left unset": {
			// The counterpart to the case above: a key already on the current
			// default is reused with no extra event, because there is nothing
			// to migrate.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Spec: cmapi.CertificateSpec{
					SecretName: "output",
					PrivateKey: &cmapi.CertificatePrivateKey{
						Algorithm:      cmapi.ECDSAKeyAlgorithm,
						RotationPolicy: cmapi.RotationPolicyNever,
					},
				},
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{&corev1.Secret{
				Namespace: "testns",
				Name:      "output",
				Data:      map[string][]byte{"tls.key": mustGenerateECDSA(t, pki.ECCurve384)},
			}},
			expectedEvents: []string{`Normal Reused Reusing private key stored in existing Secret resource "output"`},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewGetAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"testns",
					"test",
				)),
				testpkg.NewCustomMatch(coretesting.NewCreateAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					&corev1.Secret{
						Namespace:       "testns",
						GenerateName:    "test-",
						Labels:          map[string]string{cmapi.IsNextPrivateKeySecretLabelKey: "true", cmapi.PartOfCertManagerControllerLabelKey: "true"},
						OwnerReferences: ownerRefTo("test"),
						Data:            map[string][]byte{"tls.key": nil},
					},
				), relaxedSecretMatcher),
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("test-notrandom"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"warn and clear nextPrivateKeySecretName if rotationPolicy is Never and a stored P-256 key does not match a pinned ECDSA size": {
			// Pinning spec.privateKey.size is how a user asks for a
			// particular curve. Unlike a change to the implicit default, they
			// made this change themselves, so the existing "user intervention
			// required" behaviour is the right answer and must survive the
			// tolerance for superseded defaults.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Spec: cmapi.CertificateSpec{
					SecretName: "output",
					PrivateKey: &cmapi.CertificatePrivateKey{
						Algorithm:      cmapi.ECDSAKeyAlgorithm,
						Size:           pki.ECCurve384,
						RotationPolicy: cmapi.RotationPolicyNever,
					},
				},
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{&corev1.Secret{
				Namespace: "testns",
				Name:      "output",
				Data:      map[string][]byte{"tls.key": mustGenerateECDSA(t, pki.ECCurve256)},
			}},
			expectedEvents: []string{`Warning CannotRegenerateKey User intervention required: existing private key in Secret "output" does not match requirements on Certificate resource, mismatching fields: [spec.privateKey.size], but cert-manager cannot create new private key as the Certificate's .spec.privateKey.rotationPolicy is set to 'Never'. To allow cert-manager to create a new private key you can set .spec.privateKey.rotationPolicy to 'Always' (this will result in the private key being regenerated every time a cert is renewed) `},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"if multiple owned secrets exist, delete them all": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
				ownedSecretWithName("testns", "fixed-name-2", "test", nil),
			},
			expectedActions: []testpkg.Action{
				getCertificateAction,
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name-2",
				)),
			},
		},
		"if multiple owned secrets exist with one matching nextPrivateKeySecretName, preserve the matching one and delete others": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": mustGenerateRSA(t, 2048)}),
				ownedSecretWithName("testns", "fixed-name-2", "test", nil),
				ownedSecretWithName("testns", "fixed-name-3", "test", nil),
			},
			expectedActions: []testpkg.Action{
				getCertificateAction,
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name-2",
				)),
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name-3",
				)),
			},
		},
		"if multiple owned secrets exist but none match nextPrivateKeySecretName, delete all": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("expected-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
				ownedSecretWithName("testns", "fixed-name-2", "test", nil),
			},
			expectedActions: []testpkg.Action{
				getCertificateAction,
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name-2",
				)),
			},
		},
		"if multiple owned secrets exist and the cached nextPrivateKeySecretName is stale, preserve the one named by the API server": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("stale-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			certificateGetReactor: func(coretesting.Action) (bool, runtime.Object, error) {
				return true, &cmapi.Certificate{
					Status: cmapi.CertificateStatus{NextPrivateKeySecretName: new("current-name")},
				}, nil
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "stale-name", "test", nil),
				ownedSecretWithName("testns", "current-name", "test", nil),
			},
			expectedActions: []testpkg.Action{
				getCertificateAction,
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"stale-name",
				)),
			},
		},
		"if multiple owned secrets exist and the Certificate cannot be read from the API server, delete none": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			certificateGetReactor: func(coretesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("simulated get failure")
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
				ownedSecretWithName("testns", "fixed-name-2", "test", nil),
			},
			expectedActions: []testpkg.Action{getCertificateAction},
			err:             "simulated get failure",
		},
		"if a named and owned secret exists but contains no data, delete it": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
			},
		},
		"if an owned secret exists but nextPrivateKeySecretName is not set, set it": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("fixed-name"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"if an owned secret exists but has a different name to nextPrivateKeySecretName, repoint nextPrivateKeySecretName at it": {
			// Deleting the Secret instead would let anyone able to write the
			// certificates/status subresource force a key rotation on demand,
			// and would race the Secret informer after the keymanager itself
			// repoints the field.
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name-2"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", nil),
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(
					cmapi.SchemeGroupVersion.WithResource("certificates"),
					"status",
					"testns",
					&cmapi.Certificate{
						Namespace: "testns",
						Name:      "test",
						UID:       types.UID("test"),
						Status: cmapi.CertificateStatus{
							NextPrivateKeySecretName: new("fixed-name"),
							Conditions: []cmapi.CertificateCondition{
								{
									Type:   cmapi.CertificateConditionIssuing,
									Status: cmmeta.ConditionTrue,
								},
							},
						},
					},
				)),
			},
		},
		"if an owned secret exists but contains invalid private key data, delete it": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": []byte("invalid")}),
			},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
			},
		},
		"if an owned secret exists but contains 'non-matching' data, delete it'": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": mustGenerateECDSA(t, pki.ECCurve256)}),
			},
			expectedEvents: []string{"Normal Deleted Regenerating private key due to change in fields: [spec.privateKey.algorithm]"},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewDeleteAction(
					corev1.SchemeGroupVersion.WithResource("secrets"),
					"testns",
					"fixed-name",
				)),
			},
		},
		"if an owned secret exists and contains data valid for the spec, do nothing'": {
			certificate: &cmapi.Certificate{
				Namespace: "testns",
				Name:      "test",
				UID:       types.UID("test"),
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": mustGenerateRSA(t, 2048)}),
			},
		},
		"if an owned secret exists and contains an ML-DSA key valid for the spec, do nothing'": {
			certificate: &cmapi.Certificate{
				Namespace: "testns", Name: "test", UID: types.UID("test"),
				Spec: cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm, Size: pki.MLDSA65},
				},
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": mustGenerateMLDSA(t, mldsa.MLDSA65())}),
			},
			mldsaFeatureEnabled: true,
		},
		"if an owned secret exists but contains an ML-DSA key with the wrong parameter set, delete it'": {
			certificate: &cmapi.Certificate{
				Namespace: "testns", Name: "test", UID: types.UID("test"),
				Spec: cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{Algorithm: cmapi.MLDSAKeyAlgorithm, Size: pki.MLDSA87},
				},
				Status: cmapi.CertificateStatus{
					NextPrivateKeySecretName: new("fixed-name"),
					Conditions: []cmapi.CertificateCondition{
						{
							Type:   cmapi.CertificateConditionIssuing,
							Status: cmmeta.ConditionTrue,
						},
					},
				},
			},
			secrets: []runtime.Object{
				ownedSecretWithName("testns", "fixed-name", "test", map[string][]byte{"tls.key": mustGenerateMLDSA(t, mldsa.MLDSA65())}),
			},
			mldsaFeatureEnabled: true,
			expectedEvents:      []string{"Normal Deleted Regenerating private key due to change in fields: [spec.privateKey.size]"},
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewDeleteAction(corev1.SchemeGroupVersion.WithResource("secrets"), "testns", "fixed-name")),
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.MLDSAPrivateKeys, test.mldsaFeatureEnabled)

			// Create and initialise a new unit test builder
			builder := &testpkg.Builder{
				T:               t,
				ExpectedEvents:  test.expectedEvents,
				ExpectedActions: test.expectedActions,
				StringGenerator: func(i int) string { return "notrandom" },
			}
			if test.certificate != nil {
				builder.CertManagerObjects = append(builder.CertManagerObjects, test.certificate)
			}
			if test.secrets != nil {
				builder.KubeObjects = append(builder.KubeObjects, test.secrets...)
			}
			for _, req := range test.requests {
				builder.CertManagerObjects = append(builder.CertManagerObjects, req)
			}
			builder.Init()

			if test.certificateGetReactor != nil {
				builder.FakeCMClient().PrependReactor("get", "certificates", test.certificateGetReactor)
			}

			// Register informers used by the controller using the registration wrapper
			w := &controllerWrapper{}
			_, _, err := w.Register(builder.Context)
			if err != nil {
				t.Fatal(err)
			}
			// Start the informers and begin processing updates
			builder.Start()
			defer builder.Stop()

			key := test.key
			if key == (types.NamespacedName{}) && test.certificate != nil {
				key = types.NamespacedName{
					Name:      test.certificate.Name,
					Namespace: test.certificate.Namespace,
				}
			}

			// Call ProcessItem
			err = w.controller.ProcessItem(t.Context(), key)
			switch {
			case err != nil:
				if test.err != err.Error() {
					t.Errorf("error text did not match, got=%s, exp=%s", err.Error(), test.err)
				}
			default:
				if test.err != "" {
					t.Errorf("got no error but expected: %s", test.err)
				}
			}

			if err := builder.AllEventsCalled(); err != nil {
				builder.T.Error(err)
			}
			if err := builder.AllActionsExecuted(); err != nil {
				builder.T.Error(err)
			}
		})
	}
}
