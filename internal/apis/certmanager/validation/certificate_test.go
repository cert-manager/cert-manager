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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation/field"
	featuregatetesting "k8s.io/component-base/featuregate/testing"

	internalcmapi "github.com/cert-manager/cert-manager/internal/apis/certmanager"
	cmmeta "github.com/cert-manager/cert-manager/internal/apis/meta"
	"github.com/cert-manager/cert-manager/internal/webhook/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

var (
	validIssuerRef = cmmeta.IssuerReference{
		Name: "name",
		Kind: "ClusterIssuer",
	}
	someAdmissionRequest = &admissionv1.AdmissionRequest{
		RequestKind: &metav1.GroupVersionKind{
			Group:   "test",
			Kind:    "test",
			Version: "test",
		},
	}
	maxSecretTemplateAnnotationsBytesLimit = 256 * (1 << 10) // 256 kB
)

func TestValidateCertificate(t *testing.T) {
	fldPath := field.NewPath("spec")
	scenarios := map[string]struct {
		cfg                           *internalcmapi.Certificate
		a                             *admissionv1.AdmissionRequest
		errs                          []*field.Error
		nameConstraintsFeatureEnabled bool
	}{
		"valid basic certificate": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid with blank issuerRef kind and no group": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef: cmmeta.IssuerReference{
						Name: "valid",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid with 'Issuer' issuerRef kind and no group": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef: cmmeta.IssuerReference{
						Name: "valid",
						Kind: "Issuer",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid with org set": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					Subject: &internalcmapi.X509Subject{
						Organizations: []string{"testorg"},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid with 'Issuer' issuerRef kind and explicit internal group": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "valid",
						Kind:  "Issuer",
						Group: "cert-manager.io",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"invalid with external issuerRef kind and empty group": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef: cmmeta.IssuerReference{
						Name: "abc",
						Kind: "AWSPCAClusterIssuer",
					},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("issuerRef", "kind"), "AWSPCAClusterIssuer", "must be one of Issuer or ClusterIssuer (did you forget to set spec.issuerRef.kind.group?)"),
			},
		},
		"valid with external issuerRef kind and external group": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef: cmmeta.IssuerReference{
						Name:  "abc",
						Kind:  "AWSPCAClusterIssuer",
						Group: "awspca.cert-manager.io",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"certificate missing secretName": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					IssuerRef:  validIssuerRef,
				},
			},
			errs: []*field.Error{
				field.Required(fldPath.Child("secretName"), "must be specified"),
			},
			a: someAdmissionRequest,
		},
		"certificate invalid secretName": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					IssuerRef:  validIssuerRef,
					SecretName: "testFoo",
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("secretName"), "testFoo", "a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*')"),
			},
			a: someAdmissionRequest,
		},
		"certificate with no domains, URIs or common name": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath, "", "at least one of commonName (from the commonName field or from a literalSubject), dnsNames, emailSANs, ipAddresses, otherNames, or uriSANs must be set"),
			},
		},
		"invalid with no issuerRef": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Required(fldPath.Child("issuerRef", "name"), "must be specified"),
			},
		},
		"valid certificate with only dnsNames": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					DNSNames:   []string{"validdnsname"},
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with rsa keyAlgorithm specified and no keySize": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with rsa keyAlgorithm specified with keySize 2048": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      2048,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with rsa keyAlgorithm specified with keySize 4096": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      4096,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with rsa keyAlgorithm specified with keySize 8192": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      8192,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with ecdsa keyAlgorithm specified and no keySize": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with ecdsa keyAlgorithm specified with keySize 256": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size:      256,
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with ecdsa keyAlgorithm specified with keySize 384": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size:      384,
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with ecdsa keyAlgorithm specified with keySize 521": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size:      521,
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with ed25519 keyAlgorithm": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size:      521,
						Algorithm: internalcmapi.Ed25519KeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with keyAlgorithm not specified and keySize specified": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size: 2048,
					},
				},
			},
			a: someAdmissionRequest,
		},
		"certificate with rsa keyAlgorithm specified and invalid keysize 1024": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      1024,
					},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("privateKey", "size"), 1024, "must be between 2048 and 8192 for rsa keyAlgorithm"),
			},
		},
		"certificate with rsa keyAlgorithm specified and invalid keysize 8196": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      8196,
					},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("privateKey", "size"), 8196, "must be between 2048 and 8192 for rsa keyAlgorithm"),
			},
		},
		"certificate with ecdsa keyAlgorithm specified and invalid keysize": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Size:      100,
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.NotSupported(fldPath.Child("privateKey", "size"), 100, []string{"256", "384", "521"}),
			},
		},
		"certificate with invalid keyAlgorithm": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.PrivateKeyAlgorithm("blah"),
					},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("privateKey", "algorithm"), internalcmapi.PrivateKeyAlgorithm("blah"), "must be either empty or one of rsa, ecdsa, ed25519 or mldsa"),
			},
		},
		"valid certificate with ipAddresses": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:  "testcn",
					IPAddresses: []string{"127.0.0.1"},
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"certificate with invalid ipAddresses": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:  "testcn",
					IPAddresses: []string{"blah"},
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ipAddresses").Index(0), "blah", "invalid IP address"),
			},
		},
		"certificate with duplicate dnsNames": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					DNSNames:   []string{"example.com", "www.example.com", "example.com"},
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Duplicate(fldPath.Child("dnsNames").Index(2), "example.com"),
			},
		},
		"certificate with duplicate ipAddresses": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					IPAddresses: []string{"127.0.0.1", "10.0.0.1", "127.0.0.1"},
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ipAddresses").Index(2), "127.0.0.1", "duplicates ipAddresses[0]"),
			},
		},
		"valid certificate with commonName exactly 64 bytes": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "this-is-a-big-long-string-which-is-exactly-sixty-four-characters",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a:    someAdmissionRequest,
			errs: []*field.Error{},
		},
		"invalid certificate with commonName longer than 64 bytes": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "this-is-a-big-long-string-which-has-exactly-sixty-five-characters",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.TooLong(fldPath.Child("commonName"), "this-is-a-big-long-string-which-has-exactly-sixty-five-characters", 64),
			},
		},
		"valid certificate with no commonName and second dnsName longer than 64 bytes": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					DNSNames: []string{
						"dnsName",
						"this-is-a-big-long-string-which-has-exactly-sixty-five-characters",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with commonName and first dnsName longer than 64 bytes": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					DNSNames: []string{
						"this-is-a-big-long-string-which-has-exactly-sixty-five-characters",
						"dnsName",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with basic keyusage": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Usages:     []internalcmapi.KeyUsage{"signing"},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with multiple keyusage": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Usages:     []internalcmapi.KeyUsage{"signing", "s/mime"},
				},
			},
			a: someAdmissionRequest,
		},
		"invalid certificate with nonexistent keyusage": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Usages:     []internalcmapi.KeyUsage{"nonexistent"},
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("usages").Index(0), internalcmapi.KeyUsage("nonexistent"), "unknown keyusage"),
			},
		},
		"valid certificate with only URI SAN name": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					URIs: []string{
						"foo.bar",
					},
				},
			},
			a: someAdmissionRequest,
		},
		"valid certificate with only email SAN": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					EmailAddresses: []string{"alice@example.com"},
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"invalid certificate with incorrect email": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					EmailAddresses: []string{"alice.example.com"},
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("emailAddresses").Index(0), "alice.example.com", "invalid email address: mail: missing '@' or angle-addr"),
			},
		},
		"invalid certificate with email formatted with name": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					EmailAddresses: []string{"Alice <alice@example.com>"},
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("emailAddresses").Index(0), "Alice <alice@example.com>", "invalid email address: make sure the supplied value only contains the email address itself"),
			},
		},
		"invalid certificate with email formatted with mailto": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					EmailAddresses: []string{"mailto:alice@example.com"},
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("emailAddresses").Index(0), "mailto:alice@example.com", "invalid email address: mail: expected comma"),
			},
		},
		"valid certificate with revision history limit == 1": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:           "abc",
					SecretName:           "abc",
					IssuerRef:            validIssuerRef,
					RevisionHistoryLimit: new(int32(1)),
				},
			},
			a: someAdmissionRequest,
		},
		"invalid certificate with revision history limit < 1": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:           "abc",
					SecretName:           "abc",
					IssuerRef:            validIssuerRef,
					RevisionHistoryLimit: new(int32(0)),
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("revisionHistoryLimit"), int32(0), "must not be less than 1"),
			},
		},
		"valid with empty secretTemplate": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					SecretTemplate: &internalcmapi.CertificateSecretTemplate{
						Annotations: map[string]string{},
						Labels:      map[string]string{},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid with 'CertificateSecretTemplate' labels and annotations": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					SecretTemplate: &internalcmapi.CertificateSecretTemplate{
						Annotations: map[string]string{
							"my-annotation.com/foo": "app=bar",
						},
						Labels: map[string]string{
							"my-label.com/foo": "evn-production",
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"invalid with disallowed 'CertificateSecretTemplate' annotations": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					SecretTemplate: &internalcmapi.CertificateSecretTemplate{
						Annotations: map[string]string{
							"app.com/valid":                          "valid",
							"cert-manager.io/alt-names":              "example.com",
							"cert-manager.io/certificate-name":       "selfsigned-cert",
							"cert-manager.io/allow-direct-injection": "true",
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("secretTemplate", "annotations"), "cert-manager.io/alt-names", "cert-manager.io/* annotations are not allowed"),
				field.Invalid(fldPath.Child("secretTemplate", "annotations"), "cert-manager.io/certificate-name", "cert-manager.io/* annotations are not allowed"),
			},
		},
		"invalid due to too long 'CertificateSecretTemplate' annotations": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					SecretTemplate: &internalcmapi.CertificateSecretTemplate{
						Annotations: map[string]string{
							"app.com/invalid": strings.Repeat("0", maxSecretTemplateAnnotationsBytesLimit),
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.TooLong(fldPath.Child("secretTemplate", "annotations"), "", maxSecretTemplateAnnotationsBytesLimit),
			},
		},
		"invalid due to not allowed 'CertificateSecretTemplate' labels": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					SecretTemplate: &internalcmapi.CertificateSecretTemplate{
						Labels: map[string]string{
							"app.com/invalid-chars": "invalid=chars",
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("secretTemplate", "labels"),
					"invalid=chars", "a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an "+
						"alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?')").
					WithOrigin("format=k8s-label-value"),
			},
		},
		"valid with name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							DNSDomains: []string{"example.com"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a:                             someAdmissionRequest,
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:      "testcn",
					SecretName:      "abc",
					IsCA:            true,
					NameConstraints: &internalcmapi.NameConstraints{},
					IssuerRef:       validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("nameConstraints"), &internalcmapi.NameConstraints{}, "either permitted or excluded must be set"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"valid name constraints with feature gate disabled": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							DNSDomains: []string{"example.com"},
							// The invalid CIDR must not be reported: the feature
							// gate check short-circuits all other nameConstraints
							// validation.
							IPRanges: []string{"10.0.0.0"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Forbidden(
					fldPath.Child("nameConstraints"), "feature gate NameConstraints must be enabled"),
			},
		},
		"valid with name constraints ipRanges": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							IPRanges: []string{"10.0.0.0/8", "192.168.0.0/16", "2001:db8::/32"},
						},
						Excluded: &internalcmapi.NameConstraintItem{
							IPRanges: []string{"172.16.0.0/12", "fd00::/8"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a:                             someAdmissionRequest,
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with name constraints ipRanges": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							IPRanges: []string{"10.0.0.0", "10.0.0.0/8", "not-a-cidr"},
						},
						Excluded: &internalcmapi.NameConstraintItem{
							IPRanges: []string{"2001:db8::/32", "192.168.0.1"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("nameConstraints", "permitted", "ipRanges").Index(0), "10.0.0.0", "invalid CIDR address"),
				field.Invalid(
					fldPath.Child("nameConstraints", "permitted", "ipRanges").Index(2), "not-a-cidr", "invalid CIDR address"),
				field.Invalid(
					fldPath.Child("nameConstraints", "excluded", "ipRanges").Index(1), "192.168.0.1", "invalid CIDR address"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with empty permitted name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Required(fldPath.Child("nameConstraints", "permitted"), "at least one of dnsDomains, ipRanges, emailAddresses or uriDomains must be specified"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with empty dnsDomain in permitted name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							DNSDomains: []string{""},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Required(fldPath.Child("nameConstraints", "permitted", "dnsDomains").Index(0), "must not be empty"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with non-IA5 dnsDomain in permitted name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							DNSDomains: []string{"exämple.com"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("nameConstraints", "permitted", "dnsDomains").Index(0), "exämple.com", "must contain only IA5 characters"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with empty emailAddress in permitted name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							EmailAddresses: []string{""},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Required(fldPath.Child("nameConstraints", "permitted", "emailAddresses").Index(0), "must not be empty"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"invalid with empty uriDomain in excluded name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Excluded: &internalcmapi.NameConstraintItem{
							URIDomains: []string{""},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Required(fldPath.Child("nameConstraints", "excluded", "uriDomains").Index(0), "must not be empty"),
			},
			nameConstraintsFeatureEnabled: true,
		},
		"valid with dns, email and uri name constraints": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IsCA:       true,
					NameConstraints: &internalcmapi.NameConstraints{
						Permitted: &internalcmapi.NameConstraintItem{
							DNSDomains:     []string{"example.com"},
							EmailAddresses: []string{"example.com"},
							URIDomains:     []string{".example.com"},
						},
					},
					IssuerRef: validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			nameConstraintsFeatureEnabled: true,
		},
		"signature algorithm SHA+RSA allowed for empty key (RSA)": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:         "testcn",
					SecretName:         "abc",
					IssuerRef:          validIssuerRef,
					SignatureAlgorithm: internalcmapi.SHA256WithRSA,
				},
			},
		},
		"signature algorithm SHA+RSA allowed for RSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
						Size:      3072,
					},
					SignatureAlgorithm: internalcmapi.SHA256WithRSA,
				},
			},
		},
		"signature algorithm SHA+RSA not allowed for ECDSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.SHA256WithRSA,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("signatureAlgorithm"), internalcmapi.SHA256WithRSA,
					"for key algorithm ECDSA the allowed signature algorithms are [ECDSAWithSHA256 ECDSAWithSHA384 ECDSAWithSHA512]"),
			},
		},
		"signature algorithm SHA+ECDSA allowed for ECDSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.ECDSAWithSHA256,
				},
			},
		},
		"signature algorithm SHA+ECDSA not allowed for RSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.ECDSAWithSHA256,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("signatureAlgorithm"), internalcmapi.ECDSAWithSHA256,
					"for key algorithm RSA the allowed signature algorithms are [SHA256WithRSA SHA384WithRSA SHA512WithRSA]"),
			},
		},
		"signature algorithm Ed25519 not allowed for RSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.RSAKeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.PureEd25519,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("signatureAlgorithm"), internalcmapi.PureEd25519,
					"for key algorithm RSA the allowed signature algorithms are [SHA256WithRSA SHA384WithRSA SHA512WithRSA]"),
			},
		},
		"signature algorithm Ed25519 not allowed for ECDSA key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.ECDSAKeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.PureEd25519,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("signatureAlgorithm"), internalcmapi.PureEd25519,
					"for key algorithm ECDSA the allowed signature algorithms are [ECDSAWithSHA256 ECDSAWithSHA384 ECDSAWithSHA512]"),
			},
		},
		"signature algorithm Ed25519 allowed for Ed25519 key": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						Algorithm: internalcmapi.Ed25519KeyAlgorithm,
					},
					SignatureAlgorithm: internalcmapi.PureEd25519,
				},
			},
		},
		"explicit rotation policy": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						RotationPolicy: internalcmapi.RotationPolicyNever,
					},
				},
			},
		},
		"invalid windows when renewal policy is disabled": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						RotationPolicy: internalcmapi.RotationPolicyNever,
					},
					Renewal: &internalcmapi.CertificateRenewal{
						Policy: internalcmapi.Disabled,
						Windows: []internalcmapi.CertificateRenewalWindows{
							{
								WindowDuration: &metav1.Duration{Duration: time.Hour * 2},
								Cron:           "0 12 * * *",
							},
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("renewal", "windows"), "windows cannot be set when `renewal.policy` is set to Disabled"),
			},
		},
		"valid renewal config with single window": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						RotationPolicy: internalcmapi.RotationPolicyNever,
					},
					Renewal: &internalcmapi.CertificateRenewal{
						Policy: internalcmapi.RenewBefore,
						Windows: []internalcmapi.CertificateRenewalWindows{
							{
								WindowDuration: &metav1.Duration{Duration: time.Hour * 2},
								Cron:           "0 12 * * *",
							},
						},
					},
				},
			},
		},
		"invalid renewal window with zero windowDuration": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						RotationPolicy: internalcmapi.RotationPolicyNever,
					},
					Renewal: &internalcmapi.CertificateRenewal{
						Policy: internalcmapi.RenewBefore,
						Windows: []internalcmapi.CertificateRenewalWindows{
							{
								WindowDuration: &metav1.Duration{Duration: 0},
								Cron:           "0 12 * * *",
							},
						},
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("renewal", "windows").Index(0).Child("windowDuration"), "0s", "windowDuration must be greater than 0"),
			},
		},
		"invalid renewal cron with timezone prefix and no schedule": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					PrivateKey: &internalcmapi.CertificatePrivateKey{
						RotationPolicy: internalcmapi.RotationPolicyNever,
					},
					Renewal: &internalcmapi.CertificateRenewal{
						Policy: internalcmapi.RenewBefore,
						Windows: []internalcmapi.CertificateRenewalWindows{
							{
								WindowDuration: &metav1.Duration{Duration: time.Hour * 2},
								Cron:           "CRON_TZ=UTC",
							},
						},
					},
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("renewal", "windows").Index(0).Child("cron"), "CRON_TZ=UTC", "invalid cron syntax: failed to parse cron spec 'CRON_TZ=UTC': expected timezone prefix to be followed by a cron spec: CRON_TZ=UTC. cron needs to follow: cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow"),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.NameConstraints, s.nameConstraintsFeatureEnabled)
			errs, warnings := ValidateCertificate(s.a, s.cfg)
			assert.ElementsMatch(t, errs, s.errs)
			assert.Empty(t, warnings)
		})
	}
}

func TestValidateUpdateCertificatePreservesLegacyRenewBeforePercentageOnUnchangedUpdate(t *testing.T) {
	oldCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			Duration:              &metav1.Duration{Duration: time.Hour},
			RenewBeforePercentage: new(int32(5)),
			CommonName:            "testcn",
			SecretName:            "abc",
			IssuerRef:             validIssuerRef,
		},
	}
	newCert := &internalcmapi.Certificate{Spec: oldCert.Spec}

	errs, warnings := ValidateUpdateCertificate(&admissionv1.AdmissionRequest{
		Operation:   admissionv1.Update,
		SubResource: "status",
	}, oldCert, newCert)

	assert.Empty(t, errs)
	assert.Empty(t, warnings)
}

func TestValidateUpdateCertificateDuplicateSANs(t *testing.T) {
	fldPath := field.NewPath("spec")
	cert := func(dnsNames, ipAddresses []string) *internalcmapi.Certificate {
		return &internalcmapi.Certificate{
			Spec: internalcmapi.CertificateSpec{
				DNSNames:    dnsNames,
				IPAddresses: ipAddresses,
				SecretName:  "abc",
				IssuerRef:   validIssuerRef,
			},
		}
	}

	tests := map[string]struct {
		oldCert     *internalcmapi.Certificate
		newCert     *internalcmapi.Certificate
		subResource string
		errs        []*field.Error
	}{
		"unchanged duplicate dnsNames on status update are allowed": {
			oldCert:     cert([]string{"a.example.com", "a.example.com"}, nil),
			newCert:     cert([]string{"a.example.com", "a.example.com"}, nil),
			subResource: "status",
		},
		"unchanged duplicate ipAddresses on update are allowed": {
			oldCert: cert(nil, []string{"127.0.0.1", "127.0.0.1"}),
			newCert: cert(nil, []string{"127.0.0.1", "127.0.0.1"}),
		},
		"unchanged equivalent IPv6 spellings on update are allowed": {
			oldCert: cert(nil, []string{"2001:db8::1", "2001:db8:0:0:0:0:0:1"}),
			newCert: cert(nil, []string{"2001:db8::1", "2001:db8:0:0:0:0:0:1"}),
		},
		"introducing duplicate dnsNames on update is rejected": {
			oldCert: cert([]string{"a.example.com"}, nil),
			newCert: cert([]string{"a.example.com", "a.example.com"}, nil),
			errs: []*field.Error{
				field.Duplicate(fldPath.Child("dnsNames").Index(1), "a.example.com"),
			},
		},
		"introducing duplicate ipAddresses on update is rejected": {
			oldCert: cert(nil, []string{"127.0.0.1"}),
			newCert: cert(nil, []string{"127.0.0.1", "127.0.0.1"}),
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ipAddresses").Index(1), "127.0.0.1", "duplicates ipAddresses[0]"),
			},
		},
		"changing ipAddresses to equivalent IPv6 spellings on update is rejected": {
			oldCert: cert(nil, []string{"2001:db8::1"}),
			newCert: cert(nil, []string{"2001:db8::1", "2001:db8:0:0:0:0:0:1"}),
			errs: []*field.Error{
				field.Invalid(fldPath.Child("ipAddresses").Index(1), "2001:db8:0:0:0:0:0:1", "duplicates ipAddresses[0]"),
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			errs, warnings := ValidateUpdateCertificate(&admissionv1.AdmissionRequest{
				Operation:   admissionv1.Update,
				SubResource: test.subResource,
			}, test.oldCert, test.newCert)
			assert.ElementsMatch(t, test.errs, errs)
			assert.Empty(t, warnings)
		})
	}
}

func TestValidateUpdateCertificateRejectsChangedRenewBeforePercentageBelowMinimum(t *testing.T) {
	fldPath := field.NewPath("spec")
	oldCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			Duration:              &metav1.Duration{Duration: time.Hour},
			RenewBeforePercentage: new(int32(5)),
			CommonName:            "testcn",
			SecretName:            "abc",
			IssuerRef:             validIssuerRef,
		},
	}
	newCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			Duration:              &metav1.Duration{Duration: time.Hour},
			RenewBeforePercentage: new(int32(6)),
			CommonName:            "testcn",
			SecretName:            "abc",
			IssuerRef:             validIssuerRef,
		},
	}

	errs, warnings := ValidateUpdateCertificate(someAdmissionRequest, oldCert, newCert)

	assert.ElementsMatch(t, []*field.Error{
		field.Invalid(fldPath.Child("renewBeforePercentage"), int32(6), fmt.Sprintf("certificate renewBeforePercentage must result in a renewBefore of at least %s; 6%% of %s is %s", cmapi.MinimumRenewBefore, time.Hour, time.Minute*3+time.Second*36)),
	}, errs)
	assert.Empty(t, warnings)
}

func TestValidateCertificateMLDSA(t *testing.T) {
	fldPath := field.NewPath("spec")
	mldsaCert := func(size int, sigAlg internalcmapi.SignatureAlgorithm, usages ...internalcmapi.KeyUsage) *internalcmapi.Certificate {
		return &internalcmapi.Certificate{
			Spec: internalcmapi.CertificateSpec{
				CommonName:         "testcn",
				SecretName:         "abc",
				IssuerRef:          validIssuerRef,
				SignatureAlgorithm: sigAlg,
				Usages:             usages,
				PrivateKey: &internalcmapi.CertificatePrivateKey{
					Algorithm: internalcmapi.MLDSAKeyAlgorithm,
					Size:      size,
				},
			},
		}
	}
	gateErr := field.Forbidden(fldPath.Child("privateKey", "algorithm"), "MLDSA requires the MLDSAPrivateKeys feature gate to be enabled")

	scenarios := map[string]struct {
		cfg            *internalcmapi.Certificate
		featureEnabled bool
		errs           []*field.Error
	}{
		"valid ML-DSA certificate with defaulted size and usages": {
			cfg:            mldsaCert(0, ""),
			featureEnabled: true,
		},
		"valid ML-DSA-44 certificate": {
			cfg:            mldsaCert(44, ""),
			featureEnabled: true,
		},
		"valid ML-DSA-65 certificate": {
			cfg:            mldsaCert(65, ""),
			featureEnabled: true,
		},
		"valid ML-DSA-87 certificate with allowed usages": {
			cfg:            mldsaCert(87, "", internalcmapi.UsageDigitalSignature, internalcmapi.UsageCertSign, internalcmapi.UsageServerAuth),
			featureEnabled: true,
		},
		"ML-DSA certificate with feature gate disabled": {
			cfg:  mldsaCert(0, ""),
			errs: []*field.Error{gateErr},
		},
		"ML-DSA certificate with unsupported size": {
			cfg:            mldsaCert(256, ""),
			featureEnabled: true,
			errs: []*field.Error{
				field.NotSupported(fldPath.Child("privateKey", "size"), 256, []string{"44", "65", "87"}),
			},
		},
		"ML-DSA certificate with negative size": {
			cfg:            mldsaCert(-1, ""),
			featureEnabled: true,
			errs: []*field.Error{
				field.NotSupported(fldPath.Child("privateKey", "size"), -1, []string{"44", "65", "87"}),
			},
		},
		"ML-DSA certificate with signature algorithm": {
			cfg:            mldsaCert(0, internalcmapi.PureEd25519),
			featureEnabled: true,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("signatureAlgorithm"), internalcmapi.PureEd25519, "must not be set for key algorithm MLDSA: the signature algorithm follows from the key's parameter set"),
			},
		},
		"ML-DSA certificate with forbidden usages": {
			cfg: mldsaCert(0, "",
				internalcmapi.UsageDigitalSignature,
				internalcmapi.UsageKeyEncipherment,
				internalcmapi.UsageDataEncipherment,
				internalcmapi.UsageKeyAgreement,
				internalcmapi.UsageEncipherOnly,
				internalcmapi.UsageDecipherOnly,
			),
			featureEnabled: true,
			errs: []*field.Error{
				field.Invalid(fldPath.Child("usages").Index(1), internalcmapi.UsageKeyEncipherment, "not allowed for ML-DSA keys (RFC 9881)"),
				field.Invalid(fldPath.Child("usages").Index(2), internalcmapi.UsageDataEncipherment, "not allowed for ML-DSA keys (RFC 9881)"),
				field.Invalid(fldPath.Child("usages").Index(3), internalcmapi.UsageKeyAgreement, "not allowed for ML-DSA keys (RFC 9881)"),
				field.Invalid(fldPath.Child("usages").Index(4), internalcmapi.UsageEncipherOnly, "not allowed for ML-DSA keys (RFC 9881)"),
				field.Invalid(fldPath.Child("usages").Index(5), internalcmapi.UsageDecipherOnly, "not allowed for ML-DSA keys (RFC 9881)"),
			},
		},
		"ML-DSA certificate with forbidden usages and feature gate disabled": {
			cfg: mldsaCert(0, "", internalcmapi.UsageKeyEncipherment),
			errs: []*field.Error{
				gateErr,
				field.Invalid(fldPath.Child("usages").Index(0), internalcmapi.UsageKeyEncipherment, "not allowed for ML-DSA keys (RFC 9881)"),
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.MLDSAPrivateKeys, s.featureEnabled)
			errs, warnings := ValidateCertificate(someAdmissionRequest, s.cfg)
			assert.ElementsMatch(t, errs, s.errs)
			assert.Empty(t, warnings)
		})
	}
}

func TestValidateUpdateCertificateMLDSA(t *testing.T) {
	fldPath := field.NewPath("spec")
	certWithAlgorithm := func(algorithm internalcmapi.PrivateKeyAlgorithm) *internalcmapi.Certificate {
		return &internalcmapi.Certificate{
			Spec: internalcmapi.CertificateSpec{
				CommonName: "testcn",
				SecretName: "abc",
				IssuerRef:  validIssuerRef,
				PrivateKey: &internalcmapi.CertificatePrivateKey{
					Algorithm: algorithm,
				},
			},
		}
	}
	gateErr := field.Forbidden(fldPath.Child("privateKey", "algorithm"), "MLDSA requires the MLDSAPrivateKeys feature gate to be enabled")

	scenarios := map[string]struct {
		old, new       *internalcmapi.Certificate
		a              *admissionv1.AdmissionRequest
		featureEnabled bool
		errs           []*field.Error
	}{
		"existing ML-DSA certificate can be updated with feature gate disabled": {
			old: certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			new: func() *internalcmapi.Certificate {
				crt := certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm)
				crt.Spec.CommonName = "updated"
				return crt
			}(),
			a: someAdmissionRequest,
		},
		"existing ML-DSA certificate status can be updated with feature gate disabled": {
			old: certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			new: certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			a: &admissionv1.AdmissionRequest{
				Operation:   admissionv1.Update,
				SubResource: "status",
			},
		},
		"certificate can't be changed to ML-DSA with feature gate disabled": {
			old:  certWithAlgorithm(internalcmapi.ECDSAKeyAlgorithm),
			new:  certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			a:    someAdmissionRequest,
			errs: []*field.Error{gateErr},
		},
		"certificate can be changed to ML-DSA with feature gate enabled": {
			old:            certWithAlgorithm(internalcmapi.ECDSAKeyAlgorithm),
			new:            certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			a:              someAdmissionRequest,
			featureEnabled: true,
		},
		"certificate can be changed from ML-DSA with feature gate disabled": {
			old: certWithAlgorithm(internalcmapi.MLDSAKeyAlgorithm),
			new: certWithAlgorithm(internalcmapi.ECDSAKeyAlgorithm),
			a:   someAdmissionRequest,
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.MLDSAPrivateKeys, s.featureEnabled)
			errs, warnings := ValidateUpdateCertificate(s.a, s.old, s.new)
			assert.ElementsMatch(t, errs, s.errs)
			assert.Empty(t, warnings)
		})
	}
}

func TestValidateUpdateCertificateAllowsLegacyZeroWindowDurationOnUnchangedUpdate(t *testing.T) {
	oldCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			CommonName: "testcn",
			SecretName: "abc",
			IssuerRef:  validIssuerRef,
			Renewal: &internalcmapi.CertificateRenewal{
				Policy: internalcmapi.RenewBefore,
				Windows: []internalcmapi.CertificateRenewalWindows{
					{
						WindowDuration: &metav1.Duration{Duration: 0},
						Cron:           "* * * * *",
					},
				},
			},
		},
	}
	newCert := &internalcmapi.Certificate{Spec: oldCert.Spec}

	errs, warnings := ValidateUpdateCertificate(&admissionv1.AdmissionRequest{
		Operation:   admissionv1.Update,
		SubResource: "status",
	}, oldCert, newCert)

	assert.Empty(t, errs)
	assert.Empty(t, warnings)
}

func TestValidateUpdateCertificateRejectsChangedRenewalWithZeroWindowDuration(t *testing.T) {
	fldPath := field.NewPath("spec")
	oldCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			CommonName: "testcn",
			SecretName: "abc",
			IssuerRef:  validIssuerRef,
			Renewal: &internalcmapi.CertificateRenewal{
				Policy: internalcmapi.RenewBefore,
				Windows: []internalcmapi.CertificateRenewalWindows{
					{
						WindowDuration: &metav1.Duration{Duration: 0},
						Cron:           "* * * * *",
					},
				},
			},
		},
	}
	newCert := &internalcmapi.Certificate{
		Spec: internalcmapi.CertificateSpec{
			CommonName: "testcn",
			SecretName: "abc",
			IssuerRef:  validIssuerRef,
			Renewal: &internalcmapi.CertificateRenewal{
				Policy: internalcmapi.RenewBefore,
				Windows: []internalcmapi.CertificateRenewalWindows{
					{
						WindowDuration: &metav1.Duration{Duration: 0},
						Cron:           "*/5 * * * *",
					},
				},
			},
		},
	}

	errs, warnings := ValidateUpdateCertificate(someAdmissionRequest, oldCert, newCert)

	assert.ElementsMatch(t, []*field.Error{
		field.Invalid(fldPath.Child("renewal", "windows").Index(0).Child("windowDuration"), "0s", "windowDuration must be greater than 0"),
	}, errs)
	assert.Empty(t, warnings)
}

func TestValidateDuration(t *testing.T) {
	usefulDurations := map[string]*metav1.Duration{
		"one second":  {Duration: time.Second},
		"ten minutes": {Duration: time.Minute * 10},
		"half hour":   {Duration: time.Minute * 30},
		"one hour":    {Duration: time.Hour},
		"one month":   {Duration: time.Hour * 24 * 30},
		"half year":   {Duration: time.Hour * 24 * 180},
		"one year":    {Duration: time.Hour * 24 * 365},
		"ten years":   {Duration: time.Hour * 24 * 365 * 10},
	}

	fldPath := field.NewPath("spec")
	scenarios := map[string]struct {
		cfg  *internalcmapi.Certificate
		errs []*field.Error
	}{
		"default duration and renewBefore": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
		},
		"valid duration and renewBefore": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:    usefulDurations["one year"],
					RenewBefore: usefulDurations["half year"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
		},
		"unset duration, valid renewBefore for default": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBefore: usefulDurations["one month"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
		},
		"unset renewBefore, valid duration for default": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:   usefulDurations["one year"],
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
				},
			},
		},
		"renewBefore is bigger than the default duration": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBefore: usefulDurations["ten years"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBefore"), usefulDurations["ten years"].Duration, fmt.Sprintf("certificate duration %s must be greater than renewBefore %s", cmapi.DefaultCertificateDuration, usefulDurations["ten years"].Duration))},
		},
		"renewBefore is bigger than the duration": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:    usefulDurations["one month"],
					RenewBefore: usefulDurations["one year"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBefore"), usefulDurations["one year"].Duration, fmt.Sprintf("certificate duration %s must be greater than renewBefore %s", usefulDurations["one month"].Duration, usefulDurations["one year"].Duration))},
		},
		"renewBefore is less than the minimum permitted value": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBefore: usefulDurations["one second"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBefore"), usefulDurations["one second"].Duration, fmt.Sprintf("certificate renewBefore must be greater than %s", cmapi.MinimumRenewBefore))},
		},
		"renewBefore and renewBeforePercentage both set": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBefore:           usefulDurations["one month"],
					RenewBeforePercentage: new(int32(95)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(fldPath.Child("renewBefore"), usefulDurations["one month"].Duration, "renewBefore and renewBeforePercentage are mutually exclusive and cannot both be set"),
				field.Invalid(fldPath.Child("renewBeforePercentage"), int32(95), "renewBefore and renewBeforePercentage are mutually exclusive and cannot both be set"),
			},
		},
		"valid duration and renewBeforePercentage": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              usefulDurations["one year"],
					RenewBeforePercentage: new(int32(95)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		"unset duration, valid renewBeforePercentage for default": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBeforePercentage: new(int32(95)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		"renewBeforePercentage of zero is outside the allowed range": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBeforePercentage: new(int32(0)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBeforePercentage"), int32(0), "must be an integer in the range (0,100)")},
		},
		"renewBeforePercentage of one hundred is outside the allowed range": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBeforePercentage: new(int32(100)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBeforePercentage"), int32(100), "must be an integer in the range (0,100)")},
		},
		"negative renewBeforePercentage is outside the allowed range": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBeforePercentage: new(int32(-5)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBeforePercentage"), int32(-5), "must be an integer in the range (0,100)")},
		},
		"renewBeforePercentage over one hundred is outside the allowed range": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					RenewBeforePercentage: new(int32(150)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBeforePercentage"), int32(150), "must be an integer in the range (0,100)")},
		},
		"renewBeforePercentage resulting in exactly the minimum renewBefore is accepted": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              &metav1.Duration{Duration: time.Hour*8 + time.Minute*20},
					RenewBeforePercentage: new(int32(1)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		// The effective renewBefore is duration * percentage / 100. A small
		// percentage that results in a renewBefore below the 5 minute minimum
		// must be rejected: 1h * 5% = 3m < 5m.
		"small renewBeforePercentage resulting in a renewBefore below the minimum is rejected": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              &metav1.Duration{Duration: time.Hour},
					RenewBeforePercentage: new(int32(5)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("renewBeforePercentage"), int32(5), fmt.Sprintf("certificate renewBeforePercentage must result in a renewBefore of at least %s; 5%% of %s is %s", cmapi.MinimumRenewBefore, time.Hour, time.Minute*3))},
		},
		// A large percentage yields a large, valid renewBefore and must be
		// accepted: 1h * 95% = 57m, which is above the minimum and below the
		// duration.
		"large renewBeforePercentage resulting in a valid renewBefore is accepted": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              &metav1.Duration{Duration: time.Hour},
					RenewBeforePercentage: new(int32(95)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		"duration is less than the minimum permitted value": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:    usefulDurations["half hour"],
					RenewBefore: usefulDurations["ten minutes"],
					CommonName:  "testcn",
					SecretName:  "abc",
					IssuerRef:   validIssuerRef,
				},
			},
			errs: []*field.Error{field.Invalid(fldPath.Child("duration"), usefulDurations["half hour"].Duration, fmt.Sprintf("certificate duration must be greater than %s", cmapi.MinimumCertificateDuration))},
		},
		"renewBeforePercentage=1 with 10-year duration is accepted": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              usefulDurations["ten years"],
					RenewBeforePercentage: new(int32(1)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		// Regression tests for int64 overflow: duration * pct can overflow int64
		// for long durations with a large renewBeforePercentage.
		"renewBeforePercentage=99 with 10-year duration does not overflow int64": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              usefulDurations["ten years"],
					RenewBeforePercentage: new(int32(99)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
		"renewBeforePercentage=99 with 3-year duration does not overflow int64": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Duration:              &metav1.Duration{Duration: time.Hour * 24 * 365 * 3},
					RenewBeforePercentage: new(int32(99)),
					CommonName:            "testcn",
					SecretName:            "abc",
					IssuerRef:             validIssuerRef,
				},
			},
		},
	}
	for n, s := range scenarios {
		t.Run(n, func(t *testing.T) {
			errs := ValidateDuration(&s.cfg.Spec, fldPath)
			assert.ElementsMatch(t, errs, s.errs)
		})
	}
}

func Test_validateDNSNames(t *testing.T) {
	fldPath := field.NewPath("spec")
	tests := map[string]struct {
		crt    *internalcmapi.CertificateSpec
		oldCrt *internalcmapi.CertificateSpec
		expErr field.ErrorList
	}{
		"if unique dnsNames defined, expect no error": {
			crt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "www.example.com"},
			},
		},
		"if duplicate dnsNames defined, expect error": {
			crt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "www.example.com", "example.com"},
			},
			expErr: field.ErrorList{
				field.Duplicate(fldPath.Child("dnsNames").Index(2), "example.com"),
			},
		},
		"if multiple duplicate dnsNames defined, expect error for each later occurrence": {
			crt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "example.com", "other.example.com", "example.com"},
			},
			expErr: field.ErrorList{
				field.Duplicate(fldPath.Child("dnsNames").Index(1), "example.com"),
				field.Duplicate(fldPath.Child("dnsNames").Index(3), "example.com"),
			},
		},
		"if dnsNames unchanged on update including duplicates, expect no error": {
			crt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "example.com"},
			},
			oldCrt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "example.com"},
			},
		},
		"if dnsNames change to introduce duplicates on update, expect error": {
			crt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com", "example.com"},
			},
			oldCrt: &internalcmapi.CertificateSpec{
				DNSNames: []string{"example.com"},
			},
			expErr: field.ErrorList{
				field.Duplicate(fldPath.Child("dnsNames").Index(1), "example.com"),
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotErr := validateDNSNames(test.crt, test.oldCrt, fldPath)
			assert.ElementsMatch(t, test.expErr, gotErr)
		})
	}
}

func Test_validateIPAddresses(t *testing.T) {
	fldPath := field.NewPath("spec")
	tests := map[string]struct {
		crt    *internalcmapi.CertificateSpec
		oldCrt *internalcmapi.CertificateSpec
		expErr field.ErrorList
	}{
		"if unique ipAddresses defined, expect no error": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "10.0.0.1", "2001:db8::1"},
			},
		},
		"if invalid ipAddress defined, expect error": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"blah"},
			},
			expErr: field.ErrorList{
				field.Invalid(fldPath.Child("ipAddresses").Index(0), "blah", "invalid IP address"),
			},
		},
		"if duplicate ipAddresses defined, expect error": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "10.0.0.1", "127.0.0.1"},
			},
			expErr: field.ErrorList{
				field.Invalid(fldPath.Child("ipAddresses").Index(2), "127.0.0.1", "duplicates ipAddresses[0]"),
			},
		},
		"if equivalent IPv6 spellings defined, expect error naming first index": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"2001:db8::1", "2001:db8:0:0:0:0:0:1"},
			},
			expErr: field.ErrorList{
				field.Invalid(fldPath.Child("ipAddresses").Index(1), "2001:db8:0:0:0:0:0:1", "duplicates ipAddresses[0]"),
			},
		},
		"if equivalent IPv6 spellings including uppercase defined, expect error naming first index": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"2001:DB8::1", "::1", "2001:db8:0:0:0:0:0:1"},
			},
			expErr: field.ErrorList{
				field.Invalid(fldPath.Child("ipAddresses").Index(2), "2001:db8:0:0:0:0:0:1", "duplicates ipAddresses[0]"),
			},
		},
		"if ipAddresses unchanged on update including duplicates, expect no error": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "127.0.0.1"},
			},
			oldCrt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "127.0.0.1"},
			},
		},
		"if ipAddresses change to introduce duplicates on update, expect error": {
			crt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "10.0.0.1", "127.0.0.1"},
			},
			oldCrt: &internalcmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1", "10.0.0.1"},
			},
			expErr: field.ErrorList{
				field.Invalid(fldPath.Child("ipAddresses").Index(2), "127.0.0.1", "duplicates ipAddresses[0]"),
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotErr := validateIPAddresses(test.crt, test.oldCrt, fldPath)
			assert.ElementsMatch(t, test.expErr, gotErr)
		})
	}
}

func Test_validateAdditionalOutputFormats(t *testing.T) {
	tests := map[string]struct {
		spec   *internalcmapi.CertificateSpec
		expErr field.ErrorList
	}{
		"if no formats defined, expect no error": {
			spec: &internalcmapi.CertificateSpec{
				AdditionalOutputFormats: []internalcmapi.CertificateAdditionalOutputFormat{},
			},
			expErr: nil,
		},
		"if single format defined, expect no error": {
			spec: &internalcmapi.CertificateSpec{
				AdditionalOutputFormats: []internalcmapi.CertificateAdditionalOutputFormat{
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
				},
			},
			expErr: nil,
		},
		"if multiple unique formats defined, expect no error": {
			spec: &internalcmapi.CertificateSpec{
				AdditionalOutputFormats: []internalcmapi.CertificateAdditionalOutputFormat{
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
					{Type: internalcmapi.CertificateOutputFormatType("bar")},
					{Type: internalcmapi.CertificateOutputFormatType("random")},
				},
			},
			expErr: nil,
		},
		"if multiple formats defined but 2 non-unique, expect error": {
			spec: &internalcmapi.CertificateSpec{
				AdditionalOutputFormats: []internalcmapi.CertificateAdditionalOutputFormat{
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
					{Type: internalcmapi.CertificateOutputFormatType("bar")},
					{Type: internalcmapi.CertificateOutputFormatType("random")},
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
				},
			},
			expErr: field.ErrorList{
				field.Duplicate(field.NewPath("spec", "additionalOutputFormats").Key("type"), "foo"),
			},
		},
		"if multiple formats defined but multiple non-unique, expect error": {
			spec: &internalcmapi.CertificateSpec{
				AdditionalOutputFormats: []internalcmapi.CertificateAdditionalOutputFormat{
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
					{Type: internalcmapi.CertificateOutputFormatType("bar")},
					{Type: internalcmapi.CertificateOutputFormatType("random")},
					{Type: internalcmapi.CertificateOutputFormatType("random")},
					{Type: internalcmapi.CertificateOutputFormatType("foo")},
					{Type: internalcmapi.CertificateOutputFormatType("bar")},
					{Type: internalcmapi.CertificateOutputFormatType("bar")},
					{Type: internalcmapi.CertificateOutputFormatType("123")},
					{Type: internalcmapi.CertificateOutputFormatType("456")},
				},
			},
			expErr: field.ErrorList{
				field.Duplicate(field.NewPath("spec", "additionalOutputFormats").Key("type"), "random"),
				field.Duplicate(field.NewPath("spec", "additionalOutputFormats").Key("type"), "foo"),
				field.Duplicate(field.NewPath("spec", "additionalOutputFormats").Key("type"), "bar"),
				field.Duplicate(field.NewPath("spec", "additionalOutputFormats").Key("type"), "bar"),
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gotErr := validateAdditionalOutputFormats(test.spec, field.NewPath("spec"))
			assert.Equal(t, test.expErr, gotErr)
		})
	}
}

func Test_validateLiteralSubject(t *testing.T) {
	fldPath := field.NewPath("spec")
	tests := map[string]struct {
		featureEnabled bool
		cfg            *internalcmapi.Certificate
		a              *admissionv1.AdmissionRequest
		errs           []*field.Error
	}{
		"featureGate should be enabled to use literalSubject": {
			featureEnabled: false,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "CN=testcn",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("literalSubject"), "Feature gate LiteralCertificateSubject must be enabled on both webhook and controller to use the alpha `literalSubject` field"),
			},
			a: someAdmissionRequest,
		},
		"valid with only `literalSubject` and no `Subject`  or `CommonName` provided": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "CN=testcn",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid with only `literalSubject` and only a `Subject.SerialNumber` provided": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Subject:        &internalcmapi.X509Subject{SerialNumber: "1"},
					LiteralSubject: "CN=testcn",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("subject"),
					&internalcmapi.X509Subject{SerialNumber: "1"}, "When providing a `LiteralSubject` no `Subject` properties may be provided."),
			},
			a: someAdmissionRequest,
		},
		"valid with a `literalSubject` containing CN with special characters, multiple DC and well-known rfc4514 and rfc5280 RDN OIDs": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "CN=James \\\"Jim\\\" Smith\\, III,DC=dc,DC=net,UID=jamessmith,STREET=La Rambla,L=Barcelona,C=Spain,O=Acme,OU=IT,OU=Admins",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"valid with a `literalSubject` using lowercase attribute type names": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "cn=testcn,ou=IT,o=Acme,c=US",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
		},
		"invalid with a `literalSubject` without CN and no dnsNames, ipAddresses, or emailAddress": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "O=SomeCorp",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(fldPath, "", "at least one of commonName (from the commonName field or from a literalSubject), dnsNames, emailSANs, ipAddresses, otherNames, or uriSANs must be set"),
			},
		},
		"invalid with a `literalSubject` and any `Subject` other than serialNumber": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					Subject:        &internalcmapi.X509Subject{Organizations: []string{"US"}},
					LiteralSubject: "CN=testcn",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("subject"),
					&internalcmapi.X509Subject{Organizations: []string{"US"}}, "When providing a `LiteralSubject` no `Subject` properties may be provided."),
			},
		},
		"invalid with a `literalSubject` and a `commonName`": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName:     "testcn",
					LiteralSubject: "CN=testcn",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("commonName"),
					"testcn", "When providing a `LiteralSubject` no `commonName` may be provided."),
			},
		},
		"invalid with an unknown OID": {
			featureEnabled: true,
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					LiteralSubject: "C=O,B=TX,CN=foo",
					SecretName:     "abc",
					IssuerRef:      validIssuerRef,
				},
			},
			a: someAdmissionRequest,
			errs: []*field.Error{
				field.Invalid(
					fldPath.Child("literalSubject"),
					"C=O,B=TX,CN=foo", "Literal subject contains unrecognized key with value [TX]"),
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.LiteralCertificateSubject, test.featureEnabled)
			errs, warnings := ValidateCertificate(test.a, test.cfg)
			assert.ElementsMatch(t, errs, test.errs)
			assert.Empty(t, warnings)
		})
	}
}

func Test_validateKeystores(t *testing.T) {
	emptyString := ""
	keystorePassword := "changeit"

	fldPath := field.NewPath("spec")
	tests := map[string]struct {
		cfg  *internalcmapi.Certificate
		a    *admissionv1.AdmissionRequest
		errs []*field.Error
	}{
		"JKS PasswordSecretRef and Password are mutually exclusive": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						JKS: &internalcmapi.JKSKeystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret",
								},
							},
							Password: &keystorePassword,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "jks"), fmt.Sprintf(keystoresMutuallyExclusivePasswordsFmt, "JKS")),
			},
			a: someAdmissionRequest,
		},
		"JKS one of PasswordSecretRef / Password is required (nil password)": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						JKS: &internalcmapi.JKSKeystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{},
							Password:          nil,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "jks"), fmt.Sprintf(keystoresPasswordRequiredFmt, "JKS")),
			},
			a: someAdmissionRequest,
		},
		"JKS one of PasswordSecretRef / Password is required (empty strings)": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						JKS: &internalcmapi.JKSKeystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "",
								},
							},
							Password: &emptyString,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "jks", "password"), fmt.Sprintf(keystoresLiteralPasswordMustNotBeEmptyFmt, "JKS")),
			},
			a: someAdmissionRequest,
		},
		"PKCS12 PasswordSecretRef and Password are mutually exclusive": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						PKCS12: &internalcmapi.PKCS12Keystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "secret",
								},
							},
							Password: &keystorePassword,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "pkcs12"), fmt.Sprintf(keystoresMutuallyExclusivePasswordsFmt, "PKCS#12")),
			},
			a: someAdmissionRequest,
		},
		"PKCS12 one of PasswordSecretRef / Password is required (nil password)": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						PKCS12: &internalcmapi.PKCS12Keystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{},
							Password:          nil,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "pkcs12"), fmt.Sprintf(keystoresPasswordRequiredFmt, "PKCS#12")),
			},
			a: someAdmissionRequest,
		},
		"PKCS12 one of PasswordSecretRef / Password is required (empty strings)": {
			cfg: &internalcmapi.Certificate{
				Spec: internalcmapi.CertificateSpec{
					CommonName: "testcn",
					SecretName: "abc",
					IssuerRef:  validIssuerRef,
					Keystores: &internalcmapi.CertificateKeystores{
						PKCS12: &internalcmapi.PKCS12Keystore{
							PasswordSecretRef: cmmeta.SecretKeySelector{
								LocalObjectReference: cmmeta.LocalObjectReference{
									Name: "",
								},
							},
							Password: &emptyString,
						},
					},
				},
			},
			errs: []*field.Error{
				field.Forbidden(fldPath.Child("keystores", "pkcs12", "password"), fmt.Sprintf(keystoresLiteralPasswordMustNotBeEmptyFmt, "PKCS#12")),
			},
			a: someAdmissionRequest,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			errs, warnings := ValidateCertificate(test.a, test.cfg)
			assert.ElementsMatch(t, errs, test.errs)
			assert.Empty(t, warnings)
		})
	}
}
