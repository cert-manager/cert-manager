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

package pki_test

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/cert-manager/cert-manager/test/unit/gen"
)

func mustGenerateRSA(t *testing.T, keySize int) crypto.PrivateKey {
	pk, err := pki.GenerateRSAPrivateKey(keySize)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func mustGenerateECDSA(t *testing.T, keySize int) crypto.PrivateKey {
	pk, err := pki.GenerateECPrivateKey(keySize)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func mustGenerateEd25519(t *testing.T) crypto.PrivateKey {
	pk, err := pki.GenerateEd25519PrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func mustGenerateMLDSA(t *testing.T, keySize int) crypto.PrivateKey {
	params, err := pki.MLDSAParametersForSize(keySize)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := pki.GenerateMLDSAPrivateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestPrivateKeyMatchesSpec(t *testing.T) {
	tests := map[string]struct {
		key          crypto.PrivateKey
		expectedAlgo cmapi.PrivateKeyAlgorithm
		expectedSize int
		violations   []string
	}{
		"should match if keySize and algorithm are correct (RSA)": {
			key:          mustGenerateRSA(t, 2048),
			expectedAlgo: cmapi.RSAKeyAlgorithm,
			expectedSize: 2048,
		},
		"should not match if RSA keySize is incorrect": {
			key:          mustGenerateRSA(t, 2048),
			expectedAlgo: cmapi.RSAKeyAlgorithm,
			expectedSize: 4096,
			violations:   []string{"spec.privateKey.size"},
		},
		"should match if keySize and algorithm are correct (ECDSA)": {
			key:          mustGenerateECDSA(t, pki.ECCurve256),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
			expectedSize: 256,
		},
		"should not match if ECDSA keySize is incorrect": {
			key:          mustGenerateECDSA(t, pki.ECCurve256),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
			expectedSize: pki.ECCurve521,
			violations:   []string{"spec.privateKey.size"},
		},
		"should match a P-384 key, the current default, if ECDSA keySize is not set": {
			key:          mustGenerateECDSA(t, pki.ECCurve384),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
		},
		// Raising the default must not invalidate keys already stored in the
		// cluster; see previousDefaultECDSAKeySizes.
		"should match a P-256 key, a previous default, if ECDSA keySize is not set": {
			key:          mustGenerateECDSA(t, pki.ECCurve256),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
		},
		// Only the defaults are tolerated, not any curve at all.
		"should not match a P-521 key, never a default, if ECDSA keySize is not set": {
			key:          mustGenerateECDSA(t, pki.ECCurve521),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
			violations:   []string{"spec.privateKey.size"},
		},
		// A pinned size is still matched exactly, so it remains the way to
		// move a Certificate onto a particular curve.
		"should not match a P-384 key if ECDSA keySize is pinned to 256": {
			key:          mustGenerateECDSA(t, pki.ECCurve384),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
			expectedSize: pki.ECCurve256,
			violations:   []string{"spec.privateKey.size"},
		},
		"should not match if keyAlgorithm is incorrect": {
			key:          mustGenerateECDSA(t, pki.ECCurve256),
			expectedAlgo: cmapi.RSAKeyAlgorithm,
			expectedSize: 2048,
			violations:   []string{"spec.privateKey.algorithm"},
		},
		"should match if keySize and algorithm are correct (Ed25519)": {
			key:          mustGenerateEd25519(t),
			expectedAlgo: cmapi.Ed25519KeyAlgorithm,
		},
		"should match if keySize and algorithm are correct (ML-DSA)": {
			key:          mustGenerateMLDSA(t, pki.MLDSA65),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			expectedSize: pki.MLDSA65,
		},
		"should match an ML-DSA-44 key if keySize is not set": {
			key:          mustGenerateMLDSA(t, pki.MLDSA44),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
		},
		"should not match an ML-DSA-65 key if keySize is not set": {
			key:          mustGenerateMLDSA(t, pki.MLDSA65),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			violations:   []string{"spec.privateKey.size"},
		},
		"should not match if ML-DSA keySize is incorrect": {
			key:          mustGenerateMLDSA(t, pki.MLDSA65),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			expectedSize: pki.MLDSA87,
			violations:   []string{"spec.privateKey.size"},
		},
		"should not match if ML-DSA keySize is unsupported": {
			key:          mustGenerateMLDSA(t, pki.MLDSA44),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			expectedSize: 2048,
			violations:   []string{"spec.privateKey.size"},
		},
		"should not match if ML-DSA keySize is negative": {
			key:          mustGenerateMLDSA(t, pki.MLDSA44),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			expectedSize: -1,
			violations:   []string{"spec.privateKey.size"},
		},
		"should not match an RSA key if algorithm is ML-DSA": {
			key:          mustGenerateRSA(t, 2048),
			expectedAlgo: cmapi.MLDSAKeyAlgorithm,
			violations:   []string{"spec.privateKey.algorithm"},
		},
		"should not match an ML-DSA key if algorithm is ECDSA": {
			key:          mustGenerateMLDSA(t, pki.MLDSA44),
			expectedAlgo: cmapi.ECDSAKeyAlgorithm,
			expectedSize: pki.ECCurve256,
			violations:   []string{"spec.privateKey.algorithm"},
		},
		"should not match if algorithm is unknown": {
			key:          mustGenerateMLDSA(t, pki.MLDSA44),
			expectedAlgo: cmapi.PrivateKeyAlgorithm("Unknown"),
			violations:   []string{"spec.privateKey.algorithm"},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			violations := pki.PrivateKeyMatchesSpec(
				test.key,
				cmapi.CertificateSpec{
					PrivateKey: &cmapi.CertificatePrivateKey{
						Algorithm: test.expectedAlgo,
						Size:      test.expectedSize,
					},
				},
			)
			assert.Equal(t, test.violations, violations, "violations did not match")
		})
	}
}

func TestCertificateRequestOtherNamesMatchSpec(t *testing.T) {
	tests := map[string]struct {
		crSpec     *cmapi.CertificateRequest
		certSpec   cmapi.CertificateSpec
		err        string
		violations []string
	}{
		"should not report any violation if Certificate otherName(s) match the CertificateRequest's": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			},
			err: "",
		},
		"should report violation if Certificate otherName(s) mismatch the CertificateRequest's": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn2@testdomain.local",
					},
				},
			},
			err: "",
			violations: []string{
				"spec.otherNames",
			},
		},
		"should not report violation if Certificate otherName(s) match the CertificateRequest's (with different order)": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "anotherupn@testdomain.local",
					},
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "anotherupn@testdomain.local",
					},
				},
			},
			err: "",
		},
		"should report violation if the otherName(s) were removed from the Certificate": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
			},
			violations: []string{
				"spec.otherNames",
			},
		},
		"should report violation if the otherName(s) were set to an empty list on the Certificate": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{},
			},
			violations: []string{
				"spec.otherNames",
			},
		},
		"should report violation if the otherName(s) were removed but the dnsNames were kept": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"example.com"},
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"example.com"},
			},
			violations: []string{
				"spec.otherNames",
			},
		},
		"should report violation if one of two otherNames was removed from the Certificate": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "anotherupn@testdomain.local",
					},
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			},
			violations: []string{
				"spec.otherNames",
			},
		},
		"should report violation if otherName(s) were added to a request without a SAN extension": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				OtherNames: []cmapi.OtherName{
					{
						OID:       "1.3.6.1.4.1.311.20.2.3",
						UTF8Value: "upn@testdomain.local",
					},
				},
			},
			violations: []string{
				"spec.otherNames",
			},
		},
		"should not report violation if neither the Certificate nor a request without a SAN extension have otherName(s)": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
			},
		},
		"should not report violation if neither the Certificate nor the request have otherName(s)": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"example.com"},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"example.com"},
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			violations, err := pki.RequestMatchesSpec(test.crSpec, test.certSpec)
			if err != nil {
				if test.err == "" {
					t.Errorf("Unexpected error: %s", err.Error())
				} else if test.err != err.Error() {
					t.Errorf("Expected error: %s but got: %s instead", err.Error(), test.err)
				}
			}

			assert.Equal(t, test.violations, violations, "violations did not match")
		})
	}
}

func TestRequestMatchesSpecNameConstraints(t *testing.T) {
	certWithNameConstraints := func(nameConstraints *cmapi.NameConstraints) cmapi.CertificateSpec {
		return cmapi.CertificateSpec{
			CommonName:      "cn",
			IsCA:            true,
			NameConstraints: nameConstraints,
		}
	}

	baseNameConstraints := func() *cmapi.NameConstraints {
		return &cmapi.NameConstraints{
			Critical: true,
			Permitted: &cmapi.NameConstraintItem{
				DNSDomains:     []string{"example.com", "example.org"},
				IPRanges:       []string{"10.0.0.0/8", "2001:db8::/32"},
				EmailAddresses: []string{"example.com"},
				URIDomains:     []string{".example.com"},
			},
			Excluded: &cmapi.NameConstraintItem{
				DNSDomains: []string{"internal.example.com"},
				IPRanges:   []string{"10.1.0.0/16"},
			},
		}
	}

	tests := map[string]struct {
		requested  *cmapi.NameConstraints
		spec       *cmapi.NameConstraints
		violations []string
	}{
		"should not report a violation if neither the request nor the Certificate has nameConstraints": {
			requested: nil,
			spec:      nil,
		},
		"should not report a violation if the nameConstraints match": {
			requested: baseNameConstraints(),
			spec:      baseNameConstraints(),
		},
		"should not report a violation if the nameConstraints match with a different order": {
			requested: baseNameConstraints(),
			spec: &cmapi.NameConstraints{
				Critical: true,
				Permitted: &cmapi.NameConstraintItem{
					DNSDomains:     []string{"example.org", "example.com"},
					IPRanges:       []string{"2001:db8::/32", "10.0.0.0/8"},
					EmailAddresses: []string{"example.com"},
					URIDomains:     []string{".example.com"},
				},
				Excluded: &cmapi.NameConstraintItem{
					DNSDomains: []string{"internal.example.com"},
					IPRanges:   []string{"10.1.0.0/16"},
				},
			},
		},
		"should report a violation if nameConstraints were added to the Certificate": {
			requested:  nil,
			spec:       baseNameConstraints(),
			violations: []string{"spec.nameConstraints"},
		},
		"should report a violation if nameConstraints were removed from the Certificate": {
			requested:  baseNameConstraints(),
			spec:       nil,
			violations: []string{"spec.nameConstraints"},
		},
		"should report a violation if a permitted DNS domain changed": {
			requested: baseNameConstraints(),
			spec: func() *cmapi.NameConstraints {
				nc := baseNameConstraints()
				nc.Permitted.DNSDomains = []string{"example.com", "example.net"}
				return nc
			}(),
			violations: []string{"spec.nameConstraints"},
		},
		"should report a violation if an excluded IP range changed": {
			requested: baseNameConstraints(),
			spec: func() *cmapi.NameConstraints {
				nc := baseNameConstraints()
				nc.Excluded.IPRanges = []string{"10.2.0.0/16"}
				return nc
			}(),
			violations: []string{"spec.nameConstraints"},
		},
		"should report a violation if a constraint moved from permitted to excluded": {
			requested: baseNameConstraints(),
			spec: func() *cmapi.NameConstraints {
				nc := baseNameConstraints()
				nc.Permitted.EmailAddresses = nil
				nc.Excluded.EmailAddresses = []string{"example.com"}
				return nc
			}(),
			violations: []string{"spec.nameConstraints"},
		},
		"should report a violation if only critical changed": {
			requested: baseNameConstraints(),
			spec: func() *cmapi.NameConstraints {
				nc := baseNameConstraints()
				nc.Critical = false
				return nc
			}(),
			violations: []string{"spec.nameConstraints"},
		},
		// GenerateCSR does not encode a NameConstraints extension if there is
		// nothing to constrain, whatever critical says.
		"should not report a violation for a critical nameConstraints without entries if the request has no extension": {
			requested: nil,
			spec:      &cmapi.NameConstraints{Critical: true},
		},
		// The webhook rejects an invalid CIDR, so this can only happen to a
		// Certificate that got past it. It must not make RequestMatchesSpec
		// fail, because the callers treat an error as an undecodable request.
		"should report a violation, not an error, if the Certificate has an invalid CIDR": {
			requested: baseNameConstraints(),
			spec: &cmapi.NameConstraints{
				Permitted: &cmapi.NameConstraintItem{IPRanges: []string{"10.0.0.0"}},
			},
			violations: []string{"spec.nameConstraints"},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cr := mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: certWithNameConstraints(test.requested)})

			violations, err := pki.RequestMatchesSpec(cr, certWithNameConstraints(test.spec), pki.WithNameConstraints(true))
			require.NoError(t, err)
			assert.Equal(t, test.violations, violations)
		})
	}

	// With the NameConstraints feature gate off, the controller generates the
	// request without the extension.
	t.Run("should not compare the nameConstraints if the request was generated without them", func(t *testing.T) {
		crt := &cmapi.Certificate{Spec: certWithNameConstraints(baseNameConstraints())}
		x509CSR, err := pki.GenerateCSR(crt) // no pki.WithNameConstraints(true)
		require.NoError(t, err)
		csrPEM, _, err := gen.CSR(x509CSR.PublicKeyAlgorithm, func(csr *x509.CertificateRequest) error {
			*csr = *x509CSR
			return nil
		})
		require.NoError(t, err)
		cr := &cmapi.CertificateRequest{
			Spec: cmapi.CertificateRequestSpec{Request: csrPEM, IsCA: crt.Spec.IsCA},
		}

		violations, err := pki.RequestMatchesSpec(cr, crt.Spec)
		require.NoError(t, err)
		assert.Empty(t, violations)
	})

	t.Run("should report a violation, not an error, if the request has a malformed nameConstraints extension", func(t *testing.T) {
		spec := certWithNameConstraints(nil)
		csrPEM, _, err := gen.CSRForCertificate(&cmapi.Certificate{Spec: spec}, func(csr *x509.CertificateRequest) error {
			csr.ExtraExtensions = append(csr.ExtraExtensions, pkix.Extension{
				Id:    pki.OIDExtensionNameConstraints,
				Value: []byte{0x30, 0x00}, // an empty SEQUENCE, which is not a valid NameConstraints
			})
			return nil
		})
		require.NoError(t, err)

		violations, err := pki.RequestMatchesSpec(&cmapi.CertificateRequest{
			Spec: cmapi.CertificateRequestSpec{Request: csrPEM, IsCA: spec.IsCA},
		}, spec, pki.WithNameConstraints(true))
		require.NoError(t, err)
		assert.Equal(t, []string{"spec.nameConstraints"}, violations)
	})
}

func TestRequestMatchesSpecSubject(t *testing.T) {
	createCSRBlob := func(literalSubject string) []byte {
		seq, err := pki.UnmarshalSubjectStringToRDNSequence(literalSubject)
		if err != nil {
			t.Fatal(err)
		}

		asn1Seq, err := asn1.Marshal(seq)
		if err != nil {
			t.Fatal(err)
		}

		pemBytes, _, err := gen.CSR(x509.Ed25519, func(cr *x509.CertificateRequest) error {
			cr.RawSubject = asn1Seq
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}

		return pemBytes
	}

	tests := []struct {
		name           string
		subject        *cmapi.X509Subject
		literalSubject string
		x509CSR        []byte
		err            string
		violations     []string
	}{
		{
			name:           "Matching LiteralSubjects",
			literalSubject: "CN=example.com,OU=example,O=example,L=example,ST=example,C=US",
			x509CSR:        createCSRBlob("CN=example.com,OU=example,O=example,L=example,ST=example,C=US"),
		},
		{
			name:           "Matching LiteralSubjects",
			literalSubject: "ST=example,C=US",
			x509CSR:        createCSRBlob("ST=example"),
			violations:     []string{"spec.literalSubject"},
		},
		{
			name:           "Matching LiteralSubjects",
			literalSubject: "ST=example,C=US,O=#04024869",
			x509CSR:        createCSRBlob("ST=example,C=US,O=#04024869"),
		},
		{
			name:       "Mismatching postal codes",
			subject:    &cmapi.X509Subject{Countries: []string{"US"}, PostalCodes: []string{"12345"}},
			x509CSR:    createCSRBlob("C=US"),
			violations: []string{"spec.subject.postalCodes"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			violations, err := pki.RequestMatchesSpec(
				&cmapi.CertificateRequest{
					Spec: cmapi.CertificateRequestSpec{
						Request: test.x509CSR,
					},
				},
				cmapi.CertificateSpec{
					Subject:        test.subject,
					LiteralSubject: test.literalSubject,
				},
			)
			if err != nil {
				if test.err == "" {
					t.Errorf("Unexpected error: %s", err.Error())
				} else if test.err != err.Error() {
					t.Errorf("Expected error: %s but got: %s instead", err.Error(), test.err)
				}
			}

			assert.Equal(t, test.violations, violations, "violations did not match")
		})
	}
}

// RequestMatchesSpecIssuerRef tests that RequestMatchesSpec correctly compares
// the IssuerRef in the CertificateRequest and CertificateSpec, regardless of
// any differences which are solely due to the presence or absence of default
// group and kind.
//
// For example, we do not want to re-issue the Certificate if the user
// explicitly adds the default issuer group and kind. Nor do we want to re-issue
// if the user removes the default issuer group and kind.
//
// And we want to avoid re-issuing if a future version of the cert-manager
// CRDs introduces API defaults for issuerRef group and kind. Specifically,
// we want to gracefully handle a situation where the platform admin
// upgrades the CRDs to a version that has defaults, but not the controller.
// In that situation, when the CRDs are upgraded, the controller
// re-establishes its watches and refreshes its caches with updated Certificates
// and CertificateRequests, containing the new API defaults. But this
// doesn't happen transactionally, so the updated Certificates may start
// being reconciled before the cached CertificateRequests have been updated
// and there will be a mis-match if the Certificate has the default
// group/kind set but the CertificateRequest does not.
func TestRequestMatchesSpecIssuerRef(t *testing.T) {
	type testCase struct {
		crSpec     *cmapi.CertificateRequest
		certSpec   cmapi.CertificateSpec
		err        string
		violations []string
	}

	tests := map[string]testCase{
		"should not report any violation if Certificate issuerRef matches the CertificateRequest's": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err: "",
		},
		"should not report any violation if both Certificate and CertificateRequest issuerRef Kind and Group are empty": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name: "test-issuer",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name: "test-issuer",
				},
			},
			err: "",
		},
		"should not report any violation if Certificate issuerRef Kind and Group are defaulted and CertificateRequest issuerRef Group is empty": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name: "test-issuer",
					Kind: "Issuer",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err: "",
		},
		"should not report any violation if Certificate issuerRef Kind and Group are defaulted and CertificateRequest issuerRef Kind is empty": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Group: "cert-manager.io",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err: "",
		},
		"should report violation if Certificate issuerRef name mismatches the CertificateRequest's": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "different-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err:        "",
			violations: []string{"spec.issuerRef"},
		},
		"should not report any violation if Certificate issuerRef Kind and Group are defaulted and CertificateRequest's are empty": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name: "test-issuer",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err: "",
		},
		"should report violation if Certificate issuerRef Kind mismatches the CertificateRequest's (defaulted vs non-defaulted)": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "ClusterIssuer",
					Group: "cert-manager.io",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err:        "",
			violations: []string{"spec.issuerRef"},
		},
		"should report violation if Certificate issuerRef Group mismatches the CertificateRequest's (defaulted vs non-defaulted)": {
			crSpec: mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "different-group.io",
				},
			}}),
			certSpec: cmapi.CertificateSpec{
				CommonName: "dummy-common-name",
				IssuerRef: cmmeta.IssuerReference{
					Name:  "test-issuer",
					Kind:  "Issuer",
					Group: "cert-manager.io",
				},
			},
			err:        "",
			violations: []string{"spec.issuerRef"},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			violations, err := pki.RequestMatchesSpec(test.crSpec, test.certSpec)
			if test.err != "" {
				assert.EqualError(t, err, test.err)
				assert.Empty(t, violations)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.violations, violations)
		})
	}
}

func TestRequestMatchesSpecURIs(t *testing.T) {
	tests := map[string]struct {
		crURIs     []string
		specURIs   []string
		violations []string
	}{
		"should not report a violation if the URIs are equal": {
			crURIs:   []string{"spiffe://cluster.local/ns/foo/sa/bar"},
			specURIs: []string{"spiffe://cluster.local/ns/foo/sa/bar"},
		},
		"should not report a violation if the URI has an uppercase scheme": {
			crURIs:   []string{"SPIFFE://cluster.local/ns/foo/sa/bar"},
			specURIs: []string{"SPIFFE://cluster.local/ns/foo/sa/bar"},
		},
		"should not report a violation if the URI has an empty fragment": {
			crURIs:   []string{"https://example.com/path#"},
			specURIs: []string{"https://example.com/path#"},
		},
		"should report a violation if a URI differs": {
			crURIs:     []string{"spiffe://cluster.local/ns/foo/sa/bar"},
			specURIs:   []string{"spiffe://cluster.local/ns/foo/sa/baz"},
			violations: []string{"spec.uris"},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			cr := mustBuildCertificateRequest(t, &cmapi.Certificate{Spec: cmapi.CertificateSpec{URIs: test.crURIs}})

			violations, err := pki.RequestMatchesSpec(cr, cmapi.CertificateSpec{URIs: test.specURIs})
			require.NoError(t, err)
			assert.Equal(t, test.violations, violations)
		})
	}
}

func TestFuzzyX509AltNamesMatchSpec(t *testing.T) {
	tests := map[string]struct {
		x509       *x509.Certificate
		spec       cmapi.CertificateSpec
		violations []string
	}{
		"should match if common name and dns names exactly equal": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			}),
		},
		"should match if commonName is missing but is present in dnsNames": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				DNSNames: []string{"cn", "at", "least", "one"},
			}),
		},
		"should match if commonName is missing but is present in dnsNames (not first)": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one", "cn"},
			}),
		},
		"should match if commonName is one of the requested dnsNames": {
			spec: cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "at",
				DNSNames:   []string{"least", "one"},
			}),
		},
		"should not match if commonName is not present on certificate": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one"},
			}),
			violations: []string{"spec.commonName"},
		},
		"should report violation for both commonName and dnsNames if both are missing": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one", "other"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one"},
			}),
			violations: []string{"spec.commonName", "spec.dnsNames"},
		},
		"should report violation for both commonName and dnsNames if not requested": {
			spec: cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one", "other"},
			}),
			violations: []string{"spec.commonName", "spec.dnsNames"},
		},
		"should not match if certificate has more dnsNames than spec": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one", "other"},
			}),
			violations: []string{"spec.dnsNames"},
		},
		"should match if commonName is a duplicated dnsName (but not requested)": {
			spec: cmapi.CertificateSpec{
				DNSNames: []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "at",
				DNSNames:   []string{"at", "least", "one"},
			}),
		},
		"should match if commonName is a duplicated dnsName": {
			spec: cmapi.CertificateSpec{
				CommonName: "cn",
				DNSNames:   []string{"at", "least", "one"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName: "at",
				DNSNames:   []string{"at", "least", "one", "cn"},
			}),
		},
		"should match if ipAddresses are equal": {
			spec: cmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1"},
			}),
		},
		"should not match if ipAddresses are not equal": {
			spec: cmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				IPAddresses: []string{"127.0.2.1"},
			}),
			violations: []string{"spec.ipAddresses"},
		},
		"should not match if ipAddresses has been made the commonName": {
			spec: cmapi.CertificateSpec{
				IPAddresses: []string{"127.0.0.1"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				CommonName:  "127.0.0.1",
				IPAddresses: []string{"127.0.0.1"},
			}),
			violations: []string{"spec.commonName"},
		},
		"should match if a URI has an uppercase scheme": {
			spec: cmapi.CertificateSpec{
				URIs: []string{"SPIFFE://cluster.local/ns/foo/sa/bar"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				URIs: []string{"SPIFFE://cluster.local/ns/foo/sa/bar"},
			}),
		},
		"should match if a URI has an empty fragment": {
			spec: cmapi.CertificateSpec{
				URIs: []string{"https://example.com/path#"},
			},
			x509: selfSignCertificate(t, cmapi.CertificateSpec{
				URIs: []string{"https://example.com/path#"},
			}),
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			violations := pki.FuzzyX509AltNamesMatchSpec(test.x509, test.spec)
			assert.Equal(t, test.violations, violations, "violations")
		})
	}
}

func selfSignCertificate(t *testing.T, spec cmapi.CertificateSpec) *x509.Certificate {
	template, err := pki.CertificateTemplateFromCertificate(&cmapi.Certificate{Spec: spec})
	if err != nil {
		t.Fatal(err)
	}

	pk, err := pki.GenerateRSAPrivateKey(2048)
	if err != nil {
		t.Fatal(err)
	}

	// Marshal and unmarshal to ensure all fields are set correctly
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, pk.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}

	return cert
}

func mustBuildCertificateRequest(t *testing.T, crt *cmapi.Certificate) *cmapi.CertificateRequest {
	pemData, _, err := gen.CSRForCertificate(crt)
	if err != nil {
		t.Fatal(err)
	}

	cr := &cmapi.CertificateRequest{
		Name:        t.Name(),
		Annotations: crt.Annotations,
		Labels:      crt.Labels,
		Spec: cmapi.CertificateRequestSpec{
			Request:   pemData,
			Duration:  crt.Spec.Duration,
			IssuerRef: crt.Spec.IssuerRef,
			IsCA:      crt.Spec.IsCA,
			Usages:    crt.Spec.Usages,
		},
	}

	return cr
}
