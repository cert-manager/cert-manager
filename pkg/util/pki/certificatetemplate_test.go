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

package pki

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cert-manager/cert-manager/internal/test/testutil"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
)

var testIssuerRef = cmmeta.IssuerReference{Name: "test-issuer", Kind: "ClusterIssuer"}

func TestCertificateTemplateFromCSR(t *testing.T) {
	subjectGenerator := func(t *testing.T, name pkix.Name) []byte {
		data, err := MarshalRDNSequenceToRawDERBytes(name.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	sansGenerator := func(t *testing.T, generalNames []asn1.RawValue, critical bool) pkix.Extension {
		val, err := asn1.Marshal(generalNames)
		if err != nil {
			t.Fatal(err)
		}

		return pkix.Extension{
			Id:       oidExtensionSubjectAltName,
			Critical: critical,
			Value:    val,
		}
	}

	testCases := []struct {
		name     string
		csr      *x509.CertificateRequest
		expected *x509.Certificate
	}{
		{
			name: "should copy subject",
			csr: &x509.CertificateRequest{
				Subject: pkix.Name{
					Country:            []string{"US"},
					Organization:       []string{"cert-manager"},
					OrganizationalUnit: []string{"test"},
					CommonName:         "test",
				},
			},
			expected: &x509.Certificate{
				Subject: pkix.Name{
					Country:            []string{"US"},
					Organization:       []string{"cert-manager"},
					OrganizationalUnit: []string{"test"},
					CommonName:         "test",
				},
			},
		},
		{
			name: "should copy raw subject + SANs",
			csr: &x509.CertificateRequest{
				RawSubject: subjectGenerator(t, pkix.Name{
					Country:            []string{"US"},
					Organization:       []string{"cert-manager"},
					OrganizationalUnit: []string{"test"},
				}),
				DNSNames: []string{"test.example.com"},
			},
			expected: &x509.Certificate{
				RawSubject: subjectGenerator(t, pkix.Name{
					Country:            []string{"US"},
					Organization:       []string{"cert-manager"},
					OrganizationalUnit: []string{"test"},
				}),
				DNSNames: []string{"test.example.com"},
			},
		},
		{
			name: "should ignore unknown extensions",
			csr: &x509.CertificateRequest{
				ExtraExtensions: []pkix.Extension{
					{
						Id:    []int{1, 2, 3},
						Value: []byte("test"),
					},
				},
			},
			expected: &x509.Certificate{},
		},
		{
			name: "should copy SANs and not fix critical flag subject is set",
			csr: &x509.CertificateRequest{
				Subject: pkix.Name{
					Country:      []string{"US"},
					Organization: []string{"cert-manager"},
				},
				ExtraExtensions: []pkix.Extension{
					sansGenerator(t, []asn1.RawValue{
						{Tag: 2, Class: 2, Bytes: []byte("test.example.com")},
					}, false),
				},
			},
			expected: &x509.Certificate{
				Subject: pkix.Name{
					Country:      []string{"US"},
					Organization: []string{"cert-manager"},
				},
				ExtraExtensions: []pkix.Extension{
					sansGenerator(t, []asn1.RawValue{
						{Tag: 2, Class: 2, Bytes: []byte("test.example.com")},
					}, false),
				},
			},
		},
		{
			name: "should copy SANs and fix its critical flag",
			csr: &x509.CertificateRequest{
				ExtraExtensions: []pkix.Extension{
					sansGenerator(t, []asn1.RawValue{
						{Tag: 2, Class: 2, Bytes: []byte("test.example.com")},
					}, false),
				},
			},
			expected: &x509.Certificate{
				ExtraExtensions: []pkix.Extension{
					sansGenerator(t, []asn1.RawValue{
						{Tag: 2, Class: 2, Bytes: []byte("test.example.com")},
					}, true),
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := CertificateTemplateFromCSR(tc.csr)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// We compare the dereferenced structs here to avoid cmp.Diff
			// using the Equal function implemented by x509.Certificate.
			// Using this function would only compare the Raw field, which
			// will always be nil in this case.
			testutil.AssertEqual(t, *tc.expected, *result, cmp.Comparer(func(a, b *big.Int) bool {
				return (a == nil && b == nil) || (a != nil && b != nil && a.Cmp(b) == 0)
			}))
		})
	}
}

func TestCertificateTemplateValidateAndOverrideKeyUsages_UnknownExtKeyUsage(t *testing.T) {
	ekuExtValue, err := asn1.Marshal([]asn1.ObjectIdentifier{
		oidExtKeyUsageServerAuth,
		{1, 2, 3, 4, 5},
	})
	if err != nil {
		t.Fatal(err)
	}

	req := &x509.CertificateRequest{
		Extensions: []pkix.Extension{
			{
				Id:    OIDExtensionExtendedKeyUsage,
				Value: ekuExtValue,
			},
		},
	}

	_, err = CertificateTemplateFromCSR(
		req,
		CertificateTemplateValidateAndOverrideKeyUsages(0, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}),
	)
	if err == nil || !strings.Contains(err.Error(), "UnknownExtKeyUsages") {
		t.Fatalf("expected an unknown EKU OID error, got: %v", err)
	}

	// Ensure mutator also clears any UnknownExtKeyUsage on direct invocation when no EKU extension is encoded.
	directCert := &x509.Certificate{
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}},
	}
	if err := CertificateTemplateValidateAndOverrideKeyUsages(
		x509.KeyUsageDigitalSignature,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)(&x509.CertificateRequest{}, directCert); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(directCert.UnknownExtKeyUsage) != 0 {
		t.Fatalf("expected UnknownExtKeyUsage to be cleared, got %v", directCert.UnknownExtKeyUsage)
	}

	// Ensure the admission variant permits unknown EKU OIDs while preserving them on the template.
	tmpl, err := CertificateTemplateFromCSR(
		req,
		CertificateTemplateValidateAndOverrideKeyUsagesAllowUnknownExtKeyUsage(0, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}),
	)
	if err != nil {
		t.Fatalf("unexpected error when unknown EKU OIDs are allowed: %v", err)
	}
	if diff := cmp.Diff([]asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}, tmpl.UnknownExtKeyUsage); diff != "" {
		t.Fatalf("unexpected UnknownExtKeyUsage (-want +got):\n%s", diff)
	}

	// The certificate template built when signing a CertificateRequest (used by
	// the CA and SelfSigned issuers) must reject unknown EKU OIDs, because
	// admission does not reject them, so the signing template must.
	key, err := GenerateECPrivateKey(256)
	if err != nil {
		t.Fatal(err)
	}
	kuExtValue, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x80}, BitLength: 1})
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "example.com"},
		ExtraExtensions: []pkix.Extension{
			{Id: OIDExtensionKeyUsage, Value: kuExtValue, Critical: true},
			{Id: OIDExtensionExtendedKeyUsage, Value: ekuExtValue},
		},
	}, key)
	if err != nil {
		t.Fatal(err)
	}

	_, err = CertificateTemplateFromCertificateRequest(&cmapi.CertificateRequest{
		Spec: cmapi.CertificateRequestSpec{
			Request: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}),
			Usages:  []cmapi.KeyUsage{cmapi.UsageDigitalSignature, cmapi.UsageServerAuth},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "UnknownExtKeyUsages") {
		t.Fatalf("expected an unknown EKU OID error when building a CertificateRequest template, got: %v", err)
	}
}

func TestCertificateTemplateFromCertificateMaxPathLen(t *testing.T) {
	tests := []struct {
		name            string
		maxPathLen      *int
		wantMaxPathLen  int
		wantMaxPathZero bool
	}{
		{
			name:            "nil maxPathLen produces no constraint",
			maxPathLen:      nil,
			wantMaxPathLen:  0,
			wantMaxPathZero: false,
		},
		{
			name:            "maxPathLen=0 sets MaxPathLenZero",
			maxPathLen:      new(0),
			wantMaxPathLen:  0,
			wantMaxPathZero: true,
		},
		{
			name:            "maxPathLen=2 sets MaxPathLen",
			maxPathLen:      new(2),
			wantMaxPathLen:  2,
			wantMaxPathZero: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			crt := &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					DNSNames:   []string{"example.com"},
					SecretName: "test",
					IssuerRef:  testIssuerRef,
					IsCA:       true,
					MaxPathLen: tc.maxPathLen,
				},
			}
			tmpl, err := CertificateTemplateFromCertificate(crt)
			require.NoError(t, err)
			assert.Equal(t, tc.wantMaxPathLen, tmpl.MaxPathLen)
			assert.Equal(t, tc.wantMaxPathZero, tmpl.MaxPathLenZero)
		})
	}
}

func TestCertificateTemplateFromCertificateRequestMaxPathLen(t *testing.T) {
	tests := []struct {
		name            string
		maxPathLen      *int
		wantMaxPathLen  int
		wantMaxPathZero bool
	}{
		{
			name:            "nil maxPathLen produces no constraint",
			maxPathLen:      nil,
			wantMaxPathLen:  0,
			wantMaxPathZero: false,
		},
		{
			name:            "maxPathLen=0 sets MaxPathLenZero",
			maxPathLen:      new(0),
			wantMaxPathLen:  0,
			wantMaxPathZero: true,
		},
		{
			name:            "maxPathLen=1 sets MaxPathLen",
			maxPathLen:      new(1),
			wantMaxPathLen:  1,
			wantMaxPathZero: false,
		},
	}

	key, err := GenerateRSAPrivateKey(2048)
	require.NoError(t, err)
	csrTemplate, err := GenerateCSR(&cmapi.Certificate{
		Spec: cmapi.CertificateSpec{
			DNSNames:  []string{"example.com"},
			IssuerRef: testIssuerRef,
			IsCA:      true,
		},
	})
	require.NoError(t, err)
	csrDER, err := EncodeCSR(csrTemplate, key)
	require.NoError(t, err)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &cmapi.CertificateRequest{
				Spec: cmapi.CertificateRequestSpec{
					Request:    csrPEM,
					IssuerRef:  testIssuerRef,
					IsCA:       true,
					MaxPathLen: tc.maxPathLen,
				},
			}
			tmpl, err := CertificateTemplateFromCertificateRequest(cr)
			require.NoError(t, err)
			assert.Equal(t, tc.wantMaxPathLen, tmpl.MaxPathLen)
			assert.Equal(t, tc.wantMaxPathZero, tmpl.MaxPathLenZero)
		})
	}
}
