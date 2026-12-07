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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/cert-manager/cert-manager/internal/test/testutil"
)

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
	if err == nil {
		t.Fatal("expected error for unknown extended key usage OID in CSR, got nil")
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

	// Ensure the external-issuer admission variant permits unknown EKU OIDs while preserving them on the template.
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

	// Known EKU mismatches must still be rejected even when unknown EKU OIDs are allowed.
	if _, err := CertificateTemplateFromCSR(
		req,
		CertificateTemplateValidateAndOverrideKeyUsagesAllowUnknownExtKeyUsage(0, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}),
	); err == nil {
		t.Fatal("expected error for mismatched known extended key usage when unknown EKU OIDs are allowed, got nil")
	}
}
