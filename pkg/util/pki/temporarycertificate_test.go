/*
Copyright 2026 The cert-manager Authors.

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
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

func TestIsLocallySignedTemporaryCertificate(t *testing.T) {
	mustGenerateKeyPEM := func(t *testing.T) []byte {
		t.Helper()
		pk, err := GenerateECPrivateKey(ECCurve256)
		if err != nil {
			t.Fatalf("failed to generate private key: %v", err)
		}
		pkBytes, err := EncodePKCS8PrivateKey(pk)
		if err != nil {
			t.Fatalf("failed to encode private key: %v", err)
		}
		return pkBytes
	}

	mustTempCert := func(t *testing.T, crt *cmapi.Certificate) *x509.Certificate {
		t.Helper()
		pemBytes, err := GenerateLocallySignedTemporaryCertificate(crt, mustGenerateKeyPEM(t))
		if err != nil {
			t.Fatalf("failed to generate temporary certificate: %v", err)
		}
		x509Cert, err := DecodeX509CertificateBytes(pemBytes)
		if err != nil {
			t.Fatalf("failed to decode temporary certificate: %v", err)
		}
		return x509Cert
	}

	mustCASignedCert := func(t *testing.T, caSubject pkix.Name, leafCN string) *x509.Certificate {
		t.Helper()
		caKey, err := GenerateECPrivateKey(ECCurve256)
		if err != nil {
			t.Fatalf("failed to generate CA key: %v", err)
		}
		caTemplate, err := CertificateTemplateFromCertificate(&cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				CommonName: "placeholder",
				IsCA:       true,
			},
		})
		if err != nil {
			t.Fatalf("failed to build CA template: %v", err)
		}
		caTemplate.RawSubject = nil
		caTemplate.Subject = caSubject
		_, caCert, err := SignCertificate(caTemplate, caTemplate, caKey.Public(), caKey)
		if err != nil {
			t.Fatalf("failed to sign CA certificate: %v", err)
		}

		leafKey, err := GenerateECPrivateKey(ECCurve256)
		if err != nil {
			t.Fatalf("failed to generate leaf key: %v", err)
		}
		leafTemplate, err := CertificateTemplateFromCertificate(&cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				CommonName: leafCN,
			},
		})
		if err != nil {
			t.Fatalf("failed to build leaf template: %v", err)
		}
		_, leafCert, err := SignCertificate(leafTemplate, caCert, leafKey.Public(), caKey)
		if err != nil {
			t.Fatalf("failed to sign leaf certificate: %v", err)
		}
		return leafCert
	}

	mustSelfSignedCert := func(t *testing.T, cn string, isCA bool) *x509.Certificate {
		t.Helper()
		key, err := GenerateECPrivateKey(ECCurve256)
		if err != nil {
			t.Fatalf("failed to generate key: %v", err)
		}
		tmpl, err := CertificateTemplateFromCertificate(&cmapi.Certificate{
			Spec: cmapi.CertificateSpec{
				CommonName: cn,
				IsCA:       isCA,
			},
		})
		if err != nil {
			t.Fatalf("failed to build template: %v", err)
		}
		_, cert, err := SignCertificate(tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatalf("failed to sign self-signed certificate: %v", err)
		}
		return cert
	}

	tests := map[string]struct {
		cert *x509.Certificate
		want bool
	}{
		"nil certificate": {
			cert: nil,
			want: false,
		},
		"locally signed temporary leaf certificate": {
			cert: mustTempCert(t, &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: "x2.example",
					DNSNames:   []string{"x2.example"},
				},
			}),
			want: true,
		},
		"locally signed temporary certificate whose own CommonName is cert-manager.local": {
			cert: mustTempCert(t, &cmapi.Certificate{
				Spec: cmapi.CertificateSpec{
					CommonName: localTemporaryCertificateIssuerCommonName,
					IsCA:       true,
				},
			}),
			want: true,
		},
		"real CA-signed certificate with different issuer CN": {
			cert: mustCASignedCert(t, pkix.Name{CommonName: "my-real-ca"}, "example.com"),
			want: false,
		},
		"real CA-signed certificate whose CA has CN=cert-manager.local and Organization": {
			cert: mustCASignedCert(t, pkix.Name{
				CommonName:   localTemporaryCertificateIssuerCommonName,
				Organization: []string{"Example Org"},
			}, "example.com"),
			want: false,
		},
		"real CA-signed certificate whose CA has CN=cert-manager.local and extra custom OID": {
			cert: mustCASignedCert(t, pkix.Name{
				CommonName: localTemporaryCertificateIssuerCommonName,
				ExtraNames: []pkix.AttributeTypeAndValue{
					{
						Type:  asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, // domainComponent
						Value: "example",
					},
				},
			}, "example.com"),
			want: false,
		},
		"genuine self-signed leaf certificate with CommonName cert-manager.local": {
			cert: mustSelfSignedCert(t, localTemporaryCertificateIssuerCommonName, false),
			want: false,
		},
		"genuine self-signed CA certificate with CommonName cert-manager.local": {
			cert: mustSelfSignedCert(t, localTemporaryCertificateIssuerCommonName, true),
			want: false,
		},
		"synthetic certificate with only CN=cert-manager.local issuer": {
			cert: &x509.Certificate{
				Issuer: pkix.Name{CommonName: localTemporaryCertificateIssuerCommonName},
			},
			want: true,
		},
		"synthetic certificate with CN=cert-manager.local and Organization": {
			cert: &x509.Certificate{
				Issuer: pkix.Name{
					CommonName:   localTemporaryCertificateIssuerCommonName,
					Organization: []string{"Example Org"},
				},
			},
			want: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := IsLocallySignedTemporaryCertificate(tc.cert)
			if got != tc.want {
				t.Errorf("IsLocallySignedTemporaryCertificate() = %v, want %v", got, tc.want)
			}
		})
	}
}
