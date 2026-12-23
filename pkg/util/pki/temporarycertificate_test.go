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
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

func TestIsTemporaryCertificate(t *testing.T) {
	pk, err := GenerateECPrivateKey(ECCurve256)
	if err != nil {
		t.Fatal(err)
	}
	pkBytes, err := EncodePKCS8PrivateKey(pk)
	if err != nil {
		t.Fatal(err)
	}

	crt := &cmapi.Certificate{
		Spec: cmapi.CertificateSpec{
			CommonName: "example.com",
			DNSNames:   []string{"example.com"},
		},
	}

	tempBytes, err := GenerateLocallySignedTemporaryCertificate(crt, pkBytes)
	if err != nil {
		t.Fatal(err)
	}
	tempCert, err := DecodeX509CertificateBytes(tempBytes)
	if err != nil {
		t.Fatal(err)
	}

	realTemplate, err := CertificateTemplateFromCertificate(crt)
	if err != nil {
		t.Fatal(err)
	}
	_, realCert, err := SignCertificate(realTemplate, realTemplate, pk.Public(), pk)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct {
		cert *x509.Certificate
		want bool
	}{
		"nil certificate": {
			cert: nil,
			want: false,
		},
		"locally generated temporary certificate": {
			cert: tempCert,
			want: true,
		},
		"regular signed certificate": {
			cert: realCert,
			want: false,
		},
		"issuer with extra subject fields": {
			cert: &x509.Certificate{
				Issuer: pkix.Name{
					CommonName:   temporaryCertificateIssuerCommonName,
					Organization: []string{"Example Org"},
				},
			},
			want: false,
		},
		"different issuer CN": {
			cert: &x509.Certificate{
				Issuer: pkix.Name{CommonName: "real-ca.example.com"},
			},
			want: false,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := IsTemporaryCertificate(tc.cert); got != tc.want {
				t.Errorf("IsTemporaryCertificate() = %v, want %v (issuer=%q)", got, tc.want, tc.cert.Issuer.String())
			}
		})
	}
}
