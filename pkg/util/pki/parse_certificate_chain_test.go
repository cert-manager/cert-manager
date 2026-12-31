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
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testBundle struct {
	cert *x509.Certificate
	pem  []byte
	pk   crypto.PrivateKey
}

func mustCreateBundle(t *testing.T, issuer *testBundle, name string) *testBundle {
	pk, err := GenerateECPrivateKey(256)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		BasicConstraintsValid: true,
		PublicKeyAlgorithm:    x509.ECDSA,
		PublicKey:             pk.Public(),
		IsCA:                  true,
		Subject: pkix.Name{
			CommonName: name,
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Minute),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}

	var (
		issuerKey  crypto.PrivateKey
		issuerCert *x509.Certificate
	)

	if issuer == nil {
		// No issuer implies the cert should be self-signed
		issuerKey = pk
		issuerCert = template
	} else {
		issuerKey = issuer.pk
		issuerCert = issuer.cert
	}

	certPEM, cert, err := SignCertificate(template, issuerCert, pk.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}

	return &testBundle{pem: certPEM, cert: cert, pk: pk}
}

// mustCrossSign returns a version of bundle's certificate with the same
// subject and public key, but signed by issuer instead of bundle's original
// issuer.
func mustCrossSign(t *testing.T, bundle, issuer *testBundle) *testBundle {
	template := &x509.Certificate{
		BasicConstraintsValid: bundle.cert.BasicConstraintsValid,
		IsCA:                  bundle.cert.IsCA,
		Subject:               bundle.cert.Subject,
		NotBefore:             bundle.cert.NotBefore,
		NotAfter:              bundle.cert.NotAfter,
		KeyUsage:              bundle.cert.KeyUsage,
	}

	certPEM, cert, err := SignCertificate(template, issuer.cert, bundle.pk.(crypto.Signer).Public(), issuer.pk)
	require.NoError(t, err)

	return &testBundle{pem: certPEM, cert: cert, pk: bundle.pk}
}

func joinPEM(first []byte, rest ...[]byte) []byte {
	for _, b := range rest {
		first = append(first, b...)
	}

	return first
}

func TestParseSingleCertificateChainPEM(t *testing.T) {
	root := mustCreateBundle(t, nil, "root")
	intA1 := mustCreateBundle(t, root, "intA-1")
	intA2 := mustCreateBundle(t, intA1, "intA-2")
	intB1 := mustCreateBundle(t, root, "intB-1")
	intB2 := mustCreateBundle(t, intB1, "intB-2")
	leaf := mustCreateBundle(t, intA2, "leaf")
	leafInterCN := mustCreateBundle(t, intA2, intA2.cert.Subject.CommonName)
	random := mustCreateBundle(t, nil, "random")

	var bigCertBundle PEMBundle
	{
		root := mustCreateBundle(t, nil, "root")
		bigCertBundle.CAPEM = root.pem

		cert := root
		var pems [][]byte
		for i := range 100 {
			cert = mustCreateBundle(t, cert, fmt.Sprintf("int-%d", i))
			pems = append(pems, cert.pem)
		}

		for _, pem := range slices.Backward(pems) {
			bigCertBundle.ChainPEM = joinPEM(bigCertBundle.ChainPEM, pem)
		}
	}

	tests := map[string]struct {
		inputBundle  []byte
		expPEMBundle PEMBundle
		expErr       bool
		expErrString string
	}{
		"if two certificate chain passed in order, should return single ca and certificate": {
			inputBundle:  joinPEM(intA1.pem, root.pem),
			expPEMBundle: PEMBundle{ChainPEM: intA1.pem, CAPEM: root.pem},
			expErr:       false,
		},
		"if two certificate chain passed with leaf and intermediate, should return both certs in chain with intermediate as CA": {
			inputBundle:  joinPEM(leaf.pem, intA2.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem), CAPEM: intA2.pem},
			expErr:       false,
		},
		"if two certificate chain passed out of order, should return single ca and certificate": {
			inputBundle:  joinPEM(root.pem, intA1.pem),
			expPEMBundle: PEMBundle{ChainPEM: intA1.pem, CAPEM: root.pem},
			expErr:       false,
		},
		"if 3 certificate chain passed out of order, should return single ca and chain in order": {
			inputBundle:  joinPEM(root.pem, intA2.pem, intA1.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"empty entries should be ignored, and return ca and certificate": {
			inputBundle:  joinPEM(root.pem, intA2.pem, []byte("\n#foo\n  \n"), intA1.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if 4 certificate chain passed in order, should return single ca and chain in order": {
			inputBundle:  joinPEM(leaf.pem, intA1.pem, intA2.pem, root.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if certificate chain has two certs with the same CN, shouldn't affect output": {
			// see https://github.com/cert-manager/cert-manager/issues/4142
			inputBundle:  joinPEM(leafInterCN.pem, intA1.pem, intA2.pem, root.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leafInterCN.pem, intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if 4 certificate chain passed out of order, should return single ca and chain in order": {
			inputBundle:  joinPEM(root.pem, intA1.pem, leaf.pem, intA2.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if 3 certificate chain but has break in the chain, should return error": {
			inputBundle:  joinPEM(root.pem, intA1.pem, leaf.pem),
			expPEMBundle: PEMBundle{},
			expErr:       true,
			expErrString: "certificate chain is malformed or broken",
		},
		"if 4 certificate chain but also random certificate, should return error": {
			inputBundle:  joinPEM(root.pem, intA1.pem, leaf.pem, intA2.pem, random.pem),
			expPEMBundle: PEMBundle{},
			expErr:       true,
			expErrString: "certificate chain is malformed or broken",
		},
		"if 6 certificate chain but some are duplicates, duplicates should be removed and return single ca with chain": {
			inputBundle:  joinPEM(intA2.pem, intA1.pem, root.pem, leaf.pem, intA1.pem, root.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if 6 certificate chain in different configuration but some are duplicates, duplicates should be removed and return single ca with chain": {
			inputBundle:  joinPEM(root.pem, intA1.pem, intA2.pem, leaf.pem, root.pem, intA1.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem, intA1.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if certificate chain contains branches, then should error": {
			inputBundle:  joinPEM(root.pem, intA1.pem, intA2.pem, intB1.pem, intB2.pem),
			expPEMBundle: PEMBundle{},
			expErr:       true,
			expErrString: "certificate chain is malformed or broken",
		},
		"if certificate chain does not have a root ca, should append all intermediates to ChainPEM and use the root-most cert as CAPEM": {
			inputBundle:  joinPEM(intA1.pem, intA2.pem, leaf.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem, intA2.pem, intA1.pem), CAPEM: intA1.pem},
			expErr:       false,
		},
		"if only a single leaf certificate was parsed, ChainPEM should contain a single leaf certificate and CAPEM should remain empty": {
			inputBundle:  joinPEM(leaf.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(leaf.pem), CAPEM: nil},
			expErr:       false,
		},
		"if only a single intermediate certificate was parsed, ChainPEM should contain a single intermediate certificate and CAPEM should remain empty": {
			inputBundle:  joinPEM(intA1.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(intA1.pem), CAPEM: nil},
			expErr:       false,
		},
		"if only a single root certificate was parsed, ChainPEM should contain a single root certificate and CAPEM should also contain that root": {
			inputBundle:  joinPEM(root.pem),
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(root.pem), CAPEM: root.pem},
			expErr:       false,
		},
		"if acceptable long chain is passed, a result should be returned quickly": {
			inputBundle:  joinPEM(bigCertBundle.ChainPEM, bigCertBundle.CAPEM),
			expPEMBundle: bigCertBundle,
			expErr:       false,
		},
		"if unacceptably long chain is passed, should error without DoS": {
			inputBundle: func() []byte {
				root := mustCreateBundle(t, nil, "root")

				cert := root
				var chain []byte
				for i := range 501 {
					cert = mustCreateBundle(t, cert, fmt.Sprintf("int-%d", i))
					chain = joinPEM(chain, cert.pem)
				}

				return chain
			}(),
			expPEMBundle: PEMBundle{},
			expErr:       true,
			expErrString: "provided PEM data was larger than the maximum 95000B",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			startTime := time.Now()
			bundle, err := ParseSingleCertificateChainPEM(test.inputBundle)
			if (err != nil) != test.expErr {
				t.Errorf("unexpected error, exp=%t got=%v",
					test.expErr, err)
			}

			if time.Since(startTime) > time.Second {
				t.Errorf("ParseSingleCertificateChainPEM took too long to complete, input could cause DoS")
			}

			if err != nil && err.Error() != test.expErrString {
				t.Errorf("unexpected error string, exp=%s got=%s",
					test.expErrString, err.Error())
			}

			assert.Equal(t, test.expPEMBundle, bundle, "pem bundle")
		})
	}
}

// TestParseSingleCertificateChainCrossSigned checks that one path is selected
// from a bundle which contains several versions of a CA certificate, and that
// the selected CA does not change when the leaf certificate is renewed.
func TestParseSingleCertificateChainCrossSigned(t *testing.T) {
	rootA := mustCreateBundle(t, nil, "rootA")
	rootB := mustCreateBundle(t, nil, "rootB")
	rootC := mustCreateBundle(t, nil, "rootC")
	intByA := mustCreateBundle(t, rootA, "int")
	intByB := mustCrossSign(t, intByA, rootB)
	intByC := mustCrossSign(t, intByA, rootC)

	// A root which is also signed by an older root.
	oldRoot := mustCreateBundle(t, nil, "old-root")
	newRoot := mustCreateBundle(t, nil, "new-root")
	newRootByOldRoot := mustCrossSign(t, newRoot, oldRoot)
	int2 := mustCreateBundle(t, newRoot, "int2")

	// Two levels of cross-signing: the policy CA is signed by rootA and rootB,
	// and the issuing CA is signed by the policy CA and rootC.
	policyByA := mustCreateBundle(t, rootA, "policy")
	policyByB := mustCrossSign(t, policyByA, rootB)
	issuingByPolicy := mustCreateBundle(t, policyByA, "issuing")
	issuingByC := mustCrossSign(t, issuingByPolicy, rootC)

	// Two CAs which sign each other. Only one of them is also signed by a root.
	loop1ByA := mustCreateBundle(t, rootA, "loop1")
	loop2ByLoop1 := mustCreateBundle(t, loop1ByA, "loop2")
	loop1ByLoop2 := mustCrossSign(t, loop1ByA, loop2ByLoop1)
	loop1ByB := mustCrossSign(t, loop1ByA, rootB)

	expiredInt := *intByA
	expiredInt.cert = &x509.Certificate{
		BasicConstraintsValid: true,
		IsCA:                  true,
		Subject:               intByA.cert.Subject,
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(-time.Hour),
		KeyUsage:              intByA.cert.KeyUsage,
	}
	expiredIntByB := mustCrossSign(t, &expiredInt, rootB)

	// path is the expected output, without the leaf certificate.
	type path struct {
		intermediates []*testBundle
		ca            *testBundle
	}

	tests := map[string]struct {
		issuer  *testBundle
		caCerts []*testBundle
		expPath path
	}{
		"intermediate with both roots": {
			issuer:  intByA,
			caCerts: []*testBundle{intByA, intByB, rootA, rootB},
			expPath: path{[]*testBundle{intByA}, rootA},
		},
		"intermediate with both roots, other version first": {
			issuer:  intByA,
			caCerts: []*testBundle{intByB, intByA, rootA, rootB},
			expPath: path{[]*testBundle{intByB}, rootB},
		},
		"intermediate with one root": {
			issuer:  intByA,
			caCerts: []*testBundle{intByB, intByA, rootA},
			expPath: path{[]*testBundle{intByA}, rootA},
		},
		"intermediate without roots": {
			issuer:  intByA,
			caCerts: []*testBundle{intByA, intByB},
			expPath: path{[]*testBundle{intByA}, intByA},
		},
		"intermediate with three roots": {
			issuer:  intByA,
			caCerts: []*testBundle{intByC, intByA, intByB, rootA, rootB, rootC},
			expPath: path{[]*testBundle{intByC}, rootC},
		},
		"intermediate with an expired version": {
			issuer:  intByA,
			caCerts: []*testBundle{expiredIntByB, intByA, rootB},
			expPath: path{[]*testBundle{intByA}, intByA},
		},
		"duplicate certificates": {
			issuer:  intByA,
			caCerts: []*testBundle{intByA, intByA, intByB, rootA, rootB, rootA},
			expPath: path{[]*testBundle{intByA}, rootA},
		},
		"root with both roots": {
			issuer:  int2,
			caCerts: []*testBundle{int2, newRoot, newRootByOldRoot, oldRoot},
			expPath: path{[]*testBundle{int2, newRootByOldRoot}, oldRoot},
		},
		"two levels": {
			issuer:  issuingByPolicy,
			caCerts: []*testBundle{issuingByC, issuingByPolicy, policyByB, policyByA, rootA, rootB, rootC},
			expPath: path{[]*testBundle{issuingByPolicy, policyByB}, rootB},
		},
		"loop": {
			issuer:  loop1ByA,
			caCerts: []*testBundle{loop1ByA, loop1ByB, loop1ByLoop2, loop2ByLoop1, rootA, rootB},
			expPath: path{[]*testBundle{loop1ByA}, rootA},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			for i := range 20 {
				// Certificates are sorted by their encoding, which starts with
				// the length, so vary the length of the leaf certificate.
				leaf := mustCreateBundle(t, test.issuer, strings.Repeat("x", 1+3*i))

				input := joinPEM(nil, leaf.pem)
				for _, caCert := range test.caCerts {
					input = joinPEM(input, caCert.pem)
				}

				expChain := joinPEM(nil, leaf.pem)
				for _, intermediate := range test.expPath.intermediates {
					expChain = joinPEM(expChain, intermediate.pem)
				}

				bundle, err := ParseSingleCertificateChainPEM(input)
				require.NoError(t, err)
				require.Equal(t, string(expChain), string(bundle.ChainPEM))
				require.Equal(t, string(test.expPath.ca.pem), string(bundle.CAPEM))
			}
		})
	}
}

// TestParseSingleCertificateChainCrossSignedInvalid checks that cross-signed CA
// certificates do not cause unrelated certificates to be discarded.
func TestParseSingleCertificateChainCrossSignedInvalid(t *testing.T) {
	rootA := mustCreateBundle(t, nil, "rootA")
	rootB := mustCreateBundle(t, nil, "rootB")
	intByA := mustCreateBundle(t, rootA, "int")
	intByB := mustCrossSign(t, intByA, rootB)
	leaf := mustCreateBundle(t, intByA, "leaf")

	// Two unrelated CAs which sign each other, so neither looks like a leaf.
	loop1 := mustCreateBundle(t, rootA, "loop1")
	loop2ByLoop1 := mustCreateBundle(t, loop1, "loop2")
	loop1ByLoop2 := mustCrossSign(t, loop1, loop2ByLoop1)

	tests := map[string][]*testBundle{
		"unrelated root":                       {leaf, intByA, intByB, mustCreateBundle(t, nil, "random")},
		"unrelated loop":                       {leaf, intByA, intByB, loop1ByLoop2, loop2ByLoop1},
		"two leaves with the same private key": {leaf, mustCrossSign(t, leaf, intByA), intByA, rootA},
		"no leaf":                              {intByA, intByB, rootA, rootB},
	}

	for name, bundles := range tests {
		t.Run(name, func(t *testing.T) {
			var certs []*x509.Certificate
			for _, bundle := range bundles {
				certs = append(certs, bundle.cert)
			}

			_, err := ParseSingleCertificateChain(certs)
			require.ErrorContains(t, err, "certificate chain is malformed or broken")
		})
	}
}

// TestParseSingleCertificateChainCrossSignedDoS checks that a bundle is rejected
// quickly when every certificate is a possible issuer of every other certificate.
func TestParseSingleCertificateChainCrossSignedDoS(t *testing.T) {
	rootA := mustCreateBundle(t, nil, "ca")
	rootB := mustCreateBundle(t, nil, "ca")

	var certs []*x509.Certificate
	for range 499 {
		intByA := mustCreateBundle(t, rootA, "ca")
		certs = append(certs, intByA.cert, mustCrossSign(t, intByA, rootB).cert)
	}

	startTime := time.Now()
	_, err := ParseSingleCertificateChain(certs)
	require.Error(t, err)

	if time.Since(startTime) > 5*time.Second {
		t.Errorf("ParseSingleCertificateChain took too long to complete, input could cause DoS")
	}
}

// mustLoadPKITS returns the PEM encoding of the named DER certificate from
// the NIST PKITS test suite (see testdata/pkits/README.md).
func mustLoadPKITS(t *testing.T, name string) []byte {
	der, err := os.ReadFile("testdata/pkits/" + name + ".crt")
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	certPEM, err := EncodeX509(cert)
	require.NoError(t, err)

	return certPEM
}

// TestParseSingleCertificateChainPEMPKITSKeyRollover pins the parser's
// behavior on the NIST PKITS section 4.5 CA key rollover chains, in which
// self-issued certificates share a subject but carry different public keys.
// Unlike cross-signed certificates (same subject and same public key), such
// certificates are ordinary chain links and must not be discarded as
// redundant: each bundle parses to a single full chain, and a bundle with a
// self-issued certificate from an unrelated CA is rejected.
func TestParseSingleCertificateChainPEMPKITSKeyRollover(t *testing.T) {
	ta := mustLoadPKITS(t, "TrustAnchorRootCertificate")
	newKeyCA := mustLoadPKITS(t, "BasicSelfIssuedNewKeyCACert")
	oldWithNew := mustLoadPKITS(t, "BasicSelfIssuedNewKeyOldWithNewCACert")
	ee1 := mustLoadPKITS(t, "ValidBasicSelfIssuedOldWithNewTest1EE")
	oldKeyCA := mustLoadPKITS(t, "BasicSelfIssuedOldKeyCACert")
	newWithOld := mustLoadPKITS(t, "BasicSelfIssuedOldKeyNewWithOldCACert")
	ee3 := mustLoadPKITS(t, "ValidBasicSelfIssuedNewWithOldTest3EE")

	tests := map[string]struct {
		inputPEMs    [][]byte
		expPEMBundle PEMBundle
		expErr       bool
	}{
		"PKITS 4.5.1: EE signed with the old key, old key certified with the new key": {
			inputPEMs:    [][]byte{ee1, oldWithNew, newKeyCA, ta},
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(nil, ee1, oldWithNew, newKeyCA), CAPEM: ta},
		},
		"PKITS 4.5.3: EE signed with the new key, new key certified with the old key": {
			inputPEMs:    [][]byte{ee3, newWithOld, oldKeyCA, ta},
			expPEMBundle: PEMBundle{ChainPEM: joinPEM(nil, ee3, newWithOld, oldKeyCA), CAPEM: ta},
		},
		"PKITS 4.5.1 chain with a self-issued certificate from an unrelated CA should error": {
			inputPEMs: [][]byte{ee1, oldWithNew, newKeyCA, ta, newWithOld},
			expErr:    true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			bundle, err := ParseSingleCertificateChainPEM(joinPEM(nil, test.inputPEMs...))
			if test.expErr {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			require.Equal(t, test.expPEMBundle, bundle)
		})
	}
}

func TestParseSingleCertificateChain(t *testing.T) {
	// ParseSingleCertificateChain is mostly tested in TestParseSingleCertificateChainPEM;
	// this test checks that passing in too many small certs is correctly rejected
	var inputBundle []*x509.Certificate

	for i := range 1001 {
		cert := mustCreateBundle(t, nil, fmt.Sprintf("cert-%d", i))
		inputBundle = append(inputBundle, cert.cert)
	}

	_, err := ParseSingleCertificateChain(inputBundle)
	if err == nil {
		t.Fatalf("expected error but got none from ParseSingleCertificateChain")
	}

	expErr := "certificate chain is too long, must be less than 1000 certificates"

	if err.Error() != expErr {
		t.Fatalf("expected err to be %s but it was %s", expErr, err.Error())
	}
}
