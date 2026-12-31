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
	"bytes"
	"crypto/x509"
	"slices"
	"time"

	"github.com/cert-manager/cert-manager/pkg/util/errors"
)

// PEMBundle includes the PEM encoded X.509 certificate chain and CA. CAPEM
// contains either 1 CA certificate, or is empty if only a single certificate
// exists in the chain.
type PEMBundle struct {
	CAPEM    []byte
	ChainPEM []byte
}

// maxSignatureChecks limits the CPU time that selectCrossSignedPath spends on a
// bundle in which many certificates have the same subject. It is the same limit
// that crypto/x509 uses when it builds a chain:
// https://github.com/golang/go/blob/go1.27.4/src/crypto/x509/verify.go#L728-L732
const maxSignatureChecks = 100

type chainNode struct {
	cert   *x509.Certificate
	issuer *chainNode
}

// ParseSingleCertificateChainPEM decodes a PEM encoded certificate chain before
// calling ParseSingleCertificateChainPEM
func ParseSingleCertificateChainPEM(pembundle []byte) (PEMBundle, error) {
	certs, err := DecodeX509CertificateChainBytes(pembundle)
	if err != nil {
		return PEMBundle{}, err
	}
	return ParseSingleCertificateChain(certs)
}

// ParseSingleCertificateChain returns the PEM-encoded chain of certificates as
// well as the PEM-encoded CA certificate.
//
// The CA (CAPEM) may not be a true root, but the highest intermediate certificate.
// The certificate is chosen as follows:
//   - If the chain has a self-signed root, the root certificate.
//   - If the chain has no self-signed root and has > 1 certificates, the highest certificate in the chain.
//   - If the chain has no self-signed root and has == 1 certificate, nil.
//
// The certificate chain (ChainPEM) starts with the leaf certificate and ends with the
// highest certificate in the chain which is not self-signed. Self-signed certificates
// are not included in the chain because we are certain they are known and trusted by the
// client already.
//
// This function removes duplicate certificate entries as well as comments and
// unnecessary white space.
//
// If the bundle contains cross-signed CA certificates (certificates with the same
// subject and public key, each signed by a different issuer, as used during CA
// rotation) and they do not form a single chain, one path from the leaf is
// selected and the other certificates are discarded. A path without expired CA
// certificates is preferred, then a path that ends in a self-signed root, then the
// longest path, then the path whose certificates come first in certs. The
// selection does not depend on the leaf.
//
// A self-signed root and its cross-signed version can form a single chain,
// because they have the same key. In that case the CA is the cross-signed version
// or its issuer.
//
// An error is returned if the passed bundle is not a valid single chain,
// the bundle is malformed, or the chain is broken.
func ParseSingleCertificateChain(certs []*x509.Certificate) (PEMBundle, error) {
	for _, cert := range certs {
		if cert == nil {
			return PEMBundle{}, errors.NewInvalidData("certificate chain contains nil certificate")
		}

		if len(cert.Raw) == 0 {
			return PEMBundle{}, errors.NewInvalidData("certificate chain contains certificate without Raw set")
		}
	}

	suppliedCerts := certs

	{
		// De-duplicate certificates. This moves "complicated" logic away from
		// consumers and into a shared function, who would otherwise have to do this
		// anyway.
		// For lots of certificates, the time complexity is O(n log n).
		uniqueCerts := append([]*x509.Certificate{}, certs...)
		slices.SortFunc(uniqueCerts, func(a, b *x509.Certificate) int {
			return bytes.Compare(a.Raw, b.Raw)
		})
		uniqueCerts = slices.CompactFunc(uniqueCerts, func(a, b *x509.Certificate) bool {
			return bytes.Equal(a.Raw, b.Raw)
		})
		certs = uniqueCerts
	}

	// To prevent a malicious input from causing a DoS, we limit the number of unique
	// certificates. This helps us avoid issues with O(n^2) time complexity in the algorithm below.
	if len(certs) > 1000 {
		return PEMBundle{}, errors.NewInvalidData("certificate chain is too long, must be less than 1000 certificates")
	}

	// A certificate chain can be well described as a linked list. Here we build
	// multiple lists that contain a single node, each being a single certificate
	// that was passed.
	var chains []*chainNode
	for i := range certs {
		chains = append(chains, &chainNode{cert: certs[i]})
	}

	// The task is to build a single list which represents a single certificate
	// chain. The strategy is to iteratively attempt to join items in the list to
	// build this single chain. Once we have a single list, we have built the
	// chain. If no match is found after a pass, then the list can never be reduced
	// to a single chain and we error.
	// For lots of certificates, the time complexity is O(n^2).
	//
	// If a single list is left, then we have built the entire chain. Stop
	// iterating.
	for len(chains) > 1 {
		// If we were not able to merge two chains in this pass, then the chain is
		// broken and cannot be built. Error.
		mergedTwoChains := false

		// Pop the last chain off the list and attempt to find a chain it can be
		// merged with.
		lastChain := chains[len(chains)-1]
		chains = chains[:len(chains)-1]

		for i, chain := range chains {
			// attempt to add both chains together
			chain, ok := lastChain.tryMergeChain(chain)
			if ok {
				// If adding the chains together was successful, replace the chain at
				// index i with the new chain.
				chains[i] = chain
				mergedTwoChains = true
				break
			}
		}

		// If no chains were merged in this pass, the chain can never be built as a
		// single list, unless the bundle contains several paths because of
		// cross-signed certificates. Otherwise, error.
		if !mergedTwoChains {
			path := selectCrossSignedPath(suppliedCerts)
			if path == nil {
				return PEMBundle{}, errors.NewInvalidData("certificate chain is malformed or broken")
			}
			return path.toBundleAndCA()
		}
	}

	// There is only a single chain left at index 0. Return chain as PEM.
	return chains[0].toBundleAndCA()
}

// toBundleAndCA will return the PEM bundle of this chain.
func (c *chainNode) toBundleAndCA() (PEMBundle, error) {
	var (
		certs []*x509.Certificate
		ca    *x509.Certificate
	)

	for {
		// If the issuer is nil, we have hit the root of the chain. Assign the CA
		// to this certificate and stop traversing. If the certificate at the root
		// of the chain is not self-signed (i.e. is not a root CA), then also append
		// that certificate to the chain.

		// Root certificates are omitted from the chain as per
		// https://datatracker.ietf.org/doc/html/rfc5246#section-7.4.2
		// > [T]he self-signed certificate that specifies the root certificate authority
		// > MAY be omitted from the chain, under the assumption that the remote end must
		// > already possess it in order to validate it in any case.

		if c.issuer == nil {
			if len(certs) > 0 && !isSelfSignedCertificate(c.cert) {
				certs = append(certs, c.cert)
			}

			ca = c.cert
			break
		}

		// Add this node's certificate to the list at the end. Ready to check
		// next node up.
		certs = append(certs, c.cert)
		c = c.issuer
	}

	caPEM, err := EncodeX509(ca)
	if err != nil {
		return PEMBundle{}, err
	}

	// If no certificates parsed, then CA is the only certificate and should be
	// the chain. If the CA is also self-signed, then by definition it's also the
	// issuer and so can be placed in CAPEM too.
	if len(certs) == 0 {
		if isSelfSignedCertificate(ca) {
			return PEMBundle{ChainPEM: caPEM, CAPEM: caPEM}, nil
		}

		return PEMBundle{ChainPEM: caPEM}, nil
	}

	// Encode full certificate chain
	chainPEM, err := EncodeX509Chain(certs)
	if err != nil {
		return PEMBundle{}, err
	}

	// Return chain and ca
	return PEMBundle{CAPEM: caPEM, ChainPEM: chainPEM}, nil
}

// tryMergeChain glues two chains A and B together by adding one on top of
// the other. The function tries both gluing A on top of B and B on top of
// A, which is why the argument order for the two input chains does not
// matter.
//
// Glueability: We say that the chains A and B are glueable when either the
// leaf certificate of A can be verified using the root certificate of B,
// or that the leaf certificate of B can be verified using the root certificate
// of A.
//
// A leaf certificate C (as in "child") is verified by a certificate P
// (as in "parent"), when they satisfy C.CheckSignatureFrom(P). In the
// following diagram, C.CheckSignatureFrom(P) is satisfied, i.e., the
// signature ("sig") on the certificate C can be verified using the parent P:
//
//	     head                                         tail
//	+------+-------+      +------+-------+      +------+-------+
//	|      |       |      |      |       |      |      |       |
//	|      |  sig ------->|  C   |  sig ------->|  P   |       |
//	|      |       |      |      |       |      |      |       |
//	+------+-------+      +------+-------+      +------+-------+
//	leaf certificate                            root certificate
//
// The function returns false if the chains A and B are not glueable.
func (a *chainNode) tryMergeChain(b *chainNode) (*chainNode, bool) {
	bRoot := b.root()

	// b's root has been signed by a. Add a as parent of b's root.
	if bytes.Equal(bRoot.cert.RawIssuer, a.cert.RawSubject) &&
		bRoot.cert.CheckSignatureFrom(a.cert) == nil {
		bRoot.issuer = a
		return b, true
	}

	aRoot := a.root()

	// a's root has been signed by b. Add b as parent of a's root.
	if bytes.Equal(aRoot.cert.RawIssuer, b.cert.RawSubject) &&
		aRoot.cert.CheckSignatureFrom(b.cert) == nil {
		aRoot.issuer = b
		return a, true
	}

	// Chains cannot be added together.
	return a, false
}

// selectCrossSignedPath returns the preferred path from the leaf certificate to
// a CA, for a bundle in which cross-signed CA certificates allow several paths.
// It returns nil if there is not exactly one leaf certificate, if any
// certificate is not on some path from the leaf, or if there are too many
// possible issuers to check.
//
// Certificates with the same subject and public key are versions of the same
// entity, and an entity appears at most once in a path. See
// https://datatracker.ietf.org/doc/html/rfc4158#section-2.4.2
//
// Issuers put the certificate of the signing CA first, so the order of certs
// decides between equally good paths.
func selectCrossSignedPath(certs []*x509.Certificate) *chainNode {
	seen := make(map[string]bool, len(certs))
	certs = slices.DeleteFunc(slices.Clone(certs), func(cert *x509.Certificate) bool {
		duplicate := seen[string(cert.Raw)]
		seen[string(cert.Raw)] = true
		return duplicate
	})

	type entity struct{ subject, publicKey string }
	entityOf := func(cert *x509.Certificate) entity {
		return entity{string(cert.RawSubject), string(cert.RawSubjectPublicKeyInfo)}
	}

	bySubject := make(map[string][]*x509.Certificate)
	for _, cert := range certs {
		bySubject[string(cert.RawSubject)] = append(bySubject[string(cert.RawSubject)], cert)
	}

	signatureChecks := 0
	issuers := make(map[*x509.Certificate][]*x509.Certificate)
	isIssuer := make(map[entity]bool)
	for _, cert := range certs {
		for _, issuer := range bySubject[string(cert.RawIssuer)] {
			if entityOf(issuer) == entityOf(cert) {
				continue
			}
			signatureChecks++
			if signatureChecks > maxSignatureChecks {
				return nil
			}
			if cert.CheckSignatureFrom(issuer) == nil {
				issuers[cert] = append(issuers[cert], issuer)
				isIssuer[entityOf(issuer)] = true
			}
		}
	}

	var leaf *x509.Certificate
	for _, cert := range certs {
		if isIssuer[entityOf(cert)] {
			continue
		}
		if leaf != nil {
			return nil
		}
		leaf = cert
	}
	if leaf == nil {
		return nil
	}

	type path struct {
		head    *chainNode
		length  int
		rooted  bool
		expired bool
	}
	isBetter := func(a, b path) bool {
		if a.expired != b.expired {
			return !a.expired
		}
		if a.rooted != b.rooted {
			return a.rooted
		}
		return a.length > b.length
	}
	now := time.Now()

	// Each certificate is visited once. CAs can cross-sign each other in a loop,
	// so skip the entities which are already on the current path.
	visited := make(map[*x509.Certificate]path, len(certs))
	onPath := make(map[entity]bool)
	var bestPath func(cert *x509.Certificate) path
	bestPath = func(cert *x509.Certificate) path {
		if p, ok := visited[cert]; ok {
			return p
		}

		onPath[entityOf(cert)] = true
		var best path
		for _, issuer := range issuers[cert] {
			if onPath[entityOf(issuer)] {
				continue
			}
			if p := bestPath(issuer); best.head == nil || isBetter(p, best) {
				best = p
			}
		}
		delete(onPath, entityOf(cert))

		// Extend the best path of the issuers. Without an issuer, the path ends here.
		if best.head == nil {
			best.rooted = isSelfSignedCertificate(cert)
		}
		best.head = &chainNode{cert: cert, issuer: best.head}
		best.length++
		best.expired = best.expired || now.After(cert.NotAfter)

		visited[cert] = best
		return best
	}

	best := bestPath(leaf)
	if len(visited) != len(certs) {
		return nil
	}
	return best.head
}

// Return the root most node of this chain.
func (c *chainNode) root() *chainNode {
	for c.issuer != nil {
		c = c.issuer
	}

	return c
}

// isSelfSignedCertificate returns true if the given X.509 certificate has been
// signed by itself, which would make it a "root" certificate.
func isSelfSignedCertificate(cert *x509.Certificate) bool {
	return cert.CheckSignatureFrom(cert) == nil
}
