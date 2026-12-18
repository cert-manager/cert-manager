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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"net/url"
	"slices"

	"k8s.io/apimachinery/pkg/util/sets"

	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util"
)

// PrivateKeyMatchesSpec returns a list of violations for the provided private
// key against the provided CertificateSpec. It will return an empty list/ nil
// if there are no violations found. RSA, Ed25519, ECDSA and ML-DSA private keys
// are supported.
// An unknown key algorithm in the CertificateSpec is reported as a violation of
// spec.privateKey.algorithm. This should have been caught by the CertificateSpec
// validation already, but it can still happen, for example after a downgrade.
//
// Where spec.privateKey.size is unset, the key is matched against the implicit
// default for its algorithm. For ECDSA, keys on a curve that was the default in
// an earlier version of cert-manager also match, so that raising the default
// does not invalidate keys already stored in the cluster; see
// previousDefaultECDSAKeySizes. Callers that need to know what would be
// generated today, rather than what is acceptable, should not use this
// function.
func PrivateKeyMatchesSpec(pk crypto.PrivateKey, spec cmapi.CertificateSpec) []string {
	spec = *spec.DeepCopy()
	if spec.PrivateKey == nil {
		spec.PrivateKey = &cmapi.CertificatePrivateKey{}
	}
	switch spec.PrivateKey.Algorithm {
	case "", cmapi.RSAKeyAlgorithm:
		return rsaPrivateKeyMatchesSpec(pk, spec)
	case cmapi.Ed25519KeyAlgorithm:
		return ed25519PrivateKeyMatchesSpec(pk)
	case cmapi.ECDSAKeyAlgorithm:
		return ecdsaPrivateKeyMatchesSpec(pk, spec)
	case cmapi.MLDSAKeyAlgorithm:
		return mldsaPrivateKeyMatchesSpec(pk, spec)
	default:
		// This should never happen as the CertificateSpec validation should
		// catch this before it reaches this point. We don't panic, because a
		// single Certificate would then crash the controller for every
		// Certificate.
		return []string{"spec.privateKey.algorithm"}
	}
}

func rsaPrivateKeyMatchesSpec(pk crypto.PrivateKey, spec cmapi.CertificateSpec) []string {
	rsaPk, ok := pk.(*rsa.PrivateKey)
	if !ok {
		return []string{"spec.privateKey.algorithm"}
	}
	var violations []string
	// TODO: we should not use implicit defaulting here, and instead rely on
	//  defaulting performed within the Kubernetes apiserver here.
	//  This requires careful handling in order to not interrupt users upgrading
	//  from older versions.
	// The default RSA keySize is set to 2048. Raising it means doing for RSA
	// what previousDefaultECDSAKeySizes does for ECDSA, otherwise every RSA
	// Certificate which leaves the size unset is re-issued on upgrade.
	keySize := MinRSAKeySize
	if spec.PrivateKey.Size > 0 {
		keySize = spec.PrivateKey.Size
	}
	if rsaPk.N.BitLen() != keySize {
		violations = append(violations, "spec.privateKey.size")
	}
	return violations
}

func ecdsaPrivateKeyMatchesSpec(pk crypto.PrivateKey, spec cmapi.CertificateSpec) []string {
	ecdsaPk, ok := pk.(*ecdsa.PrivateKey)
	if !ok {
		return []string{"spec.privateKey.algorithm"}
	}
	var violations []string
	// NB: the matching TODO on rsaPrivateKeyMatchesSpec suggests replacing
	// this implicit defaulting with an API default on spec.privateKey.size.
	// Take care: apiextensions applies structural schema defaults on read as
	// well as on write, so adding one would write the current default onto
	// every stored Certificate that leaves the field unset, including those
	// whose keys are on an earlier default. That is the situation
	// previousDefaultECDSAKeySizes exists to avoid, and it would arrive with
	// the CRDs, before the controller that tolerates it.
	keySize := ecdsaPk.Curve.Params().BitSize

	// A pinned size is matched exactly, in either direction.
	if spec.PrivateKey.Size > 0 {
		if spec.PrivateKey.Size != keySize {
			violations = append(violations, "spec.privateKey.size")
		}
		return violations
	}

	// Otherwise the implicit default applies. Keys generated under a previous
	// default are accepted too, so that upgrading cert-manager does not by
	// itself re-key every ECDSA Certificate in the cluster. See
	// previousDefaultECDSAKeySizes.
	if keySize != DefaultECDSAKeySize &&
		!slices.Contains(previousDefaultECDSAKeySizes, keySize) {
		violations = append(violations, "spec.privateKey.size")
	}
	return violations
}

// UsesPreviousDefaultECDSAKeySize reports whether pk is an ECDSA key which
// matches spec only because keys generated under a previous default for
// spec.privateKey.size are still accepted; see previousDefaultECDSAKeySizes.
//
// Such a key is valid and is not a reason to re-issue, but it will not move to
// the current default on its own unless the Certificate's rotationPolicy
// allows cert-manager to replace it. Callers can use this to tell the user
// that a key is on a superseded curve. The key's size is returned alongside,
// so the caller does not have to repeat the type assertion.
func UsesPreviousDefaultECDSAKeySize(pk crypto.PrivateKey, spec cmapi.CertificateSpec) (int, bool) {
	if spec.PrivateKey == nil || spec.PrivateKey.Algorithm != cmapi.ECDSAKeyAlgorithm {
		return 0, false
	}
	// A pinned size is honoured as-is, whatever it is.
	if spec.PrivateKey.Size > 0 {
		return 0, false
	}
	ecdsaPk, ok := pk.(*ecdsa.PrivateKey)
	if !ok {
		return 0, false
	}
	keySize := ecdsaPk.Curve.Params().BitSize
	if !slices.Contains(previousDefaultECDSAKeySizes, keySize) {
		return 0, false
	}
	return keySize, true
}

func ed25519PrivateKeyMatchesSpec(pk crypto.PrivateKey) []string {
	_, ok := pk.(ed25519.PrivateKey)
	if !ok {
		return []string{"spec.privateKey.algorithm"}
	}

	return nil
}

func mldsaPrivateKeyMatchesSpec(pk crypto.PrivateKey, spec cmapi.CertificateSpec) []string {
	mldsaPk, ok := pk.(*mldsa.PrivateKey)
	if !ok {
		return []string{"spec.privateKey.algorithm"}
	}
	var violations []string
	// MLDSAParametersForSize applies the default ML-DSA parameter set,
	// ML-DSA-44. Like the RSA and ECDSA defaults, it isn't stored in the
	// Certificate, so changing it carries the same obligation; see
	// previousDefaultECDSAKeySizes.
	expectedParams, err := MLDSAParametersForSize(spec.PrivateKey.Size)
	if err != nil || mldsaPk.PublicKey().Parameters() != expectedParams {
		violations = append(violations, "spec.privateKey.size")
	}
	return violations
}

func ipSlicesMatch(parsedIPs []net.IP, stringIPs []string) bool {
	parsedStringIPs := make([]net.IP, len(stringIPs))

	for i, s := range stringIPs {
		parsedStringIPs[i] = net.ParseIP(s)
	}

	return util.EqualIPsUnsorted(parsedStringIPs, parsedIPs)
}

// uriSlicesMatch reports whether the parsed URIs (as found in an x509 CSR or
// certificate) match the URI strings from a CertificateSpec. The x509 parser
// normalizes URIs via url.Parse (e.g. it lowercases the scheme), so each spec
// URI is normalized the same way before comparing.
func uriSlicesMatch(parsedURIs []*url.URL, stringURIs []string) bool {
	parsedStringURIs := make([]*url.URL, len(stringURIs))
	for i, s := range stringURIs {
		u, err := url.Parse(s)
		if err != nil {
			return false
		}
		parsedStringURIs[i] = u
	}

	return util.EqualURLsUnsorted(parsedStringURIs, parsedURIs)
}

// RequestMatchesSpec compares a CertificateRequest with a CertificateSpec
// and returns a list of field names on the Certificate that do not match their
// counterpart fields on the CertificateRequest.
// If decoding the x509 certificate request fails, an error will be returned.
//
// The options are the ones the request was generated with by GenerateCSR.
// Only WithNameConstraints is used: unless it is enabled, the request cannot
// contain the NameConstraints extension, so spec.nameConstraints is not
// compared.
func RequestMatchesSpec(req *cmapi.CertificateRequest, spec cmapi.CertificateSpec, optFuncs ...GenerateCSROption) ([]string, error) {
	opts := &generateCSROptions{}
	for _, opt := range optFuncs {
		opt(opts)
	}

	x509req, err := DecodeX509CertificateRequestBytes(req.Spec.Request)
	if err != nil {
		return nil, err
	}

	// It is safe to mutate top-level fields in `spec` as it is not a pointer
	// meaning changes will not affect the caller.
	if spec.Subject == nil {
		spec.Subject = &cmapi.X509Subject{}
	}

	var violations []string

	if !ipSlicesMatch(x509req.IPAddresses, spec.IPAddresses) {
		violations = append(violations, "spec.ipAddresses")
	}

	if !uriSlicesMatch(x509req.URIs, spec.URIs) {
		violations = append(violations, "spec.uris")
	}

	if !util.EqualUnsorted(x509req.EmailAddresses, spec.EmailAddresses) {
		violations = append(violations, "spec.emailAddresses")
	}

	if !util.EqualUnsorted(x509req.DNSNames, spec.DNSNames) {
		violations = append(violations, "spec.dnsNames")
	}

	if spec.OtherNames != nil {
		matched, err := matchOtherNames(x509req.Extensions, spec.OtherNames)
		if err != nil {
			return nil, err
		}
		if !matched {
			violations = append(violations, "spec.otherNames")
		}
	}

	if opts.EncodeNameConstraints && !matchNameConstraints(x509req.Extensions, spec.NameConstraints) {
		violations = append(violations, "spec.nameConstraints")
	}

	if spec.LiteralSubject == "" {
		// Comparing Subject fields
		if x509req.Subject.CommonName != spec.CommonName {
			violations = append(violations, "spec.commonName")
		}
		if x509req.Subject.SerialNumber != spec.Subject.SerialNumber {
			violations = append(violations, "spec.subject.serialNumber")
		}
		if !util.EqualUnsorted(x509req.Subject.Organization, spec.Subject.Organizations) {
			violations = append(violations, "spec.subject.organizations")
		}
		if !util.EqualUnsorted(x509req.Subject.Country, spec.Subject.Countries) {
			violations = append(violations, "spec.subject.countries")
		}
		if !util.EqualUnsorted(x509req.Subject.Locality, spec.Subject.Localities) {
			violations = append(violations, "spec.subject.localities")
		}
		if !util.EqualUnsorted(x509req.Subject.OrganizationalUnit, spec.Subject.OrganizationalUnits) {
			violations = append(violations, "spec.subject.organizationalUnits")
		}
		if !util.EqualUnsorted(x509req.Subject.PostalCode, spec.Subject.PostalCodes) {
			violations = append(violations, "spec.subject.postalCodes")
		}
		if !util.EqualUnsorted(x509req.Subject.Province, spec.Subject.Provinces) {
			violations = append(violations, "spec.subject.provinces")
		}
		if !util.EqualUnsorted(x509req.Subject.StreetAddress, spec.Subject.StreetAddresses) {
			violations = append(violations, "spec.subject.streetAddresses")
		}

	} else {
		// we have a LiteralSubject, generate the RDNSequence and encode it to compare
		// with the request's subject

		rdnSequenceFromCertificate, err := UnmarshalSubjectStringToRDNSequence(spec.LiteralSubject)
		if err != nil {
			return nil, err
		}

		asn1Sequence, err := asn1.Marshal(rdnSequenceFromCertificate)
		if err != nil {
			return nil, err
		}

		if !bytes.Equal(x509req.RawSubject, asn1Sequence) {
			violations = append(violations, "spec.literalSubject")
		}
	}

	if req.Spec.IsCA != spec.IsCA {
		violations = append(violations, "spec.isCA")
	}
	if !util.EqualKeyUsagesUnsorted(req.Spec.Usages, spec.Usages) {
		violations = append(violations, "spec.usages")
	}
	if req.Spec.Duration != nil && spec.Duration != nil &&
		req.Spec.Duration.Duration != spec.Duration.Duration {
		violations = append(violations, "spec.duration")
	}
	// RequestMatchesSpec compares the IssuerRef in the CertificateRequest and
	// CertificateSpec, regardless of any differences which are solely due to
	// the presence or absence of default group (cert-manager.io) and kind (Issuer).
	//
	// We do not want to re-issue the Certificate if the user explicitly adds
	// the default issuer group and kind.
	// Nor do we want to re-issue if the user removes the default issuer group and kind.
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
	if req.Spec.IssuerRef.Name != spec.IssuerRef.Name ||
		!apiutil.IssuerKindsEqual(req.Spec.IssuerRef.Kind, spec.IssuerRef.Kind) ||
		!apiutil.IssuerGroupsEqual(req.Spec.IssuerRef.Group, spec.IssuerRef.Group) {
		violations = append(violations, "spec.issuerRef")
	}

	// TODO: check spec.EncodeBasicConstraintsInRequest and spec.EncodeUsagesInRequest

	return violations, nil
}

func matchOtherNames(extension []pkix.Extension, specOtherNames []cmapi.OtherName) (bool, error) {
	x509SANExtension, err := extractSANExtension(extension)
	if err != nil {
		return false, nil //nolint:nilerr
	}

	x509GeneralNames, err := UnmarshalSANs(x509SANExtension.Value)
	if err != nil {
		return false, err
	}

	x509OtherNames := make([]cmapi.OtherName, 0, len(x509GeneralNames.OtherNames))
	for _, otherName := range x509GeneralNames.OtherNames {

		var otherNameInnerValue asn1.RawValue
		// We have to perform one more level of unwrapping because value is still context specific class
		// tagged 0
		_, err := asn1.Unmarshal(otherName.Value.Bytes, &otherNameInnerValue)
		if err != nil {
			return false, err
		}

		uv, err := UnmarshalUniversalValue(otherNameInnerValue)
		if err != nil {
			return false, err
		}

		if uv.Type() != UniversalValueTypeUTF8String {
			// This means the CertificateRequest's otherName was not an utf8 value
			return false, fmt.Errorf("otherName is not an utf8 value, got: %v", uv.Type())
		}

		x509OtherNames = append(x509OtherNames, cmapi.OtherName{
			OID:       otherName.TypeID.String(),
			UTF8Value: uv.UTF8String,
		})
	}

	if !util.EqualOtherNamesUnsorted(x509OtherNames, specOtherNames) {
		return false, nil
	}

	return true, nil
}

// matchNameConstraints reports whether the NameConstraints extension in
// extensions is the one that GenerateCSR encodes for the given spec: either
// both are absent, or both are present with the same criticality and the same
// constraints, in any order.
//
// A spec that cannot be converted (for example one with an invalid CIDR, which
// the webhook rejects) or an extension that cannot be parsed does not match:
// the request was not encoded for this spec.
func matchNameConstraints(extensions []pkix.Extension, spec *cmapi.NameConstraints) bool {
	expected, err := nameConstraintsFromSpec(spec)
	if err != nil {
		return false
	}

	var actual *NameConstraints
	var actualCritical bool
	for _, extension := range extensions {
		if !extension.Id.Equal(OIDExtensionNameConstraints) {
			continue
		}

		actual, err = UnmarshalNameConstraints(extension.Value)
		if err != nil {
			return false
		}
		actualCritical = extension.Critical
		break
	}

	if expected == nil || actual == nil {
		return expected == nil && actual == nil
	}

	return spec.Critical == actualCritical && nameConstraintsEqualUnsorted(*expected, *actual)
}

func nameConstraintsEqualUnsorted(a, b NameConstraints) bool {
	ipNetsToStrings := func(ipNets []*net.IPNet) []string {
		strs := make([]string, 0, len(ipNets))
		for _, ipNet := range ipNets {
			strs = append(strs, ipNet.String())
		}
		return strs
	}

	return util.EqualUnsorted(a.PermittedDNSDomains, b.PermittedDNSDomains) &&
		util.EqualUnsorted(ipNetsToStrings(a.PermittedIPRanges), ipNetsToStrings(b.PermittedIPRanges)) &&
		util.EqualUnsorted(a.PermittedEmailAddresses, b.PermittedEmailAddresses) &&
		util.EqualUnsorted(a.PermittedURIDomains, b.PermittedURIDomains) &&
		util.EqualUnsorted(a.ExcludedDNSDomains, b.ExcludedDNSDomains) &&
		util.EqualUnsorted(ipNetsToStrings(a.ExcludedIPRanges), ipNetsToStrings(b.ExcludedIPRanges)) &&
		util.EqualUnsorted(a.ExcludedEmailAddresses, b.ExcludedEmailAddresses) &&
		util.EqualUnsorted(a.ExcludedURIDomains, b.ExcludedURIDomains)
}

// FuzzyX509AltNamesMatchSpec will compare a X509 Certificate to a CertificateSpec
// and return a list of 'violations' for any fields that do not match their counterparts.
//
// This is a purposely less comprehensive check than RequestMatchesSpec as some
// issuers override/force certain fields.
//
// Deprecated: This function is very fuzzy and makes too many assumptions about
// how the issuer maps a CSR to a certificate. We only keep it for backward compatibility
// reasons, but use other comparison functions when possible.
func FuzzyX509AltNamesMatchSpec(x509cert *x509.Certificate, spec cmapi.CertificateSpec) []string {
	var violations []string

	// Perform a 'loose' check on the x509 certificate to determine if the
	// commonName and dnsNames fields are up to date.
	// This check allows names to move between the DNSNames and CommonName
	// field freely in order to account for CAs behaviour of promoting DNSNames
	// to be CommonNames or vice-versa.
	expectedDNSNames := sets.New(spec.DNSNames...)
	if spec.CommonName != "" {
		expectedDNSNames.Insert(spec.CommonName)
	}
	allDNSNames := sets.New(x509cert.DNSNames...)
	if x509cert.Subject.CommonName != "" {
		allDNSNames.Insert(x509cert.Subject.CommonName)
	}
	if !allDNSNames.Equal(expectedDNSNames) {
		// We know a mismatch occurred, so now determine which fields mismatched.
		if (spec.CommonName != "" && !allDNSNames.Has(spec.CommonName)) || (x509cert.Subject.CommonName != "" && !expectedDNSNames.Has(x509cert.Subject.CommonName)) {
			violations = append(violations, "spec.commonName")
		}

		if !allDNSNames.HasAll(spec.DNSNames...) || !expectedDNSNames.HasAll(x509cert.DNSNames...) {
			violations = append(violations, "spec.dnsNames")
		}
	}

	if !ipSlicesMatch(x509cert.IPAddresses, spec.IPAddresses) {
		violations = append(violations, "spec.ipAddresses")
	}

	if !uriSlicesMatch(x509cert.URIs, spec.URIs) {
		violations = append(violations, "spec.uris")
	}

	if !util.EqualUnsorted(x509cert.EmailAddresses, spec.EmailAddresses) {
		violations = append(violations, "spec.emailAddresses")
	}

	return violations
}

func extractSANExtension(extensions []pkix.Extension) (pkix.Extension, error) {
	oidExtensionSubjectAltName := []int{2, 5, 29, 17}

	for _, extension := range extensions {
		if extension.Id.Equal(oidExtensionSubjectAltName) {
			return extension, nil
		}
	}

	return pkix.Extension{}, fmt.Errorf("SAN extension not present!")
}
