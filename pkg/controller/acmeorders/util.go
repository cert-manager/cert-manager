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

package acmeorders

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cert-manager/cert-manager/pkg/acme"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	"github.com/cert-manager/cert-manager/pkg/api/util"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	"github.com/cert-manager/cert-manager/pkg/util/solverpicker"
)

var (
	orderGvk = cmacme.SchemeGroupVersion.WithKind("Order")
)

// buildPartialRequiredChallenges builds partial required ACME challenges by
// looking at authorization on order spec and related issuer. It does not call
// ACME. ensureKeysForChallenge must be called before creating the Challenge.
func buildPartialRequiredChallenges(ctx context.Context, issuer cmapi.GenericIssuer, o *cmacme.Order) ([]*cmacme.Challenge, error) {
	chs := make([]*cmacme.Challenge, 0)
	for _, a := range o.Status.Authorizations {
		if a.InitialState == cmacme.Valid {
			wc := false
			if a.Wildcard != nil {
				wc = *a.Wildcard
			}
			logf.FromContext(ctx).V(logf.DebugLevel).Info("Authorization already valid, not creating Challenge resource", "identifier", a.Identifier, "is_wildcard", wc)
			continue
		}
		ch, err := buildPartialChallenge(ctx, issuer, o, a)
		if err != nil {
			return nil, err
		}
		chs = append(chs, ch)
	}
	return chs, nil
}

// buildPartialChallenge builds a challenge for the required ACME Authorization.
// The spec will be populated with fields that can be determined by looking at
// the ACME Authorization object returned in Order.
func buildPartialChallenge(ctx context.Context, issuer cmapi.GenericIssuer, o *cmacme.Order, authz cmacme.ACMEAuthorization) (*cmacme.Challenge, error) {
	chSpec, err := partialChallengeSpecForAuthorization(ctx, issuer, o, authz)
	if err != nil {
		// TODO: in this case, we should probably not return the error as it's
		//  unlikely we can make it succeed by retrying.
		return nil, err
	}

	chName, err := util.ComputeName(o.Name, chSpec)
	if err != nil {
		return nil, err
	}

	return &cmacme.Challenge{
		Name:      chName,
		Namespace: o.Namespace,
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(o, orderGvk),
		},
		Spec: *chSpec,
	}, nil
}

// partialChallengeSpecForAuthorization builds a partial challenge spec by
// looking at the ACME authorization object and issuer. It does not make any
// ACME calls.
func partialChallengeSpecForAuthorization(ctx context.Context, issuer cmapi.GenericIssuer, o *cmacme.Order, authz cmacme.ACMEAuthorization) (*cmacme.ChallengeSpec, error) {
	// 1. fetch solvers from issuer
	solvers := issuer.GetSpec().ACME.Solvers

	wc := false
	if authz.Wildcard != nil {
		wc = *authz.Wildcard
	}
	domainToFind := authz.Identifier
	if wc {
		domainToFind = "*." + domainToFind
	}

	selectedSolver, selectedChallenge := solverpicker.Pick(ctx, domainToFind, authz.Challenges, solvers, o)
	if selectedSolver == nil || selectedChallenge == nil {
		return nil, fmt.Errorf("no configured challenge solvers can be used for this challenge")
	}

	// It should never be possible for this case to be hit as earlier in this
	// method we already assert that the challenge type is one of 'http-01'
	// or 'dns-01'.
	chType, err := challengeType(selectedChallenge.Type)
	if err != nil {
		return nil, err
	}

	// 4. handle overriding the HTTP01 ingress class and name fields using the
	//    ACMECertificateHTTP01IngressNameOverride & Class annotations
	if err := applyIngressParameterAnnotationOverrides(o, selectedSolver); err != nil {
		return nil, err
	}

	// 5. handle overriding of HTTP01 HTTPRoute parentRef annotations using
	// ACMECertificateHTTP01ParentRefName, Kind, and Namespace annotations
	if err := applyGatewayAPIAnnotationParentRefOverride(o, selectedSolver); err != nil {
		return nil, err
	}

	// 6. construct Challenge resource with spec.solver field set
	return &cmacme.ChallengeSpec{
		AuthorizationURL: authz.URL,
		Type:             chType,
		URL:              selectedChallenge.URL,
		DNSName:          authz.Identifier,
		Token:            selectedChallenge.Token,
		// selectedSolver cannot be nil due to the check above.
		Solver:    *selectedSolver,
		Wildcard:  wc,
		IssuerRef: o.Spec.IssuerRef,
	}, nil
}

func challengeType(t string) (cmacme.ACMEChallengeType, error) {
	switch t {
	case "http-01":
		return cmacme.ACMEChallengeTypeHTTP01, nil
	case "dns-01":
		return cmacme.ACMEChallengeTypeDNS01, nil
	default:
		return "", fmt.Errorf("unsupported challenge type: %v", t)
	}
}

func applyIngressParameterAnnotationOverrides(o *cmacme.Order, s *cmacme.ACMEChallengeSolver) error {
	if s.HTTP01 == nil || s.HTTP01.Ingress == nil || o.Annotations == nil {
		return nil
	}

	manualIngressName, hasManualIngressName := o.Annotations[cmacme.ACMECertificateHTTP01IngressNameOverride]
	manualIngressClass, hasManualIngressClass := o.Annotations[cmacme.ACMECertificateHTTP01IngressClassOverride]
	manualIngressClassName, hasManualIngressClassName := o.Annotations[cmacme.ACMECertificateHTTP01IngressClassNameOverride]

	// only one of override annotations may be specified at once
	numOverrides := 0
	if hasManualIngressName {
		numOverrides++
	}
	if hasManualIngressClass {
		numOverrides++
	}
	if hasManualIngressClassName {
		numOverrides++
	}
	if numOverrides > 1 {
		return fmt.Errorf("may not specify more than one of: name, class, ingressClassName override annotations")
	}
	// if an override annotation is specified, clear out the existing solver
	// config
	if hasManualIngressClass || hasManualIngressClassName || hasManualIngressName {
		s.HTTP01.Ingress.Class = nil
		s.HTTP01.Ingress.IngressClassName = nil
		s.HTTP01.Ingress.Name = ""
	}
	if hasManualIngressName {
		s.HTTP01.Ingress.Name = manualIngressName
	}
	if hasManualIngressClass {
		s.HTTP01.Ingress.Class = &manualIngressClass
	}
	if hasManualIngressClassName {
		s.HTTP01.Ingress.IngressClassName = &manualIngressClassName
	}

	return nil
}

func applyGatewayAPIAnnotationParentRefOverride(o *cmacme.Order, s *cmacme.ACMEChallengeSolver) error {
	if s.HTTP01 == nil || s.HTTP01.GatewayHTTPRoute == nil || o.Annotations == nil {
		return nil
	}

	parentRefName, hasParentRefName := o.Annotations[cmacme.ACMECertificateHTTP01ParentRefName]
	parentRefKind, hasParentRefKind := o.Annotations[cmacme.ACMECertificateHTTP01ParentRefKind]

	// We are ok if both of them don't exist as we fall back to the parentRef from solver config
	// in the issuer.
	if hasParentRefName != hasParentRefKind {
		return fmt.Errorf("cannot specify only one of parentRefName, parentRefKind override annotations")
	}

	if hasParentRefKind && hasParentRefName {
		nsStr := o.GetNamespace()
		if parentRefNamespace, ok := o.Annotations[cmacme.ACMECertificateHTTP01ParentRefNamespace]; ok && parentRefNamespace != "" {
			nsStr = parentRefNamespace
		}
		ns := gwapi.Namespace(nsStr)
		name := gwapi.ObjectName(parentRefName)
		kind := gwapi.Kind(parentRefKind)

		filtered := make([]gwapi.ParentReference, 0, len(s.HTTP01.GatewayHTTPRoute.ParentRefs))
		for _, pr := range s.HTTP01.GatewayHTTPRoute.ParentRefs {
			// Drop the issuer-configured parentRef if it matches the annotation override target.
			// A nil Kind in issuer config is treated as matching any kind for this name/ns pair.
			sameNamespace := pr.Namespace != nil && *pr.Namespace == ns
			sameName := pr.Name == name
			sameKind := pr.Kind == nil || *pr.Kind == kind

			// TODO: we are ignoring section checks until we come up with an approach to support section name overrides.
			if sameNamespace && sameName && sameKind {
				continue
			}

			filtered = append(filtered, pr)
		}

		filtered = append(filtered, gwapi.ParentReference{
			Name:      name,
			Namespace: &ns,
			Kind:      &kind,
		})

		s.HTTP01.GatewayHTTPRoute.ParentRefs = filtered
	}

	// If after processing annotations we don't find any parentRefs this means the HTTPRoute
	// would be invalid logically (if not according to spec). This validation was before in
	// admission webhook but we can't use it because parentRefs on solver config is optional now.
	if len(s.HTTP01.GatewayHTTPRoute.ParentRefs) == 0 {
		return fmt.Errorf("must specify parentRefs either through annotations or solver config")
	}

	return nil
}

func ensureKeysForChallenges(cl acmecl.Interface, challenges []*cmacme.Challenge) ([]*cmacme.Challenge, error) {
	for _, ch := range challenges {
		var (
			key string
			err error
		)
		switch ch.Spec.Type {
		case cmacme.ACMEChallengeTypeHTTP01:
			key, err = cl.HTTP01ChallengeResponse(ch.Spec.Token)
		case cmacme.ACMEChallengeTypeDNS01:
			key, err = cl.DNS01ChallengeRecord(ch.Spec.Token)
		default:
			return nil, fmt.Errorf("challenge %s has unsupported challenge type: %s", ch.Name, ch.Spec.Type)
		}
		if err != nil {
			return nil, err
		}
		ch.Spec.Key = key
	}
	return challenges, nil
}

func anyChallengesFailed(chs []*cmacme.Challenge) bool {
	for _, ch := range chs {
		if acme.IsFailureState(ch.Status.State) {
			return true
		}
	}
	return false
}

// maxFailedChallengesInReason is the number of failed Challenges that the
// Order reason describes. The CertificateRequest, the Certificate and an
// Event all copy the reason, so it must stay short for an Order with many
// names.
const maxFailedChallengesInReason = 3

// unreachableACMEProblemTypes are the RFC 8555 section 6.7 error types which
// say the ACME server could not reach the challenge.
var unreachableACMEProblemTypes = []string{"dns", "connection"}

// acmeProblemTypeRegexp finds the ACME problem types in a Challenge reason.
// It matches the end of the problem type URN and the colon that separates
// it from the detail, so that it finds both the RFC "urn:ietf:params:acme:error:"
// prefix and the pre-RFC "urn:acme:error:" prefix still used by some servers.
var acmeProblemTypeRegexp = regexp.MustCompile(`acme:error:([A-Za-z]+):`)

// isUnreachableChallengeReason reports whether a Challenge reason names at
// least one ACME problem type, and every type it names is one of
// unreachableACMEProblemTypes. A reason can name several types, because an
// authorization error lists the error of every challenge in the
// authorization, and each error can have subproblems.
func isUnreachableChallengeReason(reason string) bool {
	problemTypes := acmeProblemTypeRegexp.FindAllStringSubmatch(reason, -1)
	for _, problemType := range problemTypes {
		if !slices.Contains(unreachableACMEProblemTypes, problemType[1]) {
			return false
		}
	}
	return len(problemTypes) > 0
}

// failedChallengesReason describes the Challenges in a failure state,
// quoting the reason the Challenge controller recorded. It describes the
// first maxFailedChallengesInReason of them and counts the rest.
//
// The reason starts with acme.UnreachableChallengesReason if the ACME
// server could not reach any of the failed Challenges. It does not if any
// Challenge failed for another reason, because retrying sooner cannot fix
// that Challenge.
func failedChallengesReason(chs []*cmacme.Challenge) string {
	var reasons []string
	failed := 0
	allUnreachable := true
	for _, ch := range chs {
		if !acme.IsFailureState(ch.Status.State) {
			continue
		}
		failed++
		allUnreachable = allUnreachable && isUnreachableChallengeReason(ch.Status.Reason)
		if failed > maxFailedChallengesInReason {
			continue
		}
		name := ch.Spec.DNSName
		if ch.Spec.Wildcard {
			name = "*." + name
		}
		reason := fmt.Sprintf("%s challenge for %q is %s", ch.Spec.Type, name, ch.Status.State)
		if ch.Status.Reason != "" {
			reason += ": " + ch.Status.Reason
		}
		reasons = append(reasons, reason)
	}
	if failed == 0 {
		return ""
	}
	reason := strings.Join(reasons, "; ")
	if failed > maxFailedChallengesInReason {
		reason += fmt.Sprintf("; and %d more failed challenges", failed-maxFailedChallengesInReason)
	}
	if allUnreachable {
		reason = acme.UnreachableChallengesReason + ": " + reason
	}
	return reason
}

func allChallengesFinal(chs []*cmacme.Challenge) bool {
	for _, ch := range chs {
		if !acme.IsFinalState(ch.Status.State) {
			return false
		}
	}
	return true
}
