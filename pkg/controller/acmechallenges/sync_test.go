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

package acmechallenges

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/workqueue"
	fakeclock "k8s.io/utils/clock/testing"

	accountstest "github.com/cert-manager/cert-manager/pkg/acme/accounts/test"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	v1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	"github.com/cert-manager/cert-manager/pkg/issuer"
	"github.com/cert-manager/cert-manager/test/unit/gen"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

// Present the challenge value with the given solver.
func (f *fakeSolver) Present(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
	return f.fakePresent(ctx, issuer, ch)
}

// Check should return Error only if propagation check cannot be performed.
// It MUST return `false, nil` if it can contact all relevant services and all it is
// doing is waiting for propagation
func (f *fakeSolver) Check(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
	return f.fakeCheck(ctx, issuer, ch)
}

// CleanUp will remove challenge records for a given solver.
// This may involve deleting resources in the Kubernetes API Server, or
// communicating with other external components (e.g., DNS providers).
func (f *fakeSolver) CleanUp(ctx context.Context, ch *cmacme.Challenge) error {
	return f.fakeCleanUp(ctx, ch)
}

type fakeSolver struct {
	fakePresent func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error
	fakeCheck   func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error
	fakeCleanUp func(ctx context.Context, ch *cmacme.Challenge) error
}

type testT struct {
	challenge  *cmacme.Challenge
	builder    *testpkg.Builder
	httpSolver *fakeSolver
	dnsSolver  *fakeSolver
	expectErr  bool
	acmeClient *acmecl.FakeACME
}

func TestSyncHappyPath(t *testing.T) {
	testIssuerHTTP01Enabled := gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{
		Solvers: []cmacme.ACMEChallengeSolver{
			{
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}))
	baseChallenge := gen.Challenge("testchal",
		gen.SetChallengeIssuer(cmmeta.IssuerReference{
			Name: "testissuer",
		}),
		gen.SetChallengeFinalizers([]string{cmacme.ACMEDomainQualifiedFinalizer}),
	)
	deletedChallenge := gen.ChallengeFrom(baseChallenge,
		gen.SetChallengeDeletionTimestamp(metav1.Now()))
	oldPresentedAt := metav1.NewTime(time.Now().Add(-time.Minute))
	presentedNow := metav1.NewTime(time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC))

	simulatedCleanupError := &godo.ErrorResponse{
		Response:  &http.Response{StatusCode: http.StatusTooManyRequests, Request: &http.Request{}},
		Message:   "Too many requests",
		RequestID: "SOMEREQUESTID",
	}
	tests := map[string]testT{
		"cleanup if the challenge is deleted and remove the finalizer (step1: finalizer set)": {
			challenge: gen.ChallengeFrom(deletedChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(ctx context.Context, ch *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{
					gen.ChallengeFrom(deletedChallenge,
						gen.SetChallengeProcessing(true),
						gen.SetChallengeURL("testurl"),
						gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					),
					testIssuerHTTP01Enabled,
				},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewPatchActionWithOptions(cmacme.SchemeGroupVersion.WithResource("challenges"),
						gen.DefaultTestNamespace,
						"testchal",
						types.ApplyPatchType,
						[]byte(`{"kind":"Challenge","apiVersion":"acme.cert-manager.io/v1","metadata":{"name":"testchal","namespace":"default-unit-test-ns","uid":""}}`),
						metav1.PatchOptions{Force: new(true), FieldManager: testpkg.FieldManager},
					)),
				},
			},
		},
		"cleanup if the challenge is deleted and remove the finalizer (step2: finalizer no longer set)": {
			challenge: gen.ChallengeFrom(deletedChallenge,
				gen.SetChallengeFinalizers(nil),
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(ctx context.Context, ch *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{
					gen.ChallengeFrom(deletedChallenge,
						gen.SetChallengeFinalizers(nil),
						gen.SetChallengeProcessing(true),
						gen.SetChallengeURL("testurl"),
						gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					),
					testIssuerHTTP01Enabled,
				},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
							"status",
							gen.DefaultTestNamespace,
							gen.ChallengeFrom(deletedChallenge,
								gen.SetChallengeFinalizers(nil),
								gen.SetChallengeProcessing(false),
								gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
								gen.SetChallengeURL("testurl"),
							))),
				},
			},
		},
		"if the challenge is deleted and the cleanup fails, set the reason without the unique request ID": {
			challenge: gen.ChallengeFrom(deletedChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return simulatedCleanupError
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{
					gen.ChallengeFrom(deletedChallenge,
						gen.SetChallengeProcessing(true),
						gen.SetChallengeURL("testurl"),
						gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					),
					testIssuerHTTP01Enabled,
				},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
							"status",
							gen.DefaultTestNamespace,
							gen.ChallengeFrom(deletedChallenge,
								gen.SetChallengeProcessing(true),
								gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
								gen.SetChallengeURL("testurl"),
								gen.SetChallengeReason("Error cleaning up challenge: <redacted DigitalOcean SDK error: godo.ErrorResponse: see events and logs for details>"),
							))),
				},
				ExpectedEvents: []string{
					fmt.Sprintf("Warning CleanUpError Error cleaning up challenge: %s", simulatedCleanupError),
				},
			},
			expectErr: true,
		},
		"if finalizer is missing, add it": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeFinalizers(nil),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeFinalizers(nil),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewPatchActionWithOptions(cmacme.SchemeGroupVersion.WithResource("challenges"),
						gen.DefaultTestNamespace,
						"testchal",
						types.ApplyPatchType,
						[]byte(`{"kind":"Challenge","apiVersion":"acme.cert-manager.io/v1","metadata":{"name":"testchal","namespace":"default-unit-test-ns","uid":"","finalizers":["acme.cert-manager.io/finalizer"]}}`),
						metav1.PatchOptions{Force: new(true), FieldManager: testpkg.FieldManager},
					)),
				},
			},
			expectErr: false,
		},
		"if GetAuthorization doesn't return challenge, error": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
							"status",
							gen.DefaultTestNamespace,
							gen.ChallengeFrom(baseChallenge,
								gen.SetChallengeURL("testurl"),
								gen.SetChallengeProcessing(true),
								gen.SetChallengeReason("unexpected non-ACME API error: challenge was not present in authorization"),
								gen.SetChallengeState(cmacme.Errored)))),
				},
			},
			expectErr: true,
			acmeClient: &acmecl.FakeACME{
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return &acmeapi.Authorization{
						Challenges: []*acmeapi.Challenge{
							{URI: "foo", Status: acmeapi.StatusPending},
						},
					}, nil
				},
			},
		},
		"if GetAuthorization returns challenge ready, update ready": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
							"status",
							gen.DefaultTestNamespace,
							gen.ChallengeFrom(baseChallenge,
								gen.SetChallengeProcessing(true),
								gen.SetChallengeURL("testurl"),
								gen.SetChallengeState(cmacme.Ready),
							))),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return &acmeapi.Authorization{
						Challenges: []*acmeapi.Challenge{
							{URI: "testurl", Status: acmeapi.StatusReady},
						},
					}, nil
				},
			},
		},
		"update status if state is unknown": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(
						coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
							"status",
							gen.DefaultTestNamespace,
							gen.ChallengeFrom(baseChallenge,
								gen.SetChallengeProcessing(true),
								gen.SetChallengeURL("testurl"),
								gen.SetChallengeState(cmacme.Pending),
							))),
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return &acmeapi.Authorization{
						Challenges: []*acmeapi.Challenge{
							{URI: "testurl", Status: acmeapi.StatusPending},
						},
					}, nil
				},
			},
		},
		"call Present and update challenge status to presented": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
			),
			httpSolver: &fakeSolver{
				fakePresent: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return nil
				},
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return fmt.Errorf("some error")
				},
			},
			builder: &testpkg.Builder{
				Clock: fakeclock.NewFakeClock(presentedNow.Time),
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Pending),
							gen.SetChallengePresented(true),
							gen.SetChallengePresentedAt(presentedNow),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengeReason("Waiting for HTTP-01 challenge propagation: some error"),
						))),
				},
				ExpectedEvents: []string{
					//nolint: dupword
					"Normal Presented Presented challenge using HTTP-01 challenge mechanism",
				},
			},
		},
		// PresentedAt may be missing on challenges that were already in the
		// presented state before the controller started recording it, for example
		// during upgrade or version-skew scenarios.
		"backfill presentedAt for an already presented challenge when waitInsteadOfSelfCheck is configured": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
				gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
			),
			httpSolver: &fakeSolver{},
			builder: &testpkg.Builder{
				Clock: fakeclock.NewFakeClock(presentedNow.Time),
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
					gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Pending),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(true),
							gen.SetChallengePresentedAt(presentedNow),
							gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
							gen.SetChallengeReason("Waiting 30s before accepting HTTP-01 challenge without self-check"),
						))),
				},
			},
		},
		"accept the challenge after waitInsteadOfSelfCheck elapses without running self-check": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeDNSName("test.com"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
				gen.SetChallengePresentedAt(oldPresentedAt),
				gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
			),
			httpSolver: &fakeSolver{
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return fmt.Errorf("some error")
				},
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeDNSName("test.com"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
					gen.SetChallengePresentedAt(oldPresentedAt),
					gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeDNSName("test.com"),
							gen.SetChallengeState(cmacme.Valid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(true),
							gen.SetChallengePresentedAt(oldPresentedAt),
							gen.SetChallengeWaitInsteadOfSelfCheck(metav1.Duration{Duration: 30 * time.Second}),
							gen.SetChallengeReason("Successfully authorized domain"),
						))),
				},
				ExpectedEvents: []string{
					`Normal DomainVerified Domain "test.com" verified with "HTTP-01" validation`,
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAccept: func(context.Context, *acmeapi.Challenge) (*acmeapi.Challenge, error) {
					return &acmeapi.Challenge{Status: acmeapi.StatusPending}, nil
				},
				FakeWaitAuthorization: func(context.Context, string) (*acmeapi.Authorization, error) {
					return &acmeapi.Authorization{Status: acmeapi.StatusValid}, nil
				},
			},
		},
		"accept the challenge if the self check is passing": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeDNSName("test.com"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return nil
				},
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeDNSName("test.com"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeDNSName("test.com"),
							gen.SetChallengeState(cmacme.Valid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(true),
							gen.SetChallengeReason("Successfully authorized domain"),
						))),
				},
				ExpectedEvents: []string{
					`Normal DomainVerified Domain "test.com" verified with "HTTP-01" validation`,
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAccept: func(context.Context, *acmeapi.Challenge) (*acmeapi.Challenge, error) {
					// return something other than valid here so we can verify that
					// the challenge.status.state is set to the *authorizations*
					// status and not the challenges
					return &acmeapi.Challenge{Status: acmeapi.StatusPending}, nil
				},
				FakeWaitAuthorization: func(context.Context, string) (*acmeapi.Authorization, error) {
					return &acmeapi.Authorization{Status: acmeapi.StatusValid}, nil
				},
			},
		},
		"mark certificate as failed if accepting the authorization fails": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return nil
				},
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Invalid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(true),
							gen.SetChallengeReason("Error accepting authorization: acme: authorization error for example.com: an error happened"),
						))),
				},
				ExpectedEvents: []string{
					"Warning Failed Accepting challenge authorization failed: acme: authorization error for example.com: an error happened",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAccept: func(context.Context, *acmeapi.Challenge) (*acmeapi.Challenge, error) {
					// return something other than invalid here so we can verify that
					// the challenge.status.state is set to the *authorizations*
					// status and not the challenges
					return &acmeapi.Challenge{Status: acmeapi.StatusPending}, nil
				},
				FakeWaitAuthorization: func(context.Context, string) (*acmeapi.Authorization, error) {
					return nil, &acmeapi.AuthorizationError{
						URI:        "http://testerroruri",
						Identifier: "example.com",
						Errors: []error{
							fmt.Errorf("an error happened"),
						},
					}
				},
			},
		},
		"correctly persist ACME authorization error details as Challenge failure reason": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return nil
				},
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeProcessing(true),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Invalid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(true),
							gen.SetChallengeReason("Error accepting authorization: acme: authorization error for example.com: 400 fakeerror: this is a very detailed error"),
						))),
				},
				ExpectedEvents: []string{
					"Warning Failed Accepting challenge authorization failed: acme: authorization error for example.com: 400 fakeerror: this is a very detailed error",
				},
			},
			acmeClient: &acmecl.FakeACME{
				FakeAccept: func(context.Context, *acmeapi.Challenge) (*acmeapi.Challenge, error) {
					// return something other than invalid here so we can verify that
					// the challenge.status.state is set to the *authorizations*
					// status and not the challenges
					return &acmeapi.Challenge{Status: acmeapi.StatusPending}, nil
				},
				FakeWaitAuthorization: func(context.Context, string) (*acmeapi.Authorization, error) {
					return nil, &acmeapi.AuthorizationError{
						URI:        "http://testerroruri",
						Identifier: "example.com",
						Errors: []error{
							&acmeapi.Error{
								StatusCode:  400,
								ProblemType: "fakeerror",
								Detail:      "this is a very detailed error",
							},
						},
					}
				},
			},
		},
		"cleanup the challenge resources if it is in a valid state and finalizers are still set": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Valid),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Valid),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewPatchActionWithOptions(cmacme.SchemeGroupVersion.WithResource("challenges"),
						gen.DefaultTestNamespace,
						"testchal",
						types.ApplyPatchType,
						[]byte(`{"kind":"Challenge","apiVersion":"acme.cert-manager.io/v1","metadata":{"name":"testchal","namespace":"default-unit-test-ns","uid":""}}`),
						metav1.PatchOptions{Force: new(true), FieldManager: testpkg.FieldManager},
					)),
				},
			},
		},
		"mark the challenge as not processing if it is in a valid state and finalizers have been removed": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeFinalizers(nil),
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Valid),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
				gen.SetChallengePresentedAt(oldPresentedAt),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeFinalizers(nil),
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Valid),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
					gen.SetChallengePresentedAt(oldPresentedAt),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeFinalizers(nil),
							gen.SetChallengeProcessing(false),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Valid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(false),
							gen.SetChallengePresentedAt(oldPresentedAt),
						))),
				},
			},
		},
		"cleanup the challenge resources if it is in a failed state and finalizers are still set": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Invalid),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Invalid),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewPatchActionWithOptions(cmacme.SchemeGroupVersion.WithResource("challenges"),
						gen.DefaultTestNamespace,
						"testchal",
						types.ApplyPatchType,
						[]byte(`{"kind":"Challenge","apiVersion":"acme.cert-manager.io/v1","metadata":{"name":"testchal","namespace":"default-unit-test-ns","uid":""}}`),
						metav1.PatchOptions{Force: new(true), FieldManager: testpkg.FieldManager},
					)),
				},
			},
		},
		"mark the challenge as not processing if it is in a failed state and finalizers have been removed": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeFinalizers(nil),
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Invalid),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
				gen.SetChallengePresentedAt(oldPresentedAt),
			),
			httpSolver: &fakeSolver{
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeFinalizers(nil),
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Invalid),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
					gen.SetChallengePresentedAt(oldPresentedAt),
				), testIssuerHTTP01Enabled},
				ExpectedActions: []testpkg.Action{
					testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
						"status",
						gen.DefaultTestNamespace,
						gen.ChallengeFrom(baseChallenge,
							gen.SetChallengeFinalizers(nil),
							gen.SetChallengeProcessing(false),
							gen.SetChallengeURL("testurl"),
							gen.SetChallengeState(cmacme.Invalid),
							gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
							gen.SetChallengePresented(false),
							gen.SetChallengePresentedAt(oldPresentedAt),
						))),
				},
			},
		},
		// Transient ACME error paths: the challenge must remain in a non-final
		// state so the workqueue retries with backoff rather than permanently
		// marking it Errored (issues #8696 and #8747).
		"transient net.Error from GetAuthorization leaves challenge in non-final state": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
				), testIssuerHTTP01Enabled},
				// State is unchanged (still ""), so no status update is issued.
			},
			expectErr: true,
			acmeClient: &acmecl.FakeACME{
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &timeoutWrapperError{}}
				},
			},
		},
		"transient *net.DNSError from GetAuthorization leaves challenge in non-final state": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
			),
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
				), testIssuerHTTP01Enabled},
				// State is unchanged (still ""), so no status update is issued.
			},
			expectErr: true,
			acmeClient: &acmecl.FakeACME{
				FakeGetAuthorization: func(ctx context.Context, url string) (*acmeapi.Authorization, error) {
					return nil, &net.DNSError{Name: "acme.example.com", IsTimeout: true}
				},
			},
		},
		"transient context.DeadlineExceeded from WaitAuthorization leaves challenge in non-final state": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeProcessing(true),
				gen.SetChallengeURL("testurl"),
				gen.SetChallengeState(cmacme.Pending),
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
				gen.SetChallengePresented(true),
			),
			httpSolver: &fakeSolver{
				fakeCheck: func(ctx context.Context, issuer v1.GenericIssuer, ch *cmacme.Challenge) error {
					return nil
				},
			},
			builder: &testpkg.Builder{
				CertManagerObjects: []runtime.Object{gen.ChallengeFrom(baseChallenge,
					gen.SetChallengeProcessing(true),
					gen.SetChallengeURL("testurl"),
					gen.SetChallengeState(cmacme.Pending),
					gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
					gen.SetChallengePresented(true),
				), testIssuerHTTP01Enabled},
				// State remains Pending (not Errored/Invalid), so no status update is issued.
			},
			expectErr: true,
			acmeClient: &acmecl.FakeACME{
				FakeAccept: func(context.Context, *acmeapi.Challenge) (*acmeapi.Challenge, error) {
					return &acmeapi.Challenge{Status: acmeapi.StatusPending}, nil
				},
				FakeWaitAuthorization: func(context.Context, string) (*acmeapi.Authorization, error) {
					return nil, context.DeadlineExceeded
				},
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			runTest(t, test)
		})
	}
}

func runTest(t *testing.T, test testT) {
	test.builder.T = t
	test.builder.Init()
	defer test.builder.Stop()

	c := &controller{}
	if _, _, err := c.Register(test.builder.Context); err != nil {
		t.Fatal(err)
	}
	c.helper = issuer.NewHelper(
		test.builder.SharedInformerFactory.Certmanager().V1().Issuers().Lister(),
		test.builder.SharedInformerFactory.Certmanager().V1().ClusterIssuers().Lister(),
	)
	c.accountRegistry = &accountstest.FakeRegistry{
		GetClientFunc: func(_ string) (acmecl.Interface, error) {
			return test.acmeClient, nil
		},
	}
	c.httpSolver = test.httpSolver
	c.dnsSolver = test.dnsSolver
	test.builder.Start()

	err := c.Sync(t.Context(), test.challenge)
	if err != nil && !test.expectErr {
		t.Errorf("Expected function to not error, but got: %v", err)
	}
	if err == nil && test.expectErr {
		t.Errorf("Expected function to get an error, but got: %v", err)
	}

	test.builder.CheckAndFinish(err)
}

func Test_StabilizeSolverErrorMessage(t *testing.T) {
	newResponseError := func() *smithyhttp.ResponseError {
		return &smithyhttp.ResponseError{
			Err: errors.New("foo"),
			Response: &smithyhttp.Response{
				Response: &http.Response{},
			},
		}
	}

	tests := []struct {
		name            string
		err             error
		expectedMessage string
	}{
		{
			name:            "aws response error",
			err:             &smithy.OperationError{OperationName: "test", Err: &awshttp.ResponseError{RequestID: "SOMEREQUESTID", ResponseError: newResponseError()}},
			expectedMessage: "operation error : test, <redacted AWS SDK error: http.ResponseError: see events and logs for details>",
		},
		{
			name: "azure sdk azidentity.AuthenticationFailed error",
			err: &azidentity.AuthenticationFailedError{
				RawResponse: &http.Response{},
			},
			expectedMessage: "<redacted Azure SDK error: azidentity.AuthenticationFailedError: see events and logs for details>",
		},
		{
			name: "azure sdk azcore.ResponseError other error",
			err: fmt.Errorf("wrapper message: %w", &azcore.ResponseError{
				StatusCode: 500,
				ErrorCode:  "SomeOtherError",
			}),
			expectedMessage: "wrapper message: <redacted Azure SDK error: azcore.ResponseError: see events and logs for details>",
		},
		{
			name: "DigitalOcean SDK error",
			err: fmt.Errorf("wrapper message: %w", &godo.ErrorResponse{
				Response: &http.Response{
					Request: &http.Request{},
				},
				Message:   "some detailed error message",
				RequestID: "SOMEREQUESTID",
			}),

			expectedMessage: "wrapper message: <redacted DigitalOcean SDK error: godo.ErrorResponse: see events and logs for details>",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expectedMessage, stabilizeSolverErrorMessage(tt.err))
		})
	}
}

func Test_HandleError(t *testing.T) {
	// timeoutNetErr is a net.Error whose Timeout() reports true; mirrors what
	// http.Client returns on a connect/read timeout.
	timeoutNetErr := &net.OpError{Op: "dial", Net: "tcp", Err: &timeoutWrapperError{}}

	wrappedNetErr := fmt.Errorf("wrapped: %w", &url.Error{
		Op:  "Head",
		URL: "https://acme-v02.api.letsencrypt.org/acme/new-nonce",
		Err: timeoutNetErr,
	})

	tests := []struct {
		name        string
		err         error
		wantState   cmacme.State
		wantReason  string
		wantErrBack bool
	}{
		{
			name:        "nil error returns nil and leaves state untouched",
			err:         nil,
			wantState:   "",
			wantReason:  "",
			wantErrBack: false,
		},
		{
			name:        "context.Canceled is transient and does not set Errored",
			err:         context.Canceled,
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
		{
			name:        "context.DeadlineExceeded is transient and does not set Errored",
			err:         context.DeadlineExceeded,
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
		{
			name:        "wrapped context.DeadlineExceeded is transient (errors.Is)",
			err:         fmt.Errorf("wrapper: %w", context.DeadlineExceeded),
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
		{
			name:        "net.OpError dial timeout is transient and does not set Errored",
			err:         timeoutNetErr,
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
		{
			name:        "url.Error wrapping a net.Error is transient (errors.As)",
			err:         wrappedNetErr,
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
		{
			name:        "plain non-ACME non-network error is treated as terminal Errored",
			err:         errors.New("some unexpected non-network error"),
			wantState:   cmacme.Errored,
			wantReason:  "unexpected non-ACME API error: some unexpected non-network error",
			wantErrBack: true,
		},
		{
			name:        "ACME malformed protocol error marks the challenge Expired",
			err:         &acmeapi.Error{ProblemType: "urn:ietf:params:acme:error:malformed"},
			wantState:   cmacme.Expired,
			wantReason:  "",
			wantErrBack: false,
		},
		{
			name:        "ACME 4xx response marks the challenge Errored",
			err:         &acmeapi.Error{StatusCode: 404, Detail: "<html>response body</html>"},
			wantState:   cmacme.Errored,
			wantReason:  "Failed to retrieve Order resource: the ACME server returned an HTTP 404 response which is not an RFC 8555 problem document; the response body has been omitted and can be found in the cert-manager logs",
			wantErrBack: false,
		},
		{
			name:        "ACME 5xx response leaves state unchanged and returns the error for retry",
			err:         &acmeapi.Error{StatusCode: 500},
			wantState:   "",
			wantReason:  "",
			wantErrBack: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ch := &cmacme.Challenge{}
			gotErr := handleError(context.Background(), ch, tt.err)
			if tt.wantErrBack {
				assert.Error(t, gotErr)
			} else {
				assert.NoError(t, gotErr)
			}
			assert.Equal(t, tt.wantState, ch.Status.State, "Challenge.Status.State")
			assert.Equal(t, tt.wantReason, ch.Status.Reason, "Challenge.Status.Reason")
		})
	}
}

type spyRateLimitingQueue struct {
	workqueue.TypedRateLimitingInterface[types.NamespacedName]
	addAfterCalls int
}

func (q *spyRateLimitingQueue) AddAfter(item types.NamespacedName, duration time.Duration) {
	q.addAfterCalls++
	q.TypedRateLimitingInterface.AddAfter(item, duration)
}

func TestSyncChallengeMaxDuration(t *testing.T) {
	createdAt := metav1.NewTime(time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC))
	testIssuer := gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{
		Solvers: []cmacme.ACMEChallengeSolver{
			{
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}))
	baseChallenge := gen.Challenge("testchal",
		gen.SetChallengeCreationTimestamp(createdAt),
		gen.SetChallengeIssuer(cmmeta.IssuerReference{
			Name: "testissuer",
		}),
		gen.SetChallengeFinalizers([]string{cmacme.ACMEDomainQualifiedFinalizer}),
		gen.SetChallengeProcessing(true),
		gen.SetChallengeURL("testurl"),
		gen.SetChallengeState(cmacme.Pending),
		gen.SetChallengePresented(true),
		gen.SetChallengePresentedAt(createdAt),
	)

	tests := map[string]struct {
		challenge         *cmacme.Challenge
		now               time.Time
		maxDuration       time.Duration
		checkErr          error
		expectedActions   []testpkg.Action
		expectedEvents    []string
		wantAddAfterCalls int
	}{
		"continues retrying propagation check when challenge age is below default 30d max duration": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeType(cmacme.ACMEChallengeTypeDNS01),
			),
			now:      createdAt.Add(720*time.Hour - time.Second),
			checkErr: errors.New("DNS record not yet propagated"),
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
					"status",
					gen.DefaultTestNamespace,
					gen.ChallengeFrom(baseChallenge,
						gen.SetChallengeType(cmacme.ACMEChallengeTypeDNS01),
						gen.SetChallengeState(cmacme.Pending),
						gen.SetChallengeReason("Waiting for DNS-01 challenge propagation: DNS record not yet propagated"),
					))),
			},
			wantAddAfterCalls: 1,
		},
		"marks challenge as Errored and stops retrying when challenge age exceeds default 30d max duration": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeType(cmacme.ACMEChallengeTypeDNS01),
				gen.SetChallengeReason("Waiting for DNS-01 challenge propagation: DNS record not yet propagated"),
			),
			now:      createdAt.Add(720*time.Hour + time.Second),
			checkErr: errors.New("DNS record not yet propagated"),
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
					"status",
					gen.DefaultTestNamespace,
					gen.ChallengeFrom(baseChallenge,
						gen.SetChallengeType(cmacme.ACMEChallengeTypeDNS01),
						gen.SetChallengeState(cmacme.Errored),
						gen.SetChallengeReason("Challenge propagation check timed out after 720h0m0s (Waiting for DNS-01 challenge propagation: DNS record not yet propagated)"),
					))),
			},
			expectedEvents: []string{
				"Warning Failed Challenge propagation check timed out after 720h0m0s (Waiting for DNS-01 challenge propagation: DNS record not yet propagated)",
			},
			wantAddAfterCalls: 0,
		},
		"respects custom configured ACMEChallengeMaxDuration on stalled HTTP-01 challenge": {
			challenge: gen.ChallengeFrom(baseChallenge,
				gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
			),
			now:         createdAt.Add(25 * time.Hour),
			maxDuration: 24 * time.Hour,
			checkErr:    errors.New("wrong status code '404', expected '200'"),
			expectedActions: []testpkg.Action{
				testpkg.NewAction(coretesting.NewUpdateSubresourceAction(cmacme.SchemeGroupVersion.WithResource("challenges"),
					"status",
					gen.DefaultTestNamespace,
					gen.ChallengeFrom(baseChallenge,
						gen.SetChallengeType(cmacme.ACMEChallengeTypeHTTP01),
						gen.SetChallengeState(cmacme.Errored),
						gen.SetChallengeReason("Challenge propagation check timed out after 24h0m0s (Waiting for HTTP-01 challenge propagation: wrong status code '404', expected '200')"),
					))),
			},
			expectedEvents: []string{
				"Warning Failed Challenge propagation check timed out after 24h0m0s (Waiting for HTTP-01 challenge propagation: wrong status code '404', expected '200')",
			},
			wantAddAfterCalls: 0,
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			builder := &testpkg.Builder{
				T:                  t,
				Clock:              fakeclock.NewFakeClock(tc.now),
				CertManagerObjects: []runtime.Object{tc.challenge.DeepCopy(), testIssuer},
				ExpectedActions:    tc.expectedActions,
				ExpectedEvents:     tc.expectedEvents,
			}
			builder.Init()
			if tc.maxDuration > 0 {
				builder.ACMEChallengeMaxDuration = tc.maxDuration
			}
			defer builder.Stop()

			c := &controller{}
			if _, _, err := c.Register(builder.Context); err != nil {
				t.Fatal(err)
			}
			spyQueue := &spyRateLimitingQueue{TypedRateLimitingInterface: c.queue}
			c.queue = spyQueue
			c.helper = issuer.NewHelper(
				builder.SharedInformerFactory.Certmanager().V1().Issuers().Lister(),
				builder.SharedInformerFactory.Certmanager().V1().ClusterIssuers().Lister(),
			)
			c.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(_ string) (acmecl.Interface, error) {
					return &acmecl.FakeACME{}, nil
				},
			}
			failingSolver := &fakeSolver{
				fakeCheck: func(context.Context, v1.GenericIssuer, *cmacme.Challenge) error {
					return tc.checkErr
				},
			}
			c.httpSolver = failingSolver
			c.dnsSolver = failingSolver
			builder.Start()

			err := c.Sync(t.Context(), tc.challenge)
			assert.NoError(t, err)
			assert.Equal(t, tc.wantAddAfterCalls, spyQueue.addAfterCalls, "workqueue AddAfter calls")
			builder.CheckAndFinish(err)
		})
	}
}

// timeoutWrapperError is a minimal net.Error that reports Timeout() == true;
// it stands in for the kind of inner error net/http surfaces on TLS/connect
// timeouts in a way that does not depend on internal stdlib types.
type timeoutWrapperError struct{}

func (t *timeoutWrapperError) Error() string   { return "i/o timeout" }
func (t *timeoutWrapperError) Timeout() bool   { return true }
func (t *timeoutWrapperError) Temporary() bool { return true }

var _ net.Error = (*timeoutWrapperError)(nil)
