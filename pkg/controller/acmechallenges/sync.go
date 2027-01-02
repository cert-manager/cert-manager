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
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/digitalocean/godo"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	utilerrors "k8s.io/apimachinery/pkg/util/errors"
	"k8s.io/apimachinery/pkg/util/sets"

	"github.com/cert-manager/cert-manager/pkg/acme"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	acmeutil "github.com/cert-manager/cert-manager/pkg/acme/util"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

const (
	reasonDomainVerified = "DomainVerified"
	reasonCleanUpError   = "CleanUpError"
	reasonPresentError   = "PresentError"
	reasonPresented      = "Presented"
	reasonFailed         = "Failed"

	// How long to wait for an authorization response from the ACME server in acceptChallenge()
	// before giving up
	authorizationTimeout = 2 * time.Minute
)

// solver solves ACME challenges by presenting the given token and key in an
// appropriate way given the config in the Issuer and Certificate.
type solver interface {
	// Present the challenge value with the given solver.
	Present(ctx context.Context, issuer cmapi.GenericIssuer, ch *cmacme.Challenge) error
	// Check returns an Error if the propagation check didn't succeed.
	Check(ctx context.Context, issuer cmapi.GenericIssuer, ch *cmacme.Challenge) error
	// CleanUp will remove challenge records for a given solver.
	// This may involve deleting resources in the Kubernetes API Server, or
	// communicating with other external components (e.g., DNS providers).
	CleanUp(ctx context.Context, ch *cmacme.Challenge) error
}

// Sync will process this ACME Challenge.
// It is the core control function for ACME challenges.
func (c *controller) Sync(ctx context.Context, chOriginal *cmacme.Challenge) (err error) {
	log := logf.FromContext(ctx).WithValues("dnsName", chOriginal.Spec.DNSName, "type", chOriginal.Spec.Type)
	ctx = logf.NewContext(ctx, log)
	ch := chOriginal.DeepCopy()

	// Upgrade from CSA to SSA if needed. This might result in a resource conflict if another
	// controller has updated the Challenge since it was read, but that's ok - we'll just retry
	// and upgrade again on the next sync.
	if upgraded, err := c.upgradeManagedFields(ctx, ch); err != nil {
		return fmt.Errorf("error upgrading managed fields: %w", err)
	} else if upgraded {
		log.V(logf.DebugLevel).Info("upgraded managed fields from CSA to SSA, will reconcile again with updated managed fields")
		return nil
	}

	defer func() {
		if updateError := c.updateStatus(ctx, chOriginal, ch); updateError != nil {
			if errors.Is(updateError, errArgument) {
				log.Error(updateError, "If this error occurs there is a bug in cert-manager. Please report it. Not retrying.")
				return
			}
			err = utilerrors.NewAggregate([]error{err, updateError})
		}
	}()

	// If the challenge has been deleted or is in a finished state then attempt
	// to cleanup any presented resources, remove the finalizer and reset the
	// processing and presented status fields.
	// Once the challenge reaches this final state, we always return here.
	challengeFinished := !ch.DeletionTimestamp.IsZero() || acme.IsFinalState(ch.Status.State)
	if challengeFinished {
		if finalizers := sets.New(ch.Finalizers...); finalizers.Has(cmacme.ACMELegacyFinalizer) ||
			finalizers.Has(cmacme.ACMEDomainQualifiedFinalizer) {
			// The resource still has ACME finalizers, we attempt to finalize the resource
			// by calling CleanUp and then remove the finalizers if successful
			if err := c.finalize(ctx, ch); err != nil {
				return err
			}

			// Remove the ACME finalizers since cleanup has been completed successfully.
			return c.applyFinalizers(ctx, ch, nil)
		}

		ch.Status.Presented = false
		ch.Status.Processing = false
		// PresentedAt is intentionally left untouched. It records when the
		// solver resources were first presented, which remains accurate for a
		// finished challenge, and clearing it here would diverge between the
		// legacy UpdateStatus path (which would set it to nil) and the SSA path
		// (which omits nil fields and so would leave it set on the server).

		return nil
	}

	// bail out early on if processing=false, as this challenge has not been
	// scheduled yet or has finished.
	if !ch.Status.Processing {
		return nil
	}

	// Add finalizer or replace legacy finalizer if needed. This ensures that the
	// challenge is not garbage collected before cert-manager has a chance to clean
	// up resources created for the challenge.
	if finalizers := sets.New(ch.Finalizers...); !finalizers.Has(cmacme.ACMEDomainQualifiedFinalizer) ||
		finalizers.Has(cmacme.ACMELegacyFinalizer) {
		// Apply the ACME finalizer, replacing the legacy finalizer if it is present.
		// We return early and wait for the next sync to make sure we have the latest
		// resourceVersion for follow-up updates. Once we move to SSA for status updates,
		// we will no longer have to worry about conflicts in following code and don't have
		// to return early here.
		return c.applyFinalizers(ctx, ch, []string{cmacme.ACMEDomainQualifiedFinalizer})
	}

	genericIssuer, err := c.helper.GetGenericIssuer(ch.Spec.IssuerRef, ch.Namespace)
	if err != nil {
		return fmt.Errorf("error reading (cluster)issuer %q: %v", ch.Spec.IssuerRef.Name, err)
	}

	cl, err := c.accountRegistry.GetClient(string(genericIssuer.GetUID()))
	if err != nil {
		return err
	}

	if ch.Status.State == "" {
		err := c.syncChallengeStatus(ctx, cl, ch)
		if err != nil {
			return handleError(ctx, ch, err)
		}

		// if the state has not changed, return an error
		if ch.Status.State == "" {
			return fmt.Errorf("could not determine acme challenge status. retrying after applying back-off")
		}

		// the change in the challenges status will trigger a resync.
		// this ensures our cache is consistent so we don't call Present twice
		// due to the http01 solver creating resources that this controller
		// watches/syncs on
		return nil
	}

	solver, err := c.solverFor(ch.Spec.Type)
	if err != nil {
		return err
	}

	if !ch.Status.Presented {
		err := solver.Present(ctx, genericIssuer, ch)
		if err != nil {
			c.recorder.Eventf(ch, corev1.EventTypeWarning, reasonPresentError, "Error presenting challenge: %v", err)
			// stabilize the error message to avoid spurious updates which would
			// cause repeated reconciles
			ch.Status.Reason = stabilizeSolverErrorMessage(err)
			return err
		}

		ch.Status.Presented = true
		now := metav1.NewTime(c.clock.Now())
		ch.Status.PresentedAt = &now
		c.recorder.Eventf(ch, corev1.EventTypeNormal, reasonPresented, "Presented challenge using %s challenge mechanism", ch.Spec.Type)
	}

	// Backfill PresentedAt for already-presented challenges when
	// WaitInsteadOfSelfCheck is configured. This covers upgrade or
	// pre-existing-object cases where Presented was recorded before the
	// controller started writing PresentedAt.
	if ch.Status.Presented && ch.Status.PresentedAt == nil && ch.Spec.Solver.WaitInsteadOfSelfCheck != nil {
		now := metav1.NewTime(c.clock.Now())
		ch.Status.PresentedAt = &now
	}

	readiness := buildChallengeReadinessEvaluator(ch, c.DNS01CheckRetryPeriod, c.clock.Now())
	result, err := readiness.evaluate(ctx, solver, genericIssuer, ch)
	if err != nil {
		return err
	}
	if !result.ready {
		if c.challengeMaxDuration > 0 && !ch.CreationTimestamp.IsZero() && c.clock.Since(ch.CreationTimestamp.Time) >= c.challengeMaxDuration {
			ch.Status.State = cmacme.Errored
			ch.Status.Reason = fmt.Sprintf("Challenge propagation check timed out after %s (%s)", c.challengeMaxDuration, result.reason)
			c.recorder.Eventf(ch, corev1.EventTypeWarning, reasonFailed, "%s", ch.Status.Reason)
			log.V(logf.InfoLevel).Info("challenge propagation check exceeded max duration, marking challenge as errored", "max_duration", c.challengeMaxDuration)
			return nil
		}

		log.V(logf.DebugLevel).Info("challenge not ready to accept yet", "retry_after", result.retryAfter)
		ch.Status.Reason = result.reason
		c.queue.AddAfter(types.NamespacedName{
			Namespace: ch.Namespace,
			Name:      ch.Name,
		}, result.retryAfter)
		return nil
	}

	err = c.acceptChallenge(ctx, cl, ch)
	if err != nil {
		return err
	}

	return nil
}

// stabilizeSolverErrorMessage will attempt to remove any unique IDs from the given
// error message so that it can be assigned to the Challenge.Status.Reason
// field without causing spurious updates.
//
// For example,
// - Azure SDK returns the contents of the HTTP requests in its error messages.
// - AWS SDK adds request UIDs to its error messages.
// - DigitalOcean SDK adds request UIDs to its error messages.
//
// TODO(wallrj): Ideally this would not be necessary. It should be possible to
// add the unique error message to the status without triggering another
// reconcile.
//
// TODO(wallrj): This won't work if one of the unstable errors is wrapped inside
// another unstable error, because we only unwrap the first instance and the
// strings.ReplaceAll calls won't find it. At time of wriging none of the DNS
// SDKs returns nested unstable errors, so we do not expect this to be a problem
// in practice.
func stabilizeSolverErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	fullMessage := err.Error()
	{
		if target, ok := errors.AsType[*awshttp.ResponseError](err); ok {
			fullMessage = strings.ReplaceAll(
				fullMessage,
				target.Error(),
				"<redacted AWS SDK error: http.ResponseError: see events and logs for details>",
			)
		}
	}
	{
		if target, ok := errors.AsType[*azidentity.AuthenticationFailedError](err); ok {
			fullMessage = strings.ReplaceAll(
				fullMessage,
				target.Error(),
				"<redacted Azure SDK error: azidentity.AuthenticationFailedError: see events and logs for details>",
			)
		}
	}
	{
		if target, ok := errors.AsType[*azcore.ResponseError](err); ok {
			fullMessage = strings.ReplaceAll(
				fullMessage,
				target.Error(),
				"<redacted Azure SDK error: azcore.ResponseError: see events and logs for details>",
			)
		}
	}
	{
		if target, ok := errors.AsType[*godo.ErrorResponse](err); ok {
			fullMessage = strings.ReplaceAll(
				fullMessage,
				target.Error(),
				"<redacted DigitalOcean SDK error: godo.ErrorResponse: see events and logs for details>",
			)
		}
	}
	return fullMessage
}

// handleError will handle ACME error types, updating the challenge resource
// with any new information found whilst inspecting the error response.
// This may include marking the challenge as expired.
func handleError(ctx context.Context, ch *cmacme.Challenge, err error) error {
	if err == nil {
		return nil
	}

	var acmeErr *acmeapi.Error
	var ok bool
	if acmeErr, ok = err.(*acmeapi.Error); !ok {
		// Transient network errors (TLS handshake timeouts, DNS failures,
		// connection resets) and context cancellation/deadline errors are
		// not protocol-level rejections from the ACME server. Returning them
		// without setting Status.State leaves the challenge in its current
		// state and lets the workqueue retry with backoff. Without this, a
		// single transient network blip marks the challenge terminally
		// Errored, after which IsFinalState() makes the controller stop
		// reconciling it (see issues #8696 and #8747).
		if isTransientACMEError(err) {
			logf.FromContext(ctx).Error(err, "transient non-ACME API error, will retry")
			return err
		}
		ch.Status.State = cmacme.Errored
		ch.Status.Reason = fmt.Sprintf("unexpected non-ACME API error: %v", err)
		logf.FromContext(ctx).Error(err, "unexpected non-ACME API error")
		return err
	}

	// This response type is returned when an authorization has expired or the
	// request is in some way malformed.
	// In this case, we should mark the challenge as expired so that the order
	// can be retried.
	// TODO: don't mark *all* malformed errors as expired, we may be able to be
	// more informative to the user by further inspecting the Error response.
	if acmeErr.ProblemType == "urn:ietf:params:acme:error:malformed" {
		ch.Status.State = cmacme.Expired
		// absorb the error as updating the challenge's status will trigger a sync
		return nil
	}

	if acmeErr.StatusCode >= 400 && acmeErr.StatusCode < 500 {
		ch.Status.State = cmacme.Errored
		ch.Status.Reason = fmt.Sprintf("Failed to retrieve Order resource: %s", acmeutil.SafeErrorMessage(err))
		return nil
	}

	return err
}

// isTransientACMEError reports whether err is a transient network-layer
// failure (timeout, DNS resolution failure, connection reset, TLS handshake
// failure, etc.) or a context cancellation / deadline error. Such errors are
// not ACME-protocol rejections and should be retried via the workqueue rather
// than terminally failing the challenge.
func isTransientACMEError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// finalize will attempt to 'finalize' the Challenge resource by calling CleanUp
func (c *controller) finalize(ctx context.Context, ch *cmacme.Challenge) (err error) {
	log := logf.FromContext(ctx, "finalizer")

	solver, err := c.solverFor(ch.Spec.Type)
	if err != nil {
		log.Error(err, "error getting solver for challenge")
		return err
	}

	err = solver.CleanUp(ctx, ch)
	if err != nil {
		err := fmt.Errorf("Error cleaning up challenge: %w", err)
		c.recorder.Eventf(ch, corev1.EventTypeWarning, reasonCleanUpError, "%s", err.Error())
		// stabilize the error message to avoid spurious updates which would
		// cause repeated reconciles
		ch.Status.Reason = stabilizeSolverErrorMessage(err)
		log.Error(err, "error cleaning up challenge")
		return err
	}

	return nil
}

// syncChallengeStatus will communicate with the ACME server to retrieve the current
// state of the Challenge. It will then update the Challenge's status block with the new
// state of the Challenge.
func (c *controller) syncChallengeStatus(ctx context.Context, cl acmecl.Interface, ch *cmacme.Challenge) error {
	if ch.Spec.URL == "" {
		return fmt.Errorf("challenge URL is blank - challenge has not been created yet")
	}

	// Here we GetAuthorization and prune out the Challenge we are concerned with
	// to gather the current state of the Challenge. In older versions of
	// cert-manager we called the Challenge endpoint directly using a POST-as-GET
	// request (GetChallenge). This caused issues with some ACME server
	// implementations whereby they either interpreted this call as an Accept
	// which would invalidate the Order as Challenge resources were not ready yet
	// to complete the Challenge, or otherwise bork their state machines.
	// While the ACME RFC[1] is left ambiguous as to whether this call is indeed
	// supported, it is the general consensus by the cert-manager team that it
	// should be. In any case, in an effort to support as many current and future
	// ACME server implementations as possible, we have decided to use a
	// POST-as-GET to the Authorization endpoint instead which unequivocally is
	// part of the RFC explicitly.
	// This issue was brought to the RFC mailing list[2].
	// [1] - https://datatracker.ietf.org/doc/html/rfc8555#section-7.5.1
	// [2] - https://mailarchive.ietf.org/arch/msg/acme/NknXHBXl3aRG0nBmgsFH-SP90A4/
	acmeAuthorization, err := cl.GetAuthorization(ctx, ch.Spec.AuthorizationURL)
	if err != nil {
		return err
	}

	var acmeChallenge *acmeapi.Challenge
	for _, challenge := range acmeAuthorization.Challenges {
		if challenge.URI == ch.Spec.URL {
			acmeChallenge = challenge
			break
		}
	}

	if acmeChallenge == nil {
		return errors.New("challenge was not present in authorization")
	}

	// TODO: should we validate the State returned by the ACME server here?
	cmState := cmacme.State(acmeChallenge.Status)
	// be nice to our users and check if there is an error that we
	// can tell them about in the reason field
	// TODO(dmo): problems may be compound and they may be tagged with
	// a type field that suggests changes we should make (like provisioning
	// an account). We might be able to handle errors more gracefully using
	// this info
	ch.Status.Reason = ""
	if acmeChallenge.Error != nil {
		if acmeErr, ok := acmeChallenge.Error.(*acmeapi.Error); ok {
			ch.Status.Reason = acmeErr.Detail
		} else {
			ch.Status.Reason = acmeChallenge.Error.Error()
		}
	}
	ch.Status.State = cmState

	return nil
}

// acceptChallenge will accept the challenge with the acme server and then wait
// for the authorization to reach a 'final' state.
// It will update the challenge's status to reflect the final state of the
// challenge if it failed, or the final state of the challenge's authorization
// if accepting the challenge succeeds.
func (c *controller) acceptChallenge(ctx context.Context, cl acmecl.Interface, ch *cmacme.Challenge) error {
	log := logf.FromContext(ctx, "acceptChallenge")

	log.V(logf.DebugLevel).Info("accepting challenge with ACME server")
	// We manually construct an ACME challenge here from our own internal type
	// to save additional round trips to the ACME server.
	acmeChal := &acmeapi.Challenge{
		URI:   ch.Spec.URL,
		Token: ch.Spec.Token,
	}
	acmeChal, err := cl.Accept(ctx, acmeChal)
	if acmeChal != nil {
		ch.Status.State = cmacme.State(acmeChal.Status)
	}
	if err != nil {
		log.Error(err, "error accepting challenge")
		ch.Status.Reason = fmt.Sprintf("Error accepting challenge: %s", acmeutil.SafeErrorMessage(err))
		return handleError(ctx, ch, err)
	}

	log.V(logf.DebugLevel).Info("waiting for authorization for domain")
	// The underlying ACME implementation from golang.org/x/crypto of WaitAuthorization retries on
	// response parsing errors.  In the event that an ACME server is not returning expected JSON
	// responses, the call to WaitAuthorization can and has been seen to not return and loop forever,
	// blocking the challenge's processing. Here, we defensively add a timeout for this exchange
	// with the ACME server and a "context deadline reached" error will be returned by WaitAuthorization
	// in the err variable.
	ctxTimeout, cancelAuthorization := context.WithTimeout(ctx, authorizationTimeout)
	defer cancelAuthorization()
	authorization, err := cl.WaitAuthorization(ctxTimeout, ch.Spec.AuthorizationURL)
	if err != nil {
		log.Error(err, "error waiting for authorization")
		return c.handleAuthorizationError(ctxTimeout, ch, err)
	}

	ch.Status.State = cmacme.State(authorization.Status)
	ch.Status.Reason = "Successfully authorized domain"
	c.recorder.Eventf(ch, corev1.EventTypeNormal, reasonDomainVerified, "Domain %q verified with %q validation", ch.Spec.DNSName, ch.Spec.Type)

	return nil
}

func (c *controller) handleAuthorizationError(ctx context.Context, ch *cmacme.Challenge, err error) error {
	authErr, ok := err.(*acmeapi.AuthorizationError)
	if !ok {
		return handleError(ctx, ch, err)
	}

	// TODO: the AuthorizationError above could technically contain the final
	//   state of the authorization in its raw JSON form. This isn't currently
	//   exposed by the ACME client implementation, so for now we fix this to
	//   'invalid' if the returned type here is an AuthorizationError, which
	//   should be safe as the client library only returns an AuthorizationError
	//   if the returned state is 'invalid'
	ch.Status.State = cmacme.Invalid
	ch.Status.Reason = fmt.Sprintf("Error accepting authorization: %v", authErr)
	c.recorder.Eventf(ch, corev1.EventTypeWarning, reasonFailed, "Accepting challenge authorization failed: %v", authErr)

	// return nil here, as accepting the challenge did not error, the challenge
	// simply failed
	return nil
}

func (c *controller) solverFor(challengeType cmacme.ACMEChallengeType) (solver, error) {
	switch challengeType {
	case cmacme.ACMEChallengeTypeHTTP01:
		return c.httpSolver, nil
	case cmacme.ACMEChallengeTypeDNS01:
		return c.dnsSolver, nil
	}
	return nil, fmt.Errorf("no solver for %q implemented", challengeType)
}
