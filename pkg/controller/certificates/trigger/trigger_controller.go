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

package trigger

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/clock"

	internalcertificates "github.com/cert-manager/cert-manager/internal/controller/certificates"
	"github.com/cert-manager/cert-manager/internal/controller/certificates/policies"
	"github.com/cert-manager/cert-manager/internal/controller/feature"
	internalinformers "github.com/cert-manager/cert-manager/internal/informers"
	"github.com/cert-manager/cert-manager/pkg/acme"
	apiutil "github.com/cert-manager/cert-manager/pkg/api/util"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	cmclient "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned"
	cmlisters "github.com/cert-manager/cert-manager/pkg/client/listers/certmanager/v1"
	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	"github.com/cert-manager/cert-manager/pkg/controller/certificates"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
	"github.com/cert-manager/cert-manager/pkg/scheduler"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"github.com/cert-manager/cert-manager/pkg/util/predicate"
)

const (
	ControllerName = "certificates-trigger"

	// reasonMLDSAPrivateKeysDisabled is the reason of the Warning event which
	// is emitted when an ML-DSA Certificate must be re-issued but the
	// MLDSAPrivateKeys feature gate is disabled.
	reasonMLDSAPrivateKeysDisabled = "MLDSAPrivateKeysDisabled"

	// mldsaPrivateKeysDisabledRecheckInterval is how often an ML-DSA
	// Certificate that must be re-issued is checked again while the
	// MLDSAPrivateKeys feature gate is disabled. The gate only changes when the
	// controller restarts, so this only repeats the Warning event, which would
	// otherwise expire (after one hour by default) long before the next
	// informer resync.
	mldsaPrivateKeysDisabledRecheckInterval = 30 * time.Minute
)

// This controller observes the state of the certificate's currently
// issued `spec.secretName` and the rest of the `certificate.spec` fields to
// determine whether a re-issuance is required.
// It triggers re-issuance by adding the `Issuing` status condition when a new
// certificate is required.
type controller struct {
	certificateLister                        cmlisters.CertificateLister
	certificateRequestLister                 cmlisters.CertificateRequestLister
	secretLister                             internalinformers.SecretLister
	client                                   cmclient.Interface
	recorder                                 record.EventRecorder
	scheduledWorkQueue                       scheduler.ScheduledWorkQueue[types.NamespacedName]
	certificateRequestMinimumBackoffDuration time.Duration
	certificateRequestMaximumBackoffDuration time.Duration

	// fieldManager is the string which will be used as the Field Manager on
	// fields created or edited by the cert-manager Kubernetes client during
	// Apply API calls.
	fieldManager string

	// The following are used for testing purposes.
	clock              clock.Clock
	shouldReissue      policies.Func
	dataForCertificate func(context.Context, *cmapi.Certificate) (policies.Input, error)
}

func NewController(
	log logr.Logger,
	ctx *controllerpkg.Context,
	shouldReissue policies.Func,
) (*controller, workqueue.TypedRateLimitingInterface[types.NamespacedName], []cache.InformerSynced, error) {
	// create a queue used to queue up items to be processed
	queue := workqueue.NewTypedRateLimitingQueueWithConfig(
		controllerpkg.DefaultCertificateRateLimiter(),
		workqueue.TypedRateLimitingQueueConfig[types.NamespacedName]{
			Name: ControllerName,
		},
	)

	// obtain references to all the informers used by this controller
	certificateInformer := ctx.SharedInformerFactory.Certmanager().V1().Certificates()
	certificateRequestInformer := ctx.SharedInformerFactory.Certmanager().V1().CertificateRequests()
	secretsInformer := ctx.KubeSharedInformerFactory.Secrets()

	if _, err := certificateInformer.Informer().AddEventHandler(controllerpkg.QueuingEventHandler(queue)); err != nil {
		return nil, nil, nil, fmt.Errorf("error setting up event handler: %v", err)
	}

	// When a CertificateRequest resource changes, enqueue the Certificate resource that owns it.
	if _, err := certificateRequestInformer.Informer().AddEventHandler(
		controllerpkg.BlockingEventHandler(
			certificates.EnqueueCertificatesForResourceUsingPredicates[*cmapi.CertificateRequest](
				log, queue, certificateInformer.Lister(),
				predicate.ResourceOwnerOf,
			),
		),
	); err != nil {
		return nil, nil, nil, fmt.Errorf("error setting up event handler: %v", err)
	}
	// When a Secret resource changes, enqueue any Certificate resources that name it as spec.secretName.
	if _, err := secretsInformer.Informer().AddEventHandler(
		controllerpkg.BlockingEventHandler(
			// Trigger reconciles on changes to the Secret named `spec.secretName`
			certificates.EnqueueCertificatesForResourceUsingPredicates(
				log, queue, certificateInformer.Lister(),
				predicate.ExtractResourceName[*corev1.Secret](predicate.CertificateSecretName),
			),
		),
	); err != nil {
		return nil, nil, nil, fmt.Errorf("error setting up event handler: %v", err)
	}

	// build a list of InformerSynced functions that will be returned by the Register method.
	// the controller will only begin processing items once all of these informers have synced.
	mustSync := []cache.InformerSynced{
		certificateRequestInformer.Informer().HasSynced,
		secretsInformer.Informer().HasSynced,
		certificateInformer.Informer().HasSynced,
	}

	return &controller{
		certificateLister:                        certificateInformer.Lister(),
		certificateRequestLister:                 certificateRequestInformer.Lister(),
		secretLister:                             secretsInformer.Lister(),
		client:                                   ctx.CMClient,
		recorder:                                 ctx.Recorder,
		scheduledWorkQueue:                       scheduler.NewScheduledWorkQueue(ctx.Clock, queue.Add),
		fieldManager:                             ctx.FieldManager,
		certificateRequestMinimumBackoffDuration: ctx.CertificateRequestMinimumBackoffDuration,
		certificateRequestMaximumBackoffDuration: ctx.CertificateRequestMaximumBackoffDuration,

		// The following are used for testing purposes.
		clock:         ctx.Clock,
		shouldReissue: shouldReissue,
		dataForCertificate: (&policies.Gatherer{
			CertificateRequestLister: certificateRequestInformer.Lister(),
			SecretLister:             secretsInformer.Lister(),
		}).DataForCertificate,
	}, queue, mustSync, nil
}

func (c *controller) ProcessItem(ctx context.Context, key types.NamespacedName) error {
	log := logf.FromContext(ctx).WithValues("key", key)
	ctx = logf.NewContext(ctx, log)
	namespace, name := key.Namespace, key.Name

	crt, err := c.certificateLister.Certificates(namespace).Get(name)
	if err != nil && !k8sErrors.IsNotFound(err) {
		return err
	}
	if crt == nil || crt.DeletionTimestamp != nil {
		// If the Certificate object was/ is being deleted, we don't want to start scheduling
		// renewals.
		return nil
	}

	if apiutil.CertificateHasCondition(crt, cmapi.CertificateCondition{
		Type:   cmapi.CertificateConditionIssuing,
		Status: cmmeta.ConditionTrue,
	}) {
		// Do nothing if an issuance is already in progress.
		return nil
	}

	// It is possible for multiple Certificates to reference the same Secret. In that case, without this check,
	// the duplicate Certificates would each be issued and store their version of the X.509 certificate in the
	// target Secret, triggering the re-issuance of the other Certificate resources whose spec no longer matches
	// what is in the Secret. This would cause a flood of re-issuance attempts and overloads the Kubernetes API
	// and the API server of the issuing CA.
	isOwner, duplicates, err := internalcertificates.CertificateOwnsSecret(ctx, c.certificateLister, c.secretLister, crt)
	if err != nil {
		return err
	}
	if !isOwner {
		log.V(logf.DebugLevel).Info("Certificate.Spec.SecretName refers to the same Secret as other Certificates in the same namespace, skipping trigger.", "duplicates", duplicates)

		// If the Certificate is not the owner of the Secret, we requeue the Certificate and wait for the
		// Certificate to become the owner of the Secret. This can happen if the Certificate is updated to
		// reference a different Secret, or if the conflicting Certificate is deleted or updated to no longer
		// reference the Secret.
		c.scheduledWorkQueue.Add(key, 3*time.Minute)

		return nil
	}

	input, err := c.dataForCertificate(ctx, crt)
	if err != nil {
		return err
	}

	// Don't trigger issuance if we need to back off due to previous failures and Certificate's spec has not changed.
	backoff, delay := shouldBackoffReissuingOnFailure(log, c.clock, input.Certificate, input.NextRevisionRequest, c.certificateRequestMinimumBackoffDuration, c.certificateRequestMaximumBackoffDuration)
	if backoff {
		nextIssuanceRetry := c.clock.Now().Add(delay)
		message := fmt.Sprintf("Backing off from issuance due to previously failed issuance(s). Issuance will next be attempted at %v", nextIssuanceRetry)
		log.V(logf.InfoLevel).Info(message)
		c.scheduleRecheckOfCertificateIfRequired(log, key, delay)
		return nil
	}

	if crt.Status.RenewalTime != nil {
		// ensure a resync is scheduled in the future so that we re-check
		// Certificate resources and trigger them near expiry time
		c.scheduleRecheckOfCertificateIfRequired(log, key, crt.Status.RenewalTime.Time.Sub(c.clock.Now()))
	}

	reason, message, reissue := c.shouldReissue(input)
	var windowErrorMessage string
	if reason == policies.WindowError {
		// The message deliberately contains no renewal time:
		// crt.Status.RenewalTime is written by the readiness controller and
		// may be nil (e.g. during a rolling upgrade) or an ARI-derived time
		// unrelated to the fallback schedule that gated this decision.
		message = fmt.Sprintf("Renewing certificate on the default schedule because the renewal configuration could not be honored: %s", message)
		windowErrorMessage = message
		reason = policies.Renewing
	}

	if !reissue {
		return nil
	}

	// Don't start issuance for an ML-DSA Certificate (created while the
	// MLDSAPrivateKeys feature gate was enabled) while the gate is disabled.
	// The existing Secret is left alone so that workloads keep running.
	if crt.Spec.PrivateKey != nil && crt.Spec.PrivateKey.Algorithm == cmapi.MLDSAKeyAlgorithm &&
		!utilfeature.DefaultFeatureGate.Enabled(feature.MLDSAPrivateKeys) {
		message = fmt.Sprintf("Certificate must be re-issued (%s), but issuing certificates with ML-DSA private keys requires the MLDSAPrivateKeys feature gate to be enabled", reason)
		log.V(logf.InfoLevel).Info("Not re-issuing Certificate because the MLDSAPrivateKeys feature gate is disabled", "reason", reason)
		c.recorder.Event(crt, corev1.EventTypeWarning, reasonMLDSAPrivateKeysDisabled, message)
		c.scheduledWorkQueue.Add(key, mldsaPrivateKeysDisabledRecheckInterval)
		return nil
	}

	if windowErrorMessage != "" {
		c.recorder.Event(crt, corev1.EventTypeWarning, policies.WindowError, windowErrorMessage)
	}

	// Although the below recorder.Event already logs the event, the log
	// line is quite unreadable (very long). Since this information is very
	// important for the user and the operator, we log the following
	// message.
	log.V(logf.InfoLevel).Info("Certificate must be re-issued", "reason", reason, "message", message)

	crt = crt.DeepCopy()
	apiutil.SetCertificateCondition(crt, crt.Generation, cmapi.CertificateConditionIssuing, cmmeta.ConditionTrue, reason, message)
	if err := c.updateOrApplyStatus(ctx, crt); err != nil {
		return err
	}
	c.recorder.Event(crt, corev1.EventTypeNormal, "Issuing", message)

	return nil
}

// updateOrApplyStatus will update the controller status. If the
// ServerSideApply feature is enabled, the managed fields will instead get
// applied using the relevant Patch API call.
func (c *controller) updateOrApplyStatus(ctx context.Context, crt *cmapi.Certificate) error {
	if utilfeature.DefaultFeatureGate.Enabled(feature.ServerSideApply) {
		var conditions []cmapi.CertificateCondition
		if cond := apiutil.GetCertificateCondition(crt, cmapi.CertificateConditionIssuing); cond != nil {
			conditions = []cmapi.CertificateCondition{*cond}
		}
		return internalcertificates.ApplyStatus(ctx, c.client, c.fieldManager, &cmapi.Certificate{
			Namespace: crt.Namespace,
			Name:      crt.Name,
			Status:    cmapi.CertificateStatus{Conditions: conditions},
		})
	} else {
		_, err := c.client.CertmanagerV1().Certificates(crt.Namespace).UpdateStatus(ctx, crt, metav1.UpdateOptions{})
		return err
	}
}

// transientFailureInitialBackoff is the initial backoff used when the last
// issuance failed because the ACME server could not reach the challenge
// rather than because the challenge was wrong. Such failures usually mean
// the solver resources had not propagated to the server's point of view
// yet, so waiting the default hour before the next attempt delays issuance
// for no benefit.
const transientFailureInitialBackoff = 5 * time.Minute

// transientFailureShortAttempts is the number of failed issuances which use
// transientFailureInitialBackoff. Later failures use the configured backoff,
// starting from its initial delay, because a challenge that is still
// unreachable is probably misconfigured. With the default configuration the
// delays are 5m, 10m, 1h, 2h and so on. That is three failed validations in
// the first hour, which is under the Let's Encrypt limit of five per
// hostname per hour.
const transientFailureShortAttempts = 2

// isTransientValidationFailure reports whether the Certificate's last
// issuance failed because the ACME server could not reach any of the failed
// challenges.
//
// The Order controller decides this, and says so by starting the Order
// reason with acme.UnreachableChallengesReason. That text reaches the
// Certificate because the CertificateRequest quotes the Order reason, and
// the issuing controller quotes the CertificateRequest in the Issuing
// condition message.
func isTransientValidationFailure(crt *cmapi.Certificate) bool {
	cond := apiutil.GetCertificateCondition(crt, cmapi.CertificateConditionIssuing)
	return cond != nil && cond.Status == cmmeta.ConditionFalse &&
		strings.Contains(cond.Message, acme.UnreachableChallengesReason)
}

// shouldBackOffReissuingOnFailure returns true if an issuance needs to be
// delayed and the required delay after calculating the exponential backoff.
// The backoff period is configured through ControllerConfig using the certificateRequestMinimumBackoffDuration
// and certificateRequestMaximumBackoffDuration fields.
// In the scenario where the fields are not set the default minimum duration is 1h and the default maximum
// duration is 32h.
// The backoff periods are calculated exponentially based on the initialDelay counting from when the last
// failure occurred,
// so the returned delay will be backoff_period - (current_time - last_failure_time).
// The delay is capped at the configured maximum backoff duration.
//
// Notably, it returns no back-off when the certificate doesn't
// match the "next" certificate (since a mismatch means that this certificate
// gets re-issued immediately).
//
// Note that the request can be left nil: in that case, the returned back-off
// will be 0 since it means the CR must be created immediately.
func shouldBackoffReissuingOnFailure(log logr.Logger, c clock.Clock, crt *cmapi.Certificate, nextCR *cmapi.CertificateRequest, initialDelay time.Duration, maxDelay time.Duration) (bool, time.Duration) {
	if crt.Status.LastFailureTime == nil {
		return false, 0
	}

	// We want to immediately trigger a re-issuance when the certificate
	// changes. In order to detect a "change", we compare the "next" CR with the
	// certificate spec and reissue if there is a mismatch. To understand this
	// mechanism, take a look at the diagram of the scenario C at the top of the
	// gatherer.go file.
	//
	// Note that the "next" CR is the only CR that matters when looking at
	// whether the certificate still matches its CR. The "current" CR matches
	// the previous spec of the certificate, so we don't want to be looking at
	// the current CR.
	if nextCR == nil {
		log.V(logf.InfoLevel).Info("next CertificateRequest not available, skipping checking if Certificate matches the CertificateRequest")
	} else {
		mismatches, err := pki.RequestMatchesSpec(nextCR, crt.Spec,
			pki.WithNameConstraints(utilfeature.DefaultFeatureGate.Enabled(feature.NameConstraints)),
		)
		if err != nil {
			log.V(logf.InfoLevel).Info("next CertificateRequest cannot be decoded, skipping checking if Certificate matches the CertificateRequest")
			return false, 0
		}
		if len(mismatches) > 0 {
			log.V(logf.ExtendedInfoLevel).WithValues("mismatches", mismatches).Info("Certificate is failing but the Certificate differs from CertificateRequest, backoff is not required")
			return false, 0
		}
	}

	now := c.Now()
	durationSinceFailure := now.Sub(crt.Status.LastFailureTime.Time)

	if initialDelay <= 0 {
		log.V(logf.InfoLevel).Info("initial backoff duration is less than or equal to zero, skipping backoff")
		return false, 0
	}
	// It is possible that crt.Status.LastFailureTime != nil &&
	// crt.Status.FailedIssuanceAttempts == nil (in case of the Certificate having
	// failed for an installation of cert-manager before the issuance
	// attempts were introduced). FailedIssuanceAttempts <= 0 can only arise
	// from a manual kubectl patch. In both cases delay = initialDelay.
	attempts := 1
	if crt.Status.FailedIssuanceAttempts != nil && *crt.Status.FailedIssuanceAttempts > 0 {
		attempts = *crt.Status.FailedIssuanceAttempts
	}
	if isTransientValidationFailure(crt) && transientFailureInitialBackoff < initialDelay {
		if attempts <= transientFailureShortAttempts {
			log.V(logf.InfoLevel).Info("last issuance failed because the ACME server could not reach the challenge, using a shorter backoff", "initial_delay", transientFailureInitialBackoff)
			initialDelay = transientFailureInitialBackoff
		} else {
			// Start the configured schedule from its initial delay.
			attempts -= transientFailureShortAttempts
		}
	}
	delay := initialDelay * time.Duration(math.Pow(2, float64(attempts-1)))
	if delay < initialDelay || delay > maxDelay {
		delay = maxDelay
	}

	// Ensure that minimum returned delay is initialDelay that is configured by the operator.
	// This is here to guard against an edge case where the delay duration got messed
	// up as a result of maths misuse in the previous calculations
	if delay < initialDelay {
		delay = initialDelay
	}

	if durationSinceFailure >= delay {
		log.V(logf.ExtendedInfoLevel).WithValues("since_failure", durationSinceFailure).Info("Certificate has been in failure state long enough, no need to back off")
		return false, 0
	}

	return true, delay - durationSinceFailure
}

// scheduleRecheckOfCertificateIfRequired will schedule the resource with the
// given key to be re-queued for processing after the given amount of time
// has elapsed.
// If the 'durationUntilRenewalTime' is less than zero, it will not be
// queued again.
func (c *controller) scheduleRecheckOfCertificateIfRequired(log logr.Logger, key types.NamespacedName, durationUntilRenewalTime time.Duration) {
	// don't schedule a re-queue if the time is in the past.
	// if it is in the past, the resource will be triggered during the
	// current call to the ProcessItem method. If we added the item to the
	// queue with a duration of <=0, we would otherwise continually re-queue
	// in a tight loop whilst we wait for the caching listers to observe
	// the 'Triggered' status condition changing to 'True'.
	if durationUntilRenewalTime < 0 {
		return
	}

	log.V(logf.DebugLevel).Info("scheduling renewal", "duration_until_renewal", durationUntilRenewalTime.String())

	c.scheduledWorkQueue.Add(key, durationUntilRenewalTime)
}

// controllerWrapper wraps the `controller` structure to make it implement
// the controllerpkg.queueingController interface
type controllerWrapper struct {
	*controller
}

func (c *controllerWrapper) Register(ctx *controllerpkg.Context) (workqueue.TypedRateLimitingInterface[types.NamespacedName], []cache.InformerSynced, error) {
	// construct a new named logger to be reused throughout the controller
	log := logf.FromContext(ctx.RootContext, ControllerName)

	ctrl, queue, mustSync, err := NewController(log,
		ctx,
		policies.NewTriggerPolicyChain(ctx.Clock).Evaluate,
	)
	c.controller = ctrl

	return queue, mustSync, err
}

func init() {
	controllerpkg.Register(ControllerName, func(ctx *controllerpkg.ContextFactory) (controllerpkg.Interface, error) {
		return controllerpkg.NewBuilder(ctx, ControllerName).
			For(&controllerWrapper{}).
			Complete()
	})
}
