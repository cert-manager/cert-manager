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
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	apiv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/util"
	acmeapi "github.com/cert-manager/cert-manager/third_party/forked/acme"
)

type RenewalOptions struct {
	ariInfo *acmeapi.RenewalInfoResponse
}

type RenewalTimeOptions func(*RenewalOptions)

func WithARIInfo(ariInfo *acmeapi.RenewalInfoResponse) RenewalTimeOptions {
	return func(o *RenewalOptions) {
		o.ariInfo = ariInfo
	}
}

// RenewalTimeFunc is a custom function type for calculating renewal time of a
// certificate. Implementations must follow the RenewalTime contract: a nil
// time is returned only when renewal is disabled, and a usable fallback time
// is returned alongside every error.
type RenewalTimeFunc func(time.Time, time.Time, *metav1.Duration, *int32, *apiv1.CertificateRenewal, ...RenewalTimeOptions) (*metav1.Time, error)

// RenewalTime calculates renewal time for a certificate.
// If renewBefore is non-nil and less than the certificate's lifetime, renewal
// time will be the computed renewBefore period before expiry.
// If renewBeforePercentage is non-nil and in the range (0,100), renewal time
// will be the computed period before expiry based on the renewBeforePercentage
// value and certificate lifetime.
// Default renewal time is 2/3 through certificate's lifetime.
//
// A nil time is returned only when the renewal policy is Disabled. On any
// error a usable fallback time is returned alongside it, so callers must not
// discard the returned time when err != nil. Without ARI info the fallback is
// the deterministic renewBefore-based time; with ARI info it is a random time
// in the ARI suggested window, so callers wanting a deterministic fallback
// should recalculate without ARI options.
//
// NB: If ARI is provided and the feature gate is enabled, the renewal time will be calculated based on the ARI suggested window instead of the renewBefore and renewBeforePercentage values. Cron windows will be applied on top of the ARI suggested window if provided.
func RenewalTime(notBefore, notAfter time.Time, renewBefore *metav1.Duration, renewBeforePercentage *int32, renewalSpec *apiv1.CertificateRenewal, opts ...RenewalTimeOptions) (*metav1.Time, error) {
	o := &RenewalOptions{}
	for _, opt := range opts {
		opt(o)
	}

	var rt metav1.Time
	if o.ariInfo != nil && !o.ariInfo.SuggestedWindow.Start.IsZero() && !o.ariInfo.SuggestedWindow.End.IsZero() {
		rt = metav1.NewTime(selectRandTimeInARIWindow(o.ariInfo.SuggestedWindow.Start, o.ariInfo.SuggestedWindow.End).Truncate(time.Second))
	} else {
		// 1. Start calculation of desired renewal time based on renewBefore and renewBeforePercentage.
		// 1.1: Calculate how long before expiry a cert should be renewed
		actualDuration := notAfter.Sub(notBefore)

		actualRenewBefore := desiredRenewalTime(actualDuration, renewBefore, renewBeforePercentage)

		// 1.2: Calculate when a cert should be renewed
		// Truncate the renewal time to nearest second. This is important
		// because the renewal time also gets stored on Certificate's status
		// where it is truncated to the nearest second. We use the renewal time
		// from Certificate's status to determine when the Certificate will be
		// added to the queue to be renewed, but then re-calculate whether it
		// needs to be renewed _now_ using this function, so returning a
		// non-truncated value here would potentially cause Certificates to be
		// re-queued for renewal earlier than the calculated renewal time thus
		// causing Certificates to not be automatically renewed. See
		// https://github.com/cert-manager/cert-manager/pull/4399.
		rt = metav1.NewTime(notAfter.Add(-1 * actualRenewBefore).Truncate(time.Second))
	}

	// 2. If there is no renewal spec then just return the desired renewal time calculated above.
	if renewalSpec == nil {
		return &rt, nil
	}

	switch renewalSpec.Policy {
	case apiv1.CertificateRenewalPolicyDisabled:
		return nil, nil
	case apiv1.CertificateRenewalPolicyRenewBefore:
		return applyRenewBeforeWithWindows(notAfter, notBefore, rt.Time, renewalSpec.Windows)
	default:
		// An unrecognized policy can only occur on version skew (the CRD and
		// webhook validate the enum). Deliberately fail open: keep renewing on
		// the default schedule so certificates do not silently expire, and
		// surface the error so the operator notices the skew.
		return &rt, fmt.Errorf("unsupported renewal policy: %s", renewalSpec.Policy)
	}
}

func selectRandTimeInARIWindow(start, end time.Time) time.Time {
	if !start.Before(end) {
		return start
	}

	window := end.Sub(start)

	// NB: https://pkg.go.dev/crypto/rand#Read never returns an error hence rand.Int will also
	// never return an error when using crypto/rand.Reader as the source of randomness.
	randomOffset, _ := rand.Int(rand.Reader, big.NewInt(int64(window)))

	return start.Add(time.Duration(randomOffset.Int64()))
}

// desiredRenewalTime calculates how far before expiry a certificate should be renewed.
// If renewBefore is non-nil and less than the certificate's lifetime, renewal
// time will be the computed renewBefore period before expiry.
// If renewBeforePercentage is non-nil and in the range (0,100), renewal time
// will be the computed period before expiry based on the renewBeforePercentage
// and actualDuration values.
// Default is 2/3 through certificate's lifetime.

// Note that this function used to be called RenewBefore and was an exported function which would expose the renewal time.
// Currently, this function calculates the desired renewal time and feeds into the renewal windows logic called above.
func desiredRenewalTime(actualDuration time.Duration, renewBefore *metav1.Duration, renewBeforePercentage *int32) time.Duration {
	// If spec.renewBefore or spec.renewBeforePercentage was set (and is
	// valid) respect that. We don't want to prevent users from renewing
	// longer lived certs more frequently.
	if renewBefore != nil && renewBefore.Duration > 0 && renewBefore.Duration < actualDuration {
		return renewBefore.Duration
	} else if renewBeforePercentage != nil && *renewBeforePercentage > 0 && *renewBeforePercentage < 100 {
		return RenewBeforeFromPercentage(actualDuration, *renewBeforePercentage)
	}

	// Otherwise, default to renewing 2/3 through certificate's lifetime.
	return actualDuration / 3
}

// RenewBeforeFromPercentage calculates duration * percentage / 100 without
// overflowing int64 nanoseconds for long certificate durations.
func RenewBeforeFromPercentage(duration time.Duration, percentage int32) time.Duration {
	return duration/100*time.Duration(percentage) + duration%100*time.Duration(percentage)/100
}

// ErrNoRenewalWindow is returned by RenewalTime when the renewal windows are
// valid but none of them occurs at or after the desired renewal time. Unlike
// the other window errors it depends on the desired renewal time, so the same
// windows can fail for the renewBefore-based time and succeed for an ARI one.
var ErrNoRenewalWindow = errors.New("cannot find a time with the given windows")

// applyRenewBeforeWithWindows calculates effective renewal time with windows in it. We want the logic to be as follows:
// Take in the desiredRenewalTime from the function above and look forward and backward to find a desirable time which satisfies
// the cron window along with the cronSeconds duration. If we find a time that is before the renewalTime we return that first.
func applyRenewBeforeWithWindows(notAfter, notBefore, desiredRenewalTime time.Time, windows []apiv1.CertificateRenewalWindows) (*metav1.Time, error) {
	var (
		bestBefore *time.Time
		bestAfter  *time.Time
	)

	// On any window misconfiguration the fallback is returned alongside the
	// error, so callers can keep scheduling renewal on the sane default while
	// surfacing the error, rather than being handed a nil time to dereference.
	fallback := metav1.NewTime(desiredRenewalTime)

	if len(windows) == 0 {
		return &fallback, nil
	}

	for _, w := range windows {
		loc := time.UTC
		if w.Timezone != "" {
			if tz, err := time.LoadLocation(w.Timezone); err == nil {
				loc = tz
			} else {
				// This shouldn't get triggered as we validate timezones in the validation webhook.
				return &fallback, fmt.Errorf("error parsing timezone in window: %w", err)
			}
		}

		cronSched, err := util.CronParse(w.Cron, loc.String())
		if err != nil {
			return &fallback, fmt.Errorf("error parsing cron in window: %w", err)
		}

		if w.WindowDuration == nil || w.WindowDuration.Duration <= 0 {
			return &fallback, fmt.Errorf("windowDuration must be a positive duration in window with cron %q", w.Cron)
		}

		// Any renewal logic should only start after notBefore and before notAfter. Bounds are [notBefore - dur, notAfter)
		searchMin := notBefore.Add(-w.WindowDuration.Duration)
		searchMax := notAfter

		bestBefore = findBeforeDesired(cronSched, searchMin, searchMax, desiredRenewalTime, bestBefore, w.WindowDuration.Duration)
		bestAfter = findAfterDesired(cronSched, searchMin, searchMax, desiredRenewalTime, bestAfter, w.WindowDuration.Duration)
	}

	if bestBefore != nil {
		return &metav1.Time{Time: *bestBefore}, nil
	}

	if bestAfter != nil {
		return &metav1.Time{Time: *bestAfter}, nil
	}

	return &fallback, fmt.Errorf("%w between %s and %s for: %s", ErrNoRenewalWindow, notBefore, notAfter, desiredRenewalTime)
}

// bsFindEarliestWindowBeforeDesired performs a binary search over time to find
// the latest cron window start S such that:
//
//	minTime <= S < maxTime
//
// where S is a time produced by sched.Next(..).
func bsFindLatestWindowBeforeDesired(sched util.CronSchedule, minTime, maxTime time.Time) *time.Time {
	if !minTime.Before(maxTime) {
		return nil
	}

	// If the first instance that matches the cron is after the max bound then we don't have a earliest window before desired renewal.
	if sched.Next(minTime.Add(-time.Second)).After(maxTime) {
		return nil
	}

	low := minTime
	high := maxTime

	// We binary search on the time range [low, high), maintaining the invariant:
	//
	//   There exists at least one cron start S such that:
	//       low <= S <= maxTime
	//
	// and S is produced by sched.Next(..).
	for high.Sub(low) > time.Second {
		mid := low.Add(high.Sub(low) / 2)
		next := sched.Next(mid)

		if next.After(maxTime) {
			high = mid
		} else {
			low = mid
		}
	}

	last := sched.Next(low.Add(-time.Second))
	if last.After(maxTime) {
		return nil
	}

	return &last
}

// findBeforeDesired returns a time that matches the cron schedule before the desiredRenewalTime. This function makes use of a binary search
// algorithm, with the bounds defined by searchMin and searchMax (desiredRenewalTime if it's before searchMax), to find a time which matches the cron schedule.
// if the desiredRenewalTime is in [lastStart, lastStart+duration) we just return that else we return lastStart+duration.
func findBeforeDesired(cronSched util.CronSchedule, searchMin, searchMax, desiredRenewalTime time.Time, bestBefore *time.Time, duration time.Duration) *time.Time {
	if desiredRenewalTime.Before(searchMin) {
		return nil
	}
	var beforeMax time.Time
	if desiredRenewalTime.Before(searchMax) {
		beforeMax = desiredRenewalTime
	} else {
		beforeMax = searchMax
	}
	lastStart := bsFindLatestWindowBeforeDesired(cronSched, searchMin, beforeMax)
	if lastStart != nil {
		end := lastStart.Add(duration)

		var candidateBefore time.Time
		if !desiredRenewalTime.Before(*lastStart) && desiredRenewalTime.Before(end) {
			candidateBefore = desiredRenewalTime
		} else {
			candidateBefore = end
		}

		// This is done to ensure that any candidateBefore is not before the desired renewal time or at/after searchMax.
		if !candidateBefore.Before(desiredRenewalTime) &&
			candidateBefore.Before(searchMax) {
			if bestBefore == nil ||
				candidateBefore.After(*bestBefore) {
				c := candidateBefore
				bestBefore = &c
			}
		}
	}

	return bestBefore
}

// findAfterDesired returns the first instance of time that matches the cronSched after the desiredRenewalTime.
func findAfterDesired(cronSched util.CronSchedule, searchMin, searchMax, desiredRenewalTime time.Time, bestAfter *time.Time, duration time.Duration) *time.Time {
	var afterMin time.Time
	if desiredRenewalTime.After(searchMin) {
		afterMin = desiredRenewalTime
	} else {
		afterMin = searchMin
	}
	start := cronSched.Next(afterMin.Add(-time.Second))
	if !start.Before(searchMax) {
		return nil
	}

	end := start.Add(duration)

	var candidateAfter time.Time
	switch {
	case !desiredRenewalTime.Before(start) && desiredRenewalTime.Before(end):
		candidateAfter = desiredRenewalTime
	case desiredRenewalTime.Before(start):
		candidateAfter = start
	default:
		candidateAfter = time.Time{}
	}

	// This check ensures that candidateAfter is never before the desiredRenewalTime or at/after searchMax
	if !candidateAfter.IsZero() &&
		!candidateAfter.Before(desiredRenewalTime) &&
		candidateAfter.Before(searchMax) {
		if bestAfter == nil ||
			candidateAfter.Before(*bestAfter) {
			c := candidateAfter
			bestAfter = &c
		}
	}

	return bestAfter
}
