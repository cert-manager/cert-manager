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

package acmechallenges

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/event"

	accountstest "github.com/cert-manager/cert-manager/pkg/acme/accounts/test"
	acmecl "github.com/cert-manager/cert-manager/pkg/acme/client"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
	"github.com/cert-manager/cert-manager/test/unit/gen"
)

// Test_SolverErrorsBackOff checks that a failing solver is retried with
// back-off, even if every error message is unique.
func Test_SolverErrorsBackOff(t *testing.T) {
	base := gen.Challenge("testchal",
		gen.SetChallengeIssuer(cmmeta.IssuerReference{Name: "testissuer"}),
		gen.SetChallengeFinalizers([]string{cmacme.ACMEDomainQualifiedFinalizer}),
		gen.SetChallengeType(cmacme.ACMEChallengeTypeDNS01),
		gen.SetChallengeState(cmacme.Pending),
		gen.SetChallengeProcessing(true),
	)

	tests := map[string]*cmacme.Challenge{
		"present": base,
		"cleanup": gen.ChallengeFrom(base, gen.SetChallengeDeletionTimestamp(metav1.Now())),
	}
	for name, challenge := range tests {
		t.Run(name, func(t *testing.T) {
			builder := &testpkg.Builder{
				T: t,
				CertManagerObjects: []runtime.Object{
					challenge,
					gen.Issuer("testissuer", gen.SetIssuerACME(cmacme.ACMEIssuer{})),
				},
			}
			builder.Init()
			defer builder.Stop()

			c := &controller{}
			queue, _, err := c.Register(builder.Context)
			require.NoError(t, err)

			var calls atomic.Int32
			uniqueError := func() error {
				return fmt.Errorf("too many requests, request ID: %d", calls.Add(1))
			}
			c.accountRegistry = &accountstest.FakeRegistry{
				GetClientFunc: func(string) (acmecl.Interface, error) {
					return &acmecl.FakeACME{}, nil
				},
			}
			c.dnsSolver = &fakeSolver{
				fakePresent: func(context.Context, cmapi.GenericIssuer, *cmacme.Challenge) error {
					return uniqueError()
				},
				fakeCleanUp: func(context.Context, *cmacme.Challenge) error {
					return uniqueError()
				},
			}

			builder.Start()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					key, shutdown := queue.Get()
					if shutdown {
						return
					}
					if err := c.ProcessItem(t.Context(), key); err != nil {
						queue.AddRateLimited(key)
					} else {
						queue.Forget(key)
					}
					queue.Done(key)
				}
			}()
			defer func() {
				queue.ShutDown()
				<-done
			}()

			// Wait for the first error to reach the informer cache, so that the
			// update event has been sent.
			require.Eventually(t, func() bool {
				ch, err := c.challengeLister.Challenges(challenge.Namespace).Get(challenge.Name)
				return err == nil && ch.Status.Reason != ""
			}, 10*time.Second, 10*time.Millisecond)

			// The first retry is due after 5 seconds.
			time.Sleep(time.Second)
			assert.Equal(t, int32(1), calls.Load(), "the solver was retried without back-off")
		})
	}
}

func Test_notOnlyReasonChanged(t *testing.T) {
	old := gen.Challenge("testchal", gen.SetChallengeReason("old"))
	old.ResourceVersion = "1"

	tests := map[string]struct {
		mods []gen.ChallengeModifier
		want bool
	}{
		"only the reason changed": {want: false},
		"processing changed":      {mods: []gen.ChallengeModifier{gen.SetChallengeProcessing(true)}, want: true},
		"presented changed":       {mods: []gen.ChallengeModifier{gen.SetChallengePresented(true)}, want: true},
		"state changed":           {mods: []gen.ChallengeModifier{gen.SetChallengeState(cmacme.Valid)}, want: true},
		"finalizers changed":      {mods: []gen.ChallengeModifier{gen.SetChallengeFinalizers([]string{"a"})}, want: true},
		"challenge was deleted":   {mods: []gen.ChallengeModifier{gen.SetChallengeDeletionTimestamp(metav1.Now())}, want: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			updated := gen.ChallengeFrom(old, append(tt.mods, gen.SetChallengeReason("new"))...)
			updated.ResourceVersion = "2"
			updated.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "cert-manager"}}

			assert.Equal(t, tt.want, notOnlyReasonChanged(event.TypedUpdateEvent[*cmacme.Challenge]{
				ObjectOld: old,
				ObjectNew: updated,
			}))
		})
	}
}
