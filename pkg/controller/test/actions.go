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

package test

import (
	"encoding/json"
	"fmt"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	coretesting "k8s.io/client-go/testing"

	"github.com/cert-manager/cert-manager/internal/test/testutil"
)

// NewManagedFieldsUpgradePatch returns an expected action for the JSON patch
// that upgrades the managed fields of the given object from client-side apply
// to server-side apply (see k8s.io/client-go/util/csaupgrade). It matches if
// the patch is sent to the object itself and leaves no Update entry for the
// given field manager in the patched managed fields.
func NewManagedFieldsUpgradePatch(resource schema.GroupVersionResource, namespace, name, fieldManager string) Action {
	return NewCustomMatch(
		coretesting.NewPatchAction(resource, namespace, name, types.JSONPatchType, nil),
		func(expected, actual coretesting.Action) error {
			patch, ok := actual.(coretesting.PatchAction)
			if !ok {
				return fmt.Errorf("expected a patch action, got %v", actual)
			}
			if patch.GetVerb() != "patch" ||
				patch.GetResource() != resource ||
				patch.GetNamespace() != namespace ||
				patch.GetName() != name ||
				patch.GetSubresource() != "" ||
				patch.GetPatchType() != types.JSONPatchType {
				return fmt.Errorf("expected a JSON patch of %s %s/%s, got %v", resource.Resource, namespace, name, actual)
			}

			var ops []struct {
				Path  string          `json:"path"`
				Value json.RawMessage `json:"value"`
			}
			if err := json.Unmarshal(patch.GetPatch(), &ops); err != nil {
				return fmt.Errorf("failed to decode the patch %q: %w", patch.GetPatch(), err)
			}
			for _, op := range ops {
				if op.Path != "/metadata/managedFields" {
					continue
				}
				var entries []metav1.ManagedFieldsEntry
				if err := json.Unmarshal(op.Value, &entries); err != nil {
					return fmt.Errorf("failed to decode the managed fields in the patch %q: %w", patch.GetPatch(), err)
				}
				hasApply := false
				for _, entry := range entries {
					if entry.Manager != fieldManager {
						continue
					}
					if entry.Operation == metav1.ManagedFieldsOperationUpdate {
						return fmt.Errorf("the patch still has an Update entry for %q", fieldManager)
					}
					hasApply = hasApply || entry.Operation == metav1.ManagedFieldsOperationApply
				}
				if !hasApply {
					return fmt.Errorf("the patch has no Apply entry for %q", fieldManager)
				}
				return nil
			}
			return fmt.Errorf("the patch does not replace /metadata/managedFields: %s", patch.GetPatch())
		},
	)
}

// ActionMatchFn is a type of custom matcher for two Actions.
type ActionMatchFn func(coretesting.Action, coretesting.Action) error

// Action implements a getter and a matcher for coretesting.Action type.
type Action interface {
	Action() coretesting.Action
	Matches(coretesting.Action) error
}

type customMatchAction struct {
	action  coretesting.Action
	matchFn ActionMatchFn
}

var _ Action = &customMatchAction{}

// NewCustomMatch takes an Action and a matcher function and returns a wrapper
// that can be used to compare this Action with another one.
func NewCustomMatch(a coretesting.Action, matchFn ActionMatchFn) Action {
	return &customMatchAction{
		action:  a,
		matchFn: matchFn,
	}
}

// Action is a getter for customMatchAction.action.
func (a *customMatchAction) Action() coretesting.Action {
	return a.action
}

// Matches compares the action of customMatchAction with another Action.
func (a *customMatchAction) Matches(act coretesting.Action) error {
	return a.matchFn(a.action, act)
}

type action struct {
	action coretesting.Action
}

var _ Action = &action{}

// NewAction takes coretesting.Action and wraps it with action.
func NewAction(a coretesting.Action) Action {
	return &action{
		action: a,
	}
}

// Action is a getter for action.action.
func (a *action) Action() coretesting.Action {
	return a.action
}

// Matches compares action.action with another Action.
func (a *action) Matches(act coretesting.Action) error {
	return testutil.Diff(a.action, act,
		// We ignore differences in .ManagedFields since the expected object does not have them.
		// FIXME: don't ignore this field
		cmp.FilterPath(func(p cmp.Path) bool {
			// FIXME: Must ignore managed fields as newer fake clients are tracking them
			return p.Last().String() == ".ManagedFields"
		}, cmp.Ignore()),
	)
}

// CSAStatusManagedFields returns managed fields for an object whose status was
// written by the given field manager with client-side apply, that is with the
// Update operation. It is what an object looks like that was reconciled before
// the ServerSideApply feature gate was enabled.
func CSAStatusManagedFields(fieldManager string) []metav1.ManagedFieldsEntry {
	return []metav1.ManagedFieldsEntry{{
		Manager:     fieldManager,
		Operation:   metav1.ManagedFieldsOperationUpdate,
		Subresource: "status",
		APIVersion:  "cert-manager.io/v1",
		FieldsType:  "FieldsV1",
		FieldsV1:    metav1.NewFieldsV1(`{"f:status":{"f:conditions":{}}}`),
	}}
}
