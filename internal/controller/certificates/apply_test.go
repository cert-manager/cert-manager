/*
Copyright 2022 The cert-manager Authors.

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

package certificates

import (
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clienttesting "k8s.io/client-go/testing"
	featuretesting "k8s.io/component-base/featuregate/testing"
	"sigs.k8s.io/randfill"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	"github.com/cert-manager/cert-manager/pkg/client/clientset/versioned/fake"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

func Test_serializeApply(t *testing.T) {
	const (
		expReg  = `^{"kind":"Certificate","apiVersion":"cert-manager.io/v1","metadata":{.*},"spec":{.*},"status":{}}$`
		numJobs = 10000
	)

	var wg sync.WaitGroup
	jobs := make(chan int)

	wg.Add(numJobs)
	for range 3 {
		go func() {
			for j := range jobs {
				t.Run("fuzz_"+strconv.Itoa(j), func(t *testing.T) {
					var crt cmapi.Certificate
					randfill.New().NilChance(0.5).Fill(&crt)

					// Seed a non-empty ManagedFields to verify serializeApply
					// strips it — the API server rejects patches containing
					// metadata.managedFields.
					crt.ManagedFields = []metav1.ManagedFieldsEntry{
						{Manager: "test", Operation: metav1.ManagedFieldsOperationUpdate},
					}

					crtData, err := serializeApply(&crt)
					assert.NoError(t, err)
					assert.Regexp(t, expReg, string(crtData))

					// Test round trip serializing Certificate preserved the spec
					// and stripped ManagedFields.
					var rtCrt cmapi.Certificate
					assert.NoError(t, json.Unmarshal(crtData, &rtCrt))
					assert.Equal(t, rtCrt.Spec, crt.Spec)
					assert.Nil(t, rtCrt.ManagedFields)

					wg.Done()
				})
			}
		}()
	}

	for i := range numJobs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

// This test ensures that when a Certificate object is serialized in
// preparation for a Certificate status Apply call. Only the required
// metadata/type fields are present, and only empty spec fields are set. We
// also ensure that all Certificate status fields are tagged omitempty, and are
// not serialized if unset.
func Test_serializeApplyStatus(t *testing.T) {
	// Expected serialized Certificate Apply object. Should only contain base
	// meta/type object, empty spec. Status should be matched both via regex, and
	// when empty.
	const (
		expReg   = `^{"kind":"Certificate","apiVersion":"cert-manager.io/v1","metadata":{"name":"foo","namespace":"bar"},"spec":{"secretName":"","issuerRef":{"name":""}},"status":{.*}$`
		expEmpty = `{"kind":"Certificate","apiVersion":"cert-manager.io/v1","metadata":{"name":"foo","namespace":"bar"},"spec":{"secretName":"","issuerRef":{"name":""}},"status":{}}`
		numJobs  = 10000
	)

	var wg sync.WaitGroup
	jobs := make(chan int)

	wg.Add(numJobs)
	for range 3 {
		go func() {
			for j := range jobs {
				t.Run("fuzz_"+strconv.Itoa(j), func(t *testing.T) {
					var crt cmapi.Certificate
					randfill.New().NilChance(0.5).Fill(&crt)
					crt.Name = "foo"
					crt.Namespace = "bar"

					// Test regex with non-empty status.
					crtData, err := serializeApplyStatus(&crt)
					assert.NoError(t, err)
					assert.Regexp(t, expReg, string(crtData))

					// String match on empty status.
					crt.Status = cmapi.CertificateStatus{}
					crtData, err = serializeApplyStatus(&crt)
					assert.NoError(t, err)
					assert.Equal(t, expEmpty, string(crtData))

					// Test round trip serializing Certificate preserved the status.
					var rtCrt cmapi.Certificate
					assert.NoError(t, json.Unmarshal(crtData, &rtCrt))
					assert.Equal(t, rtCrt.Status, crt.Status)

					wg.Done()
				})
			}
		}()
	}

	for i := range numJobs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

func TestUpgradeManagedFields(t *testing.T) {
	const manager = "cert-manager-certificates-readiness"

	entry := func(manager string, op metav1.ManagedFieldsOperationType, subresource, fields string) metav1.ManagedFieldsEntry {
		return metav1.ManagedFieldsEntry{
			Manager:     manager,
			Operation:   op,
			Subresource: subresource,
			APIVersion:  "cert-manager.io/v1",
			FieldsType:  "FieldsV1",
			FieldsV1:    metav1.NewFieldsV1(fields),
		}
	}
	describe := func(managedFields []metav1.ManagedFieldsEntry) []string {
		var out []string
		for _, e := range managedFields {
			out = append(out, e.Manager+"/"+string(e.Operation)+"/"+e.Subresource)
		}
		return out
	}

	tests := map[string]struct {
		gateDisabled  bool
		managedFields []metav1.ManagedFieldsEntry
		patchErr      error

		wantStop          bool
		wantErr           string
		wantPatch         bool
		wantManagedFields []string
		// wantApplyFields is the expected set of status fields in the Apply
		// entry of the field manager after the upgrade.
		wantApplyFields string
	}{
		"does nothing when the ServerSideApply feature gate is disabled": {
			gateDisabled: true,
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			wantManagedFields: []string{manager + "/Update/status"},
		},
		"does nothing when there are no managed fields": {},
		"moves the status Update entry of the field manager to an Apply entry": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry("cert-manager-certificates-trigger", metav1.ManagedFieldsOperationApply, "status", `{"f:status":{"f:conditions":{}}}`),
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			wantStop:  true,
			wantPatch: true,
			wantManagedFields: []string{
				"cert-manager-certificates-trigger/Apply/status",
				manager + "/Apply/status",
			},
			wantApplyFields: `{"f:status":{"f:revision":{}}}`,
		},
		"merges the status Update entry into the existing Apply entry of the field manager": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationApply, "status", `{"f:status":{"f:notAfter":{}}}`),
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			wantStop:          true,
			wantPatch:         true,
			wantManagedFields: []string{manager + "/Apply/status"},
			wantApplyFields:   `{"f:status":{"f:notAfter":{},"f:revision":{}}}`,
		},
		"leaves the Update entries of other field managers alone": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry("cert-manager-certificates-trigger", metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
				entry(manager, metav1.ManagedFieldsOperationApply, "status", `{"f:status":{"f:notAfter":{}}}`),
			},
			wantManagedFields: []string{
				"cert-manager-certificates-trigger/Update/status",
				manager + "/Apply/status",
			},
		},
		"leaves the Update entry for the Certificate itself alone": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationUpdate, "", `{"f:metadata":{"f:labels":{}}}`),
			},
			wantManagedFields: []string{manager + "/Update/"},
		},
		"stops the sync without an error when the Certificate was changed in the meantime": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			patchErr:          apierrors.NewConflict(schema.GroupResource{Group: "cert-manager.io", Resource: "certificates"}, "test", errors.New("the object has been modified")),
			wantStop:          true,
			wantPatch:         true,
			wantManagedFields: []string{manager + "/Update/status"},
		},
		"stops the sync without an error when the Certificate was deleted in the meantime": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			patchErr:          apierrors.NewNotFound(schema.GroupResource{Group: "cert-manager.io", Resource: "certificates"}, "test"),
			wantStop:          true,
			wantPatch:         true,
			wantManagedFields: []string{manager + "/Update/status"},
		},
		"returns any other error from the patch": {
			managedFields: []metav1.ManagedFieldsEntry{
				entry(manager, metav1.ManagedFieldsOperationUpdate, "status", `{"f:status":{"f:revision":{}}}`),
			},
			patchErr:          errors.New("simulated-patch-error"),
			wantErr:           "when patching managed fields: simulated-patch-error",
			wantPatch:         true,
			wantManagedFields: []string{manager + "/Update/status"},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			featuretesting.SetFeatureGateDuringTest(t, utilfeature.DefaultFeatureGate, feature.ServerSideApply, !tt.gateDisabled)

			crt := &cmapi.Certificate{
				Namespace:       "testns",
				Name:            "test",
				ResourceVersion: "1",
				ManagedFields:   tt.managedFields,
			}
			cl := fake.NewClientset(crt)
			if tt.patchErr != nil {
				cl.PrependReactor("patch", "certificates", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, tt.patchErr
				})
			}

			stop, err := UpgradeManagedFields(t.Context(), cl, manager, crt)
			if tt.wantErr != "" {
				require.EqualError(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantStop, stop)

			if !tt.wantPatch {
				assert.Empty(t, cl.Actions(), "there should not be any API calls when there is nothing to upgrade")
			} else {
				require.Len(t, cl.Actions(), 1)
				patch, ok := cl.Actions()[0].(clienttesting.PatchAction)
				require.True(t, ok, "expected a patch action, got %v", cl.Actions()[0])
				assert.Equal(t, types.JSONPatchType, patch.GetPatchType())
				assert.Empty(t, patch.GetSubresource(), "managedFields are patched on the Certificate, not on its status")
			}

			got, err := cl.CertmanagerV1().Certificates(crt.Namespace).Get(t.Context(), crt.Name, metav1.GetOptions{})
			require.NoError(t, err)
			if len(tt.wantManagedFields) == 0 {
				assert.Empty(t, got.ManagedFields)
			} else {
				// csaupgrade decides the order of the entries, so don't depend on it.
				assert.ElementsMatch(t, tt.wantManagedFields, describe(got.ManagedFields))
			}
			if tt.wantApplyFields != "" {
				for _, e := range got.ManagedFields {
					if e.Manager == manager && e.Operation == metav1.ManagedFieldsOperationApply && e.Subresource == "status" {
						assert.JSONEq(t, tt.wantApplyFields, e.FieldsV1.GetRawString())
					}
				}
			}
		})
	}
}
