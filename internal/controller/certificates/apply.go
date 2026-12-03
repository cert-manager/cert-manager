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
	"context"
	"encoding/json"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apitypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/util/csaupgrade"

	"github.com/cert-manager/cert-manager/internal/controller/feature"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmclient "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

// UpgradeManagedFields moves the status managed fields of the given
// fieldManager from client-side apply (operation: Update) to server-side apply
// (operation: Apply). Without it, the Update entry keeps owning the fields that
// were written before the ServerSideApply feature gate was enabled, and a later
// Apply by the same field manager can't unset them.
//
// It does nothing unless the ServerSideApply feature gate is enabled, and it
// only touches the status subresource entries of the given fieldManager. The
// field manager of an Update call is derived from the user agent, which is also
// where the field manager of the controllers comes from, so the two names match.
//
// It returns true if the caller should stop this sync: the Certificate was
// patched, deleted or changed by someone else in the meantime. Each of those
// results in an event for the Certificate, so the next sync starts from the
// upgraded managed fields.
func UpgradeManagedFields(ctx context.Context, cl cmclient.Interface, fieldManager string, crt *cmapi.Certificate) (bool, error) {
	if !utilfeature.DefaultFeatureGate.Enabled(feature.ServerSideApply) {
		return false, nil
	}

	patchData, err := csaupgrade.UpgradeManagedFieldsPatch(crt, sets.New(fieldManager), fieldManager, csaupgrade.Subresource("status"))
	if err != nil {
		return false, fmt.Errorf("when creating managed fields patch: %w", err)
	}
	if len(patchData) == 0 {
		return false, nil
	}

	_, err = cl.CertmanagerV1().Certificates(crt.Namespace).Patch(
		ctx, crt.Name, apitypes.JSONPatchType, patchData, metav1.PatchOptions{},
	)
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
		return false, fmt.Errorf("when patching managed fields: %w", err)
	}

	return true, nil
}

// Apply will make an Apply API call with the given client to the certificates
// resource endpoint. All data in the given Certificate's status field is
// dropped.
// The given fieldManager is will be used as the FieldManager in the Apply
// call.
// Always sets Force Apply to true.
func Apply(ctx context.Context, cl cmclient.Interface, fieldManager string, crt *cmapi.Certificate) error {
	return apply(ctx, cl, fieldManager, crt, true)
}

// ApplyNonForced is Apply without Force: a field owned by another field manager
// fails the call with a 409 Conflict instead of being taken over.
func ApplyNonForced(ctx context.Context, cl cmclient.Interface, fieldManager string, crt *cmapi.Certificate) error {
	return apply(ctx, cl, fieldManager, crt, false)
}

func apply(ctx context.Context, cl cmclient.Interface, fieldManager string, crt *cmapi.Certificate, force bool) error {
	crtData, err := serializeApply(crt)
	if err != nil {
		return err
	}

	_, err = cl.CertmanagerV1().Certificates(crt.Namespace).Patch(
		ctx, crt.Name, apitypes.ApplyPatchType, crtData,
		metav1.PatchOptions{Force: &force, FieldManager: fieldManager},
	)

	return err
}

// ApplyStatus will make a Patch API call with the given client to the
// certificates status sub-resource endpoint. All data in the given Certificate
// object is dropped; expect for the name, namespace, and status object. The
// given fieldManager is will be used as the FieldManager in the Patch call.
// Always sets Force Patch to true.
func ApplyStatus(ctx context.Context, cl cmclient.Interface, fieldManager string, crt *cmapi.Certificate) error {
	crtData, err := serializeApplyStatus(crt)
	if err != nil {
		return err
	}

	_, err = cl.CertmanagerV1().Certificates(crt.Namespace).Patch(
		ctx, crt.Name, apitypes.ApplyPatchType, crtData,
		metav1.PatchOptions{Force: new(true), FieldManager: fieldManager}, "status",
	)

	return err
}

// serializeApply converts the given Certificate object in JSON.
// The status field will be set empty before serializing.
// TypeMeta will be populated with the Kind "Certificate" and API Version
// "cert-manager.io/v1" respectively.
func serializeApply(crt *cmapi.Certificate) ([]byte, error) {
	crt = &cmapi.Certificate{
		Kind:       cmapi.CertificateKind,
		APIVersion: cmapi.SchemeGroupVersion.Identifier(),
		ObjectMeta: *crt.ObjectMeta.DeepCopy(),
		Spec:       *crt.Spec.DeepCopy(),
		Status:     cmapi.CertificateStatus{},
	}
	crt.ObjectMeta.ManagedFields = nil
	crtData, err := json.Marshal(crt)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal certificate object: %w", err)
	}
	return crtData, nil
}

// serializeApplyStatus converts the given Certificate object in JSON. Only the
// name, namespace, and status field values will be copied and encoded into the
// serialized slice. All other fields will be left at their zero value.
// TypeMeta will be populated with the Kind "Certificate" and API Version
// "cert-manager.io/v1" respectively.
func serializeApplyStatus(crt *cmapi.Certificate) ([]byte, error) {
	crt = &cmapi.Certificate{
		Kind:       cmapi.CertificateKind,
		APIVersion: cmapi.SchemeGroupVersion.Identifier(),
		Namespace:  crt.Namespace,
		Name:       crt.Name,
		Status:     crt.Status,
	}
	crtData, err := json.Marshal(crt)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal certificate object: %w", err)
	}
	return crtData, nil
}
