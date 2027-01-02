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

package controller

import (
	"context"
	"fmt"

	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
	gwlisters "sigs.k8s.io/gateway-api/pkg/client/listers/apis/v1"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	shimhelper "github.com/cert-manager/cert-manager/pkg/controller/certificate-shim"
	logf "github.com/cert-manager/cert-manager/pkg/logs"
)

const (
	ControllerName       = "listenerset"
	indexByParentGateway = "cert-manager.io/parent-gateway"
	indexBySecretName    = "cert-manager.io/secret-name"
)

type controller struct {
	gatewayLister     gwlisters.GatewayLister
	listenerSetLister gwlisters.ListenerSetLister

	sync shimhelper.SyncFn

	// For testing purposes.
	queue workqueue.TypedRateLimitingInterface[types.NamespacedName]
}

func (c *controller) Register(ctx *controllerpkg.Context) (workqueue.TypedRateLimitingInterface[types.NamespacedName], []cache.InformerSynced, error) {
	c.gatewayLister = ctx.GWShared.Gateway().V1().Gateways().Lister()
	c.listenerSetLister = ctx.GWShared.Gateway().V1().ListenerSets().Lister()
	log := logf.FromContext(ctx.RootContext, ControllerName)

	c.sync = shimhelper.SyncFnFor(ctx.Recorder, log, ctx.CMClient, ctx.SharedInformerFactory.Certmanager().V1().Certificates().Lister(), ctx.IngressShimOptions, ctx.FieldManager)

	lsInf := ctx.GWShared.Gateway().V1().ListenerSets().Informer()

	// Adding an indexer for easier queries on xlistenerset
	if err := lsInf.AddIndexers(cache.Indexers{
		indexByParentGateway: func(obj any) ([]string, error) {
			ls, ok := obj.(*gwapi.ListenerSet)
			if !ok {
				return nil, nil
			}

			ns := ls.GetNamespace()
			if ls.Spec.ParentRef.Namespace != nil && string(*ls.Spec.ParentRef.Namespace) != "" {
				ns = string(*ls.Spec.ParentRef.Namespace)
			}
			if ls.Spec.ParentRef.Name == "" {
				return nil, nil
			}

			return []string{fmt.Sprintf("%s/%s", ns, ls.Spec.ParentRef.Name)}, nil
		},
		indexBySecretName: indexListenerSetBySecretName,
	}); err != nil {
		return nil, nil, fmt.Errorf("error adding indexer for xlistenerset %v", err)
	}

	if _, err := lsInf.AddEventHandler(controllerpkg.QueuingEventHandler(c.queue)); err != nil {
		return nil, nil, fmt.Errorf("error setting up event handler for xlistenerset %v", err)
	}

	// we need to reconcile xlistenersets when gateways change
	if _, err := ctx.GWShared.Gateway().V1().Gateways().Informer().AddEventHandler(controllerpkg.BlockingEventHandler(func(gw *gwapi.Gateway) {
		key := fmt.Sprintf("%s/%s", gw.Namespace, gw.Name)

		indexed, err := lsInf.GetIndexer().ByIndex(indexByParentGateway, key)
		if err != nil {
			runtime.HandleError(fmt.Errorf("cannot get object for index %v", err))
			return
		}

		for _, in := range indexed {
			ls, ok := in.(*gwapi.ListenerSet)
			if !ok {
				continue
			}

			c.queue.Add(types.NamespacedName{Name: ls.Name, Namespace: ls.Namespace})
		}
	})); err != nil {
		return nil, nil, fmt.Errorf("error setting up event handler for gateway %v", err)
	}

	// Requeue parent ListenerSet when a Certificate is added/updated/deleted,
	// mirroring the existing gateway-shim behavior. On delete, also requeue any
	// ListenerSet referencing the deleted Certificate's name so a ListenerSet
	// that previously refused a non-owned Certificate can reconcile once that
	// Certificate is removed.
	if _, err := ctx.SharedInformerFactory.Certmanager().V1().Certificates().Informer().AddEventHandler(
		certificateEventHandler{
			ResourceEventHandler: controllerpkg.BlockingEventHandler(listenerSetCertificateHandler(c.queue)),
			onDelete:             listenerSetCertificateDeleteHandler(c.queue, lsInf.GetIndexer()),
		},
	); err != nil {
		return nil, nil, fmt.Errorf("error setting up certificate handler: %v", err)
	}

	mustSync := []cache.InformerSynced{
		ctx.GWShared.Gateway().V1().Gateways().Informer().HasSynced,
		ctx.GWShared.Gateway().V1().ListenerSets().Informer().HasSynced,
		ctx.SharedInformerFactory.Certmanager().V1().Certificates().Informer().HasSynced,
	}

	return c.queue, mustSync, nil
}

func (c *controller) ProcessItem(ctx context.Context, key types.NamespacedName) error {
	ls, err := c.listenerSetLister.ListenerSets(key.Namespace).Get(key.Name)
	if err != nil && !k8sErrors.IsNotFound(err) {
		return err
	}

	if ls == nil || ls.DeletionTimestamp != nil {
		return nil
	}

	parentNS := ls.Namespace
	if ls.Spec.ParentRef.Namespace != nil && string(*ls.Spec.ParentRef.Namespace) != "" {
		parentNS = string(*ls.Spec.ParentRef.Namespace)
	}

	parentName := string(ls.Spec.ParentRef.Name)
	if parentName == "" {
		return nil
	}

	gw, err := c.gatewayLister.Gateways(parentNS).Get(parentName)
	if err != nil && !k8sErrors.IsNotFound(err) {
		return err
	}

	if gw == nil || gw.DeletionTimestamp != nil {
		return nil
	}

	toSyncXLS := ls.DeepCopy()
	inheritAnnotations(toSyncXLS, gw)

	return c.sync(ctx, toSyncXLS)
}

func inheritAnnotations(xls *gwapi.ListenerSet, gw *gwapi.Gateway) {
	lsAnn := xls.GetAnnotations()
	if lsAnn == nil {
		lsAnn = map[string]string{}
	}

	gwAnn := gw.GetAnnotations()
	if gwAnn == nil {
		return
	}

	_, hasClusterIssuer := lsAnn[cmapi.IngressClusterIssuerNameAnnotationKey]
	_, hasIssuer := lsAnn[cmapi.IngressIssuerNameAnnotationKey]

	if !hasClusterIssuer && !hasIssuer {
		if v, ok := gwAnn[cmapi.IngressClusterIssuerNameAnnotationKey]; ok {
			lsAnn[cmapi.IngressClusterIssuerNameAnnotationKey] = v
		}

		if v, ok := gwAnn[cmapi.IngressIssuerNameAnnotationKey]; ok {
			lsAnn[cmapi.IngressIssuerNameAnnotationKey] = v
		}
	}

	if v, ok := gwAnn[cmapi.IssuerKindAnnotationKey]; ok {
		lsAnn[cmapi.IssuerKindAnnotationKey] = v
	}

	if v, ok := gwAnn[cmapi.IssuerGroupAnnotationKey]; ok {
		lsAnn[cmapi.IssuerGroupAnnotationKey] = v
	}

	// Algorithm and size are inherited as a pair, so a ListenerSet that sets
	// either one is never combined with the other from the Gateway.
	_, hasAlgorithm := lsAnn[cmapi.PrivateKeyAlgorithmAnnotationKey]
	_, hasSize := lsAnn[cmapi.PrivateKeySizeAnnotationKey]

	if !hasAlgorithm && !hasSize {
		if v, ok := gwAnn[cmapi.PrivateKeyAlgorithmAnnotationKey]; ok {
			lsAnn[cmapi.PrivateKeyAlgorithmAnnotationKey] = v
		}

		if v, ok := gwAnn[cmapi.PrivateKeySizeAnnotationKey]; ok {
			lsAnn[cmapi.PrivateKeySizeAnnotationKey] = v
		}
	}

	xls.SetAnnotations(lsAnn)
}

func listenerSetCertificateHandler(queue workqueue.TypedRateLimitingInterface[types.NamespacedName]) func(crt *cmapi.Certificate) {
	return func(crt *cmapi.Certificate) {
		ref := metav1.GetControllerOf(crt)
		if ref == nil {
			// No controller should care about orphans being deleted or
			// updated.
			return
		}

		if ref.Kind != "ListenerSet" {
			return
		}

		queue.Add(types.NamespacedName{
			Namespace: crt.Namespace,
			Name:      ref.Name,
		})
	}
}

// certificateEventHandler delegates Add and Update events to BlockingEventHandler
// (preserving its resource-version-changed update predicate) and handles Delete
// events with onDelete.
type certificateEventHandler struct {
	cache.ResourceEventHandler
	onDelete func(obj any)
}

func (h certificateEventHandler) OnDelete(obj any) {
	h.onDelete(obj)
}

func indexListenerSetBySecretName(obj any) ([]string, error) {
	ls, ok := obj.(*gwapi.ListenerSet)
	if !ok || ls == nil {
		return nil, nil
	}

	var keys []string
	seen := make(map[string]struct{})
	for _, l := range ls.Spec.Listeners {
		if l.TLS == nil {
			continue
		}
		if l.TLS.Mode != nil && *l.TLS.Mode == gwapi.TLSModePassthrough {
			continue
		}
		for _, certRef := range l.TLS.CertificateRefs {
			if certRef.Name == "" {
				continue
			}
			if certRef.Group != nil && *certRef.Group != "" && *certRef.Group != "core" {
				continue
			}
			if certRef.Kind != nil && *certRef.Kind != "" && *certRef.Kind != "Secret" {
				continue
			}
			if certRef.Namespace != nil && string(*certRef.Namespace) != "" && string(*certRef.Namespace) != ls.Namespace {
				continue
			}

			key := fmt.Sprintf("%s/%s", ls.Namespace, certRef.Name)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			keys = append(keys, key)
		}
	}

	return keys, nil
}

func listenerSetCertificateDeleteHandler(
	queue workqueue.TypedRateLimitingInterface[types.NamespacedName],
	lsIndexer cache.Indexer,
) func(obj any) {
	return func(obj any) {
		if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = tombstone.Obj
		}

		crt, ok := obj.(*cmapi.Certificate)
		if !ok || crt == nil {
			runtime.HandleError(fmt.Errorf("expected Certificate object in delete event, got %T", obj))
			return
		}

		var controllerName string
		if ref := metav1.GetControllerOf(crt); ref != nil && ref.Kind == "ListenerSet" {
			controllerName = ref.Name
			queue.Add(types.NamespacedName{
				Namespace: crt.Namespace,
				Name:      ref.Name,
			})
		}

		// certificate-shim looks up existing Certificates by the referenced
		// Secret's namespace and name, so any ListenerSet referencing this
		// name may have been blocked by the deleted Certificate.
		key := fmt.Sprintf("%s/%s", crt.Namespace, crt.Name)
		indexed, err := lsIndexer.ByIndex(indexBySecretName, key)
		if err != nil {
			runtime.HandleError(fmt.Errorf("cannot get object for index %q: %w", indexBySecretName, err))
			return
		}

		for _, in := range indexed {
			ls, ok := in.(*gwapi.ListenerSet)
			if !ok || ls == nil {
				continue
			}
			if controllerName != "" && ls.Name == controllerName {
				continue
			}

			queue.Add(types.NamespacedName{
				Namespace: ls.Namespace,
				Name:      ls.Name,
			})
		}
	}
}

func init() {
	controllerpkg.Register(ControllerName, func(ctx *controllerpkg.ContextFactory) (controllerpkg.Interface, error) {
		return controllerpkg.NewBuilder(ctx, ControllerName).
			For(&controller{queue: workqueue.NewTypedRateLimitingQueueWithConfig(
				controllerpkg.DefaultItemBasedRateLimiter(),
				workqueue.TypedRateLimitingQueueConfig[types.NamespacedName]{
					Name: ControllerName,
				},
			)}).
			Complete()
	})
}
