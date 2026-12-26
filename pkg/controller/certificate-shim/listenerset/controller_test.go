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
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	networkingv1 "k8s.io/api/networking/v1"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"
	coretesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/util/workqueue"
	"k8s.io/utils/ptr"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
	gwclient "sigs.k8s.io/gateway-api/pkg/client/clientset/versioned"
	gwapilisters "sigs.k8s.io/gateway-api/pkg/client/listers/apis/v1"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmclient "github.com/cert-manager/cert-manager/pkg/client/clientset/versioned"
	cmlisters "github.com/cert-manager/cert-manager/pkg/client/listers/certmanager/v1"
	controllerpkg "github.com/cert-manager/cert-manager/pkg/controller"
	shimhelper "github.com/cert-manager/cert-manager/pkg/controller/certificate-shim"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
)

var listnerSetGVK = schema.GroupVersionKind{
	Group:   gwapi.GroupVersion.Group,
	Version: gwapi.GroupVersion.Version,
	Kind:    "ListenerSet",
}

func Test_controller_Register(t *testing.T) {
	tests := []struct {
		name           string
		existingCert   *cmapi.Certificate
		givenCall      func(*testing.T, cmclient.Interface, gwclient.Interface, gwapilisters.ListenerSetLister)
		expectAddCalls []types.NamespacedName
	}{
		{
			name: "listenerset is re-queued when an 'Added' event is received for this listenerset",
			givenCall: func(t *testing.T, _ cmclient.Interface, c gwclient.Interface, lsl gwapilisters.ListenerSetLister) {
				// Prefer Create calls for gateway-api fake clients; see Gateway test rationale.
				_, err := c.GatewayV1().ListenerSets("namespace-1").Create(t.Context(),
					&gwapi.ListenerSet{
						Namespace: "namespace-1",
						Name:      "ls-1",
					},
					metav1.CreateOptions{},
				)
				require.NoError(t, err)
			},
			expectAddCalls: []types.NamespacedName{{Namespace: "namespace-1", Name: "ls-1"}},
		},
		{
			name: "listenerset is re-queued when an 'Updated' event is received for this listenerset",
			givenCall: func(t *testing.T, _ cmclient.Interface, c gwclient.Interface, lsl gwapilisters.ListenerSetLister) {
				_, err := c.GatewayV1().ListenerSets("namespace-1").Create(t.Context(),
					&gwapi.ListenerSet{
						Namespace: "namespace-1",
						Name:      "ls-1",
					},
					metav1.CreateOptions{},
				)
				require.NoError(t, err)

				_, err = c.GatewayV1().ListenerSets("namespace-1").Update(t.Context(),
					&gwapi.ListenerSet{
						Namespace: "namespace-1",
						Name:      "ls-1",
						Labels:    map[string]string{"foo": "bar"},
					},
					metav1.UpdateOptions{},
				)
				require.NoError(t, err)
			},
			expectAddCalls: []types.NamespacedName{
				// Create
				{Namespace: "namespace-1", Name: "ls-1"},
				// Update
				{Namespace: "namespace-1", Name: "ls-1"},
			},
		},
		{
			name: "listenerset is re-queued when a 'Deleted' event is received for this listenerset",
			givenCall: func(t *testing.T, _ cmclient.Interface, c gwclient.Interface, lsl gwapilisters.ListenerSetLister) {
				_, err := c.GatewayV1().ListenerSets("namespace-1").Create(t.Context(),
					&gwapi.ListenerSet{
						Namespace: "namespace-1",
						Name:      "ls-1",
					},
					metav1.CreateOptions{},
				)
				require.NoError(t, err)

				err = c.GatewayV1().ListenerSets("namespace-1").Delete(t.Context(), "ls-1", metav1.DeleteOptions{})
				require.NoError(t, err)
			},
			expectAddCalls: []types.NamespacedName{
				// Create
				{Namespace: "namespace-1", Name: "ls-1"},
				// Delete
				{Namespace: "namespace-1", Name: "ls-1"},
			},
		},
		{
			name: "listenerset is re-queued when its parent Gateway is updated (default issuer changes, etc.)",
			existingCert: &cmapi.Certificate{
				Namespace: "namespace-1",
				Name:      "cert-1",
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(&gwapi.ListenerSet{
					Namespace: "namespace-1",
					Name:      "ls-3",
				}, listnerSetGVK)},
			},
			givenCall: func(t *testing.T, _ cmclient.Interface, c gwclient.Interface, lsl gwapilisters.ListenerSetLister) {
				// Create parent Gateway
				_, err := c.GatewayV1().Gateways("namespace-1").Create(t.Context(),
					&gwapi.Gateway{
						Namespace: "namespace-1", Name: "gw-1",
						Spec: gwapi.GatewaySpec{
							AllowedListeners: &gwapi.AllowedListeners{
								Namespaces: &gwapi.ListenerNamespaces{
									From: func() *gwapi.FromNamespaces {
										s := gwapi.NamespacesFromSame
										return &s
									}(),
								},
							},
						},
					},
					metav1.CreateOptions{},
				)
				require.NoError(t, err)

				gwNS := gwapi.Namespace("namespace-1")
				// Create ListenerSet referencing that Gateway.
				_, err = c.GatewayV1().ListenerSets("namespace-1").Create(t.Context(),
					&gwapi.ListenerSet{
						Namespace: "namespace-1",
						Name:      "ls-3",
						Spec: gwapi.ListenerSetSpec{
							ParentRef: gwapi.ParentGatewayReference{
								Name: "gw-1",
								Kind: func() *gwapi.Kind {
									g := gwapi.Kind("Gateway")
									return &g
								}(),
								Namespace: &gwNS,
							},
						},
					},
					metav1.CreateOptions{},
				)
				require.NoError(t, err)

				require.Eventually(t, func() bool {
					_, err := lsl.ListenerSets("namespace-1").Get("ls-3")
					return err == nil
				}, wait.ForeverTestTimeout, 10*time.Millisecond)

				// Update Gateway -> should enqueue attached ls via the parent index.
				_, err = c.GatewayV1().Gateways("namespace-1").Update(t.Context(),
					&gwapi.Gateway{
						Namespace: "namespace-1",
						Name:      "gw-1",
						Labels:    map[string]string{"changed": "true"},
					},
					metav1.UpdateOptions{},
				)
				require.NoError(t, err)
			},
			expectAddCalls: []types.NamespacedName{
				// Create ListenerSet (its own add handler)
				{Namespace: "namespace-1", Name: "ls-3"},
				// Gateway update triggers requeue of ls-3 via parent index
				{Namespace: "namespace-1", Name: "ls-3"},
				// Certificate create triggers requeue of ls-3 via parent index
				{Namespace: "namespace-1", Name: "ls-3"},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var o []runtime.Object
			if test.existingCert != nil {
				o = append(o, test.existingCert)
			}

			// Build the controller test harness (same style as gateway controller tests).
			b := &testpkg.Builder{T: t, CertManagerObjects: o}
			b.Init()

			// We don't care about HasSynced correctness; if events enqueue keys, handlers were wired.
			mock := &mockWorkqueue{t: t}
			_, _, err := (&controller{queue: mock}).Register(b.Context)
			require.NoError(t, err)

			b.Start()
			defer b.Stop()

			test.givenCall(t, b.CMClient, b.GWClient, b.Context.GWShared.Gateway().V1().ListenerSets().Lister())

			// The informers deliver events asynchronously, so wait generously
			// for the expected Add calls to arrive, then allow a short grace
			// period for unexpected extra calls before the final check. The
			// order of calls across different informers is not deterministic,
			// and a late Gateway 'Add' event can legitimately enqueue a
			// duplicate key via the parent index, hence Subset rather than
			// an exact comparison.
			assert.Eventually(t, func() bool {
				return len(mock.addCalls()) >= len(test.expectAddCalls)
			}, wait.ForeverTestTimeout, 10*time.Millisecond)
			time.Sleep(50 * time.Millisecond)
			calls := mock.addCalls()
			assert.Subsetf(t, test.expectAddCalls, calls, "unexpected calls to workqueue.Add: got %v, want subset of %v", calls, test.expectAddCalls)
		})
	}
}

func newTestListenerSet(namespace, name string, refs ...gwapi.SecretObjectReference) *gwapi.ListenerSet {
	return &gwapi.ListenerSet{
		Namespace: namespace,
		Name:      name,
		Spec: gwapi.ListenerSetSpec{
			Listeners: []gwapi.ListenerEntry{{
				Name:     "https",
				Port:     443,
				Protocol: gwapi.HTTPSProtocolType,
				TLS: &gwapi.ListenerTLSConfig{
					Mode:            ptr.To(gwapi.TLSModeTerminate),
					CertificateRefs: refs,
				},
			}},
		},
	}
}

func newTestCert(namespace, name, secretName string, owner *metav1.OwnerReference) *cmapi.Certificate {
	crt := &cmapi.Certificate{
		Namespace: namespace,
		Name:      name,
		Spec:      cmapi.CertificateSpec{SecretName: secretName},
	}
	if owner != nil {
		crt.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return crt
}

func Test_controller_Register_CertificateEvents(t *testing.T) {
	ingressRef := func(ns, name string) *metav1.OwnerReference {
		return metav1.NewControllerRef(&networkingv1.Ingress{Namespace: ns, Name: name}, networkingv1.SchemeGroupVersion.WithKind("Ingress"))
	}
	lsRef := func(ns, name string) *metav1.OwnerReference {
		return metav1.NewControllerRef(&gwapi.ListenerSet{Namespace: ns, Name: name}, listnerSetGVK)
	}
	secretRef := func(name string) gwapi.SecretObjectReference {
		return gwapi.SecretObjectReference{Group: ptr.To(gwapi.Group("")), Kind: ptr.To(gwapi.Kind("Secret")), Name: gwapi.ObjectName(name)}
	}
	deleteCert := func(ns, name string, waitRemoved bool) func(*testing.T, cmclient.Interface, cmlisters.CertificateLister) {
		return func(t *testing.T, cm cmclient.Interface, lister cmlisters.CertificateLister) {
			require.NoError(t, cm.CertmanagerV1().Certificates(ns).Delete(t.Context(), name, metav1.DeleteOptions{}))
			if waitRemoved {
				require.Eventually(t, func() bool {
					_, err := lister.Certificates(ns).Get(name)
					return k8sErrors.IsNotFound(err)
				}, wait.ForeverTestTimeout, 10*time.Millisecond)
			}
		}
	}
	createAndUpdateCert := func(crt *cmapi.Certificate) func(*testing.T, cmclient.Interface, cmlisters.CertificateLister) {
		return func(t *testing.T, cm cmclient.Interface, lister cmlisters.CertificateLister) {
			_, err := cm.CertmanagerV1().Certificates(crt.Namespace).Create(t.Context(), crt, metav1.CreateOptions{})
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				_, err := lister.Certificates(crt.Namespace).Get(crt.Name)
				return err == nil
			}, wait.ForeverTestTimeout, 10*time.Millisecond)
			updated := crt.DeepCopy()
			updated.Labels = map[string]string{"updated": "true"}
			_, err = cm.CertmanagerV1().Certificates(crt.Namespace).Update(t.Context(), updated, metav1.UpdateOptions{})
			require.NoError(t, err)
			require.Eventually(t, func() bool {
				got, err := lister.Certificates(crt.Namespace).Get(crt.Name)
				return err == nil && got.Labels["updated"] == "true"
			}, wait.ForeverTestTimeout, 10*time.Millisecond)
		}
	}

	ls1 := newTestListenerSet("namespace-1", "ls-1", secretRef("cert-1"))
	ls2 := newTestListenerSet("namespace-1", "ls-2", secretRef("cert-1"))
	wantLS1 := []types.NamespacedName{{Namespace: "namespace-1", Name: "ls-1"}}

	tests := []struct {
		name              string
		existingCert      *cmapi.Certificate
		listenerSets      []*gwapi.ListenerSet
		expectInitialAdds int
		action            func(*testing.T, cmclient.Interface, cmlisters.CertificateLister)
		expectAddCalls    []types.NamespacedName
	}{
		{
			name:              "deleting an Ingress-owned Certificate re-queues ListenerSet referencing its secret",
			existingCert:      newTestCert("namespace-1", "cert-1", "cert-1", ingressRef("namespace-1", "ingress-1")),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            deleteCert("namespace-1", "cert-1", false),
			expectAddCalls:    wantLS1,
		},
		{
			name:              "deleting an unowned Certificate re-queues ListenerSet referencing its secret",
			existingCert:      newTestCert("namespace-1", "cert-1", "cert-1", nil),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            deleteCert("namespace-1", "cert-1", false),
			expectAddCalls:    wantLS1,
		},
		{
			name:              "deleting a blocking Certificate with different spec.secretName still re-queues ListenerSet",
			existingCert:      newTestCert("namespace-1", "cert-1", "different-secret", nil),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            deleteCert("namespace-1", "cert-1", false),
			expectAddCalls:    wantLS1,
		},
		{
			name:              "deleting a ListenerSet-owned Certificate re-queues the owner once without duplicating",
			existingCert:      newTestCert("namespace-1", "cert-1", "cert-1", lsRef("namespace-1", "ls-1")),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 2,
			action:            deleteCert("namespace-1", "cert-1", false),
			expectAddCalls:    wantLS1,
		},
		{
			name:              "deleting a ListenerSet-owned Certificate also re-queues another ListenerSet referencing the same secret",
			existingCert:      newTestCert("namespace-1", "cert-1", "cert-1", lsRef("namespace-1", "ls-1")),
			listenerSets:      []*gwapi.ListenerSet{ls1, ls2},
			expectInitialAdds: 3,
			action:            deleteCert("namespace-1", "cert-1", false),
			expectAddCalls:    []types.NamespacedName{{Namespace: "namespace-1", Name: "ls-1"}, {Namespace: "namespace-1", Name: "ls-2"}},
		},
		{
			name:              "adding and updating an Ingress-owned Certificate does not re-queue ListenerSet",
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            createAndUpdateCert(newTestCert("namespace-1", "cert-1", "cert-1", ingressRef("namespace-1", "ingress-1"))),
		},
		{
			name:              "adding and updating an unowned Certificate does not re-queue ListenerSet",
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            createAndUpdateCert(newTestCert("namespace-1", "cert-1", "cert-1", nil)),
		},
		{
			name:              "deleting an unrelated Certificate in the same namespace does not re-queue ListenerSet",
			existingCert:      newTestCert("namespace-1", "other-cert", "other-cert", ingressRef("namespace-1", "ingress-1")),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            deleteCert("namespace-1", "other-cert", true),
		},
		{
			name:              "deleting a Certificate with the same name in another namespace does not re-queue ListenerSet",
			existingCert:      newTestCert("namespace-2", "cert-1", "cert-1", ingressRef("namespace-2", "ingress-1")),
			listenerSets:      []*gwapi.ListenerSet{ls1},
			expectInitialAdds: 1,
			action:            deleteCert("namespace-2", "cert-1", true),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var objs []runtime.Object
			if test.existingCert != nil {
				objs = append(objs, test.existingCert)
			}
			b := &testpkg.Builder{T: t, CertManagerObjects: objs}
			b.Init()

			mock := &mockWorkqueue{t: t}
			_, _, err := (&controller{queue: mock}).Register(b.Context)
			require.NoError(t, err)

			b.Start()
			defer b.Stop()

			lsl := b.Context.GWShared.Gateway().V1().ListenerSets().Lister()
			certLister := b.Context.SharedInformerFactory.Certmanager().V1().Certificates().Lister()
			for _, ls := range test.listenerSets {
				_, err := b.GWClient.GatewayV1().ListenerSets(ls.Namespace).Create(t.Context(), ls, metav1.CreateOptions{})
				require.NoError(t, err)
			}

			require.Eventually(t, func() bool {
				for _, ls := range test.listenerSets {
					if _, err := lsl.ListenerSets(ls.Namespace).Get(ls.Name); err != nil {
						return false
					}
				}
				if test.existingCert != nil {
					if _, err := certLister.Certificates(test.existingCert.Namespace).Get(test.existingCert.Name); err != nil {
						return false
					}
				}
				return len(mock.addCalls()) >= test.expectInitialAdds
			}, wait.ForeverTestTimeout, 10*time.Millisecond)
			time.Sleep(50 * time.Millisecond)
			require.Len(t, mock.addCalls(), test.expectInitialAdds)

			mock.reset()
			test.action(t, b.CMClient, certLister)

			if len(test.expectAddCalls) > 0 {
				require.Eventually(t, func() bool {
					return len(mock.addCalls()) >= len(test.expectAddCalls)
				}, wait.ForeverTestTimeout, 10*time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			assert.ElementsMatch(t, test.expectAddCalls, mock.addCalls())
		})
	}
}

func Test_indexListenerSetBySecretName(t *testing.T) {
	multiListener := newTestListenerSet("ns-1", "ls-1",
		gwapi.SecretObjectReference{Group: ptr.To(gwapi.Group("core")), Kind: ptr.To(gwapi.Kind("Secret")), Namespace: ptr.To(gwapi.Namespace("ns-1")), Name: "secret-1"},
		gwapi.SecretObjectReference{Group: ptr.To(gwapi.Group("")), Kind: ptr.To(gwapi.Kind("")), Name: "secret-1"},
	)
	multiListener.Spec.Listeners = append(multiListener.Spec.Listeners, gwapi.ListenerEntry{
		Name: "https-2",
		TLS:  &gwapi.ListenerTLSConfig{Mode: ptr.To(gwapi.TLSModeTerminate), CertificateRefs: []gwapi.SecretObjectReference{{Name: "secret-2"}}},
	})

	mixedInvalid := newTestListenerSet("ns-1", "ls-1",
		gwapi.SecretObjectReference{Name: ""},
		gwapi.SecretObjectReference{Group: ptr.To(gwapi.Group("other.example.io")), Name: "wrong-group"},
		gwapi.SecretObjectReference{Kind: ptr.To(gwapi.Kind("ConfigMap")), Name: "wrong-kind"},
		gwapi.SecretObjectReference{Namespace: ptr.To(gwapi.Namespace("other-ns")), Name: "cross-ns"},
		gwapi.SecretObjectReference{Name: "valid-secret"},
	)
	mixedInvalid.Spec.Listeners = append(mixedInvalid.Spec.Listeners, gwapi.ListenerEntry{
		Name: "passthrough",
		TLS:  &gwapi.ListenerTLSConfig{Mode: ptr.To(gwapi.TLSModePassthrough), CertificateRefs: []gwapi.SecretObjectReference{{Name: "passthrough-secret"}}},
	})

	tests := []struct {
		name     string
		obj      any
		wantKeys []string
	}{
		{name: "non-ListenerSet returns nil", obj: &gwapi.Gateway{Namespace: "ns-1", Name: "gw-1"}},
		{name: "nil ListenerSet returns nil", obj: (*gwapi.ListenerSet)(nil)},
		{name: "listener without TLS returns nil", obj: &gwapi.ListenerSet{Namespace: "ns-1", Name: "ls-1", Spec: gwapi.ListenerSetSpec{Listeners: []gwapi.ListenerEntry{{Name: "http", Port: 80, Protocol: gwapi.HTTPProtocolType}}}}},
		{name: "nil group, kind, and namespace defaults are indexed", obj: newTestListenerSet("ns-1", "ls-1", gwapi.SecretObjectReference{Name: "secret-1"}), wantKeys: []string{"ns-1/secret-1"}},
		{name: "explicit core/Secret/same-ns are indexed and deduplicated", obj: multiListener, wantKeys: []string{"ns-1/secret-1", "ns-1/secret-2"}},
		{name: "passthrough, non-Secret, cross-namespace, and empty names are skipped", obj: mixedInvalid, wantKeys: []string{"ns-1/valid-secret"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := indexListenerSetBySecretName(test.obj)
			require.NoError(t, err)
			assert.Equal(t, test.wantKeys, got)
		})
	}
}

func Test_listenerSetCertificateDeleteHandler(t *testing.T) {
	ls1 := newTestListenerSet("namespace-1", "ls-1", gwapi.SecretObjectReference{Name: "cert-1"})
	idx := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{indexBySecretName: indexListenerSetBySecretName})
	require.NoError(t, idx.Add(ls1))

	ingressRef := metav1.NewControllerRef(&networkingv1.Ingress{Namespace: "namespace-1", Name: "ingress-1"}, networkingv1.SchemeGroupVersion.WithKind("Ingress"))
	lsRef := metav1.NewControllerRef(&gwapi.ListenerSet{Namespace: "namespace-1", Name: "ls-1"}, listnerSetGVK)
	wantLS1 := []types.NamespacedName{{Namespace: "namespace-1", Name: "ls-1"}}

	tests := []struct {
		name           string
		obj            any
		expectAddCalls []types.NamespacedName
	}{
		{name: "tombstone wrapping Ingress-owned Certificate", obj: cache.DeletedFinalStateUnknown{Key: "namespace-1/cert-1", Obj: newTestCert("namespace-1", "cert-1", "", ingressRef)}, expectAddCalls: wantLS1},
		{name: "tombstone wrapping unowned Certificate", obj: cache.DeletedFinalStateUnknown{Key: "namespace-1/cert-1", Obj: newTestCert("namespace-1", "cert-1", "", nil)}, expectAddCalls: wantLS1},
		{name: "tombstone wrapping ListenerSet-owned Certificate once", obj: cache.DeletedFinalStateUnknown{Key: "namespace-1/cert-1", Obj: newTestCert("namespace-1", "cert-1", "", lsRef)}, expectAddCalls: wantLS1},
		{name: "tombstone with non-Certificate payload ignored", obj: cache.DeletedFinalStateUnknown{Key: "namespace-1/cert-1", Obj: "not-a-certificate"}},
		{name: "typed nil Certificate ignored", obj: (*cmapi.Certificate)(nil)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			mock := &mockWorkqueue{t: t}
			listenerSetCertificateDeleteHandler(mock, idx)(test.obj)
			assert.Equal(t, test.expectAddCalls, mock.addCalls())
		})
	}
}

func Test_inheritAnnotations(t *testing.T) {
	var o []runtime.Object

	// Build the controller test harness (same style as gateway controller tests).
	b := &testpkg.Builder{T: t, CertManagerObjects: o}
	b.Init()

	// We don't care about HasSynced correctness; if events enqueue keys, handlers were wired.
	mock := &mockWorkqueue{t: t}
	_, _, err := (&controller{queue: mock}).Register(b.Context)
	require.NoError(t, err)

	b.Start()
	defer b.Stop()

	gw, err := b.GWClient.GatewayV1().Gateways("namespace-1").Create(t.Context(),
		&gwapi.Gateway{
			Namespace: "namespace-1",
			Name:      "gw-1",
			Annotations: map[string]string{
				"cert-manager.io/issuer":       "test-issuer",
				"cert-manager.io/issuer-kind":  "ClusterIssuer",
				"cert-manager.io/issuer-group": "cert-manager.io",
			},
			Spec: gwapi.GatewaySpec{
				AllowedListeners: &gwapi.AllowedListeners{
					Namespaces: &gwapi.ListenerNamespaces{
						From: func() *gwapi.FromNamespaces {
							s := gwapi.NamespacesFromSame
							return &s
						}(),
					},
				},
			},
		},
		metav1.CreateOptions{},
	)
	require.NoError(t, err)

	gwNS := gwapi.Namespace("namespace-1")
	// Create ListenerSet referencing that Gateway.
	ls, err := b.GWClient.GatewayV1().ListenerSets("namespace-1").Create(t.Context(),
		&gwapi.ListenerSet{
			Namespace: "namespace-1",
			Name:      "ls-4",
			Annotations: map[string]string{
				"cert-manager.io/issuer":       "test-issuer-1",
				"cert-manager.io/issuer-group": "cert-manager.io",
			},
			Spec: gwapi.ListenerSetSpec{
				ParentRef: gwapi.ParentGatewayReference{
					Name: "gw-1",
					Kind: func() *gwapi.Kind {
						g := gwapi.Kind("Gateway")
						return &g
					}(),
					Namespace: &gwNS,
				},
			},
		},
		metav1.CreateOptions{},
	)
	require.NoError(t, err)

	// Shared informer async: allow time for handlers to enqueue.
	time.Sleep(50 * time.Millisecond)
	inheritAnnotations(ls, gw)

	require.Equal(t, "test-issuer-1", ls.GetAnnotations()["cert-manager.io/issuer"])
	require.Equal(t, "ClusterIssuer", ls.GetAnnotations()["cert-manager.io/issuer-kind"])
}

func Test_inheritAnnotations_privateKey(t *testing.T) {
	tests := map[string]struct {
		gwAnn, lsAnn, want map[string]string
	}{
		"inherits algorithm and size from Gateway": {
			gwAnn: map[string]string{"cert-manager.io/private-key-algorithm": "ECDSA", "cert-manager.io/private-key-size": "256"},
			lsAnn: map[string]string{},
			want:  map[string]string{"cert-manager.io/private-key-algorithm": "ECDSA", "cert-manager.io/private-key-size": "256"},
		},
		"inherits algorithm only when Gateway sets only algorithm": {
			gwAnn: map[string]string{"cert-manager.io/private-key-algorithm": "Ed25519"},
			lsAnn: nil,
			want:  map[string]string{"cert-manager.io/private-key-algorithm": "Ed25519"},
		},
		"ListenerSet algorithm wins and Gateway size is not mixed in": {
			gwAnn: map[string]string{"cert-manager.io/private-key-algorithm": "RSA", "cert-manager.io/private-key-size": "4096"},
			lsAnn: map[string]string{"cert-manager.io/private-key-algorithm": "ECDSA"},
			want:  map[string]string{"cert-manager.io/private-key-algorithm": "ECDSA"},
		},
		"ListenerSet size wins and Gateway algorithm is not mixed in": {
			gwAnn: map[string]string{"cert-manager.io/private-key-algorithm": "ECDSA", "cert-manager.io/private-key-size": "384"},
			lsAnn: map[string]string{"cert-manager.io/private-key-size": "3072"},
			want:  map[string]string{"cert-manager.io/private-key-size": "3072"},
		},
		"no private key annotations on Gateway": {
			gwAnn: map[string]string{"cert-manager.io/cluster-issuer": "ci"},
			lsAnn: map[string]string{"cert-manager.io/cluster-issuer": "ls-ci"},
			want:  map[string]string{"cert-manager.io/cluster-issuer": "ls-ci"},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			gw := &gwapi.Gateway{Annotations: test.gwAnn}
			ls := &gwapi.ListenerSet{Annotations: test.lsAnn}

			inheritAnnotations(ls, gw)

			assert.Equal(t, test.want, ls.GetAnnotations())
		})
	}
}

// A Certificate created from inherited private key annotations must not be
// updated again by a second sync with the same annotations.
func Test_inheritAnnotations_privateKeyStableSync(t *testing.T) {
	gw := &gwapi.Gateway{
		Namespace: "namespace-1",
		Name:      "gw-1",
		Annotations: map[string]string{
			"cert-manager.io/private-key-algorithm": "ECDSA",
			"cert-manager.io/private-key-size":      "256",
		},
	}
	newListenerSet := func() *gwapi.ListenerSet {
		hostname := gwapi.Hostname("example.com")
		return &gwapi.ListenerSet{
			Namespace:   "namespace-1",
			Name:        "ls-1",
			UID:         types.UID("ls-1"),
			Annotations: map[string]string{"cert-manager.io/cluster-issuer": "issuer-name"},
			Spec: gwapi.ListenerSetSpec{
				ParentRef: gwapi.ParentGatewayReference{Name: "gw-1"},
				Listeners: []gwapi.ListenerEntry{{
					Name:     "https",
					Hostname: &hostname,
					Port:     443,
					Protocol: gwapi.HTTPSProtocolType,
					TLS: &gwapi.ListenerTLSConfig{
						Mode:            new(gwapi.TLSModeTerminate),
						CertificateRefs: []gwapi.SecretObjectReference{{Group: new(gwapi.Group("core")), Kind: new(gwapi.Kind("Secret")), Name: "example-com-tls"}},
					},
				}},
			},
		}
	}
	runSync := func(t *testing.T, existing []runtime.Object) *testpkg.Builder {
		b := &testpkg.Builder{T: t, CertManagerObjects: existing}
		b.Init()
		syncFn := shimhelper.SyncFnFor(b.Recorder, logr.Discard(), b.CMClient,
			b.SharedInformerFactory.Certmanager().V1().Certificates().Lister(),
			controllerpkg.IngressShimOptions{}, testpkg.FieldManager)
		b.Start()
		t.Cleanup(b.Stop)

		ls := newListenerSet()
		inheritAnnotations(ls, gw)
		require.NoError(t, syncFn(t.Context(), ls))
		return b
	}

	// First sync creates the Certificate with the inherited private key.
	b := runSync(t, nil)
	var created *cmapi.Certificate
	for _, a := range b.FakeCMClient().Actions() {
		if a.GetVerb() == "create" {
			created = a.(coretesting.CreateAction).GetObject().(*cmapi.Certificate)
		}
	}
	require.NotNil(t, created)
	require.NotNil(t, created.Spec.PrivateKey)
	assert.Equal(t, cmapi.ECDSAKeyAlgorithm, created.Spec.PrivateKey.Algorithm)
	assert.Equal(t, 256, created.Spec.PrivateKey.Size)

	// Second sync with unchanged annotations must not create or update it.
	b = runSync(t, []runtime.Object{created})
	require.NoError(t, b.AllActionsExecuted())
}

type mockWorkqueue struct {
	t          *testing.T
	mu         sync.Mutex
	callsToAdd []types.NamespacedName
}

var _ workqueue.TypedInterface[types.NamespacedName] = &mockWorkqueue{}

func (m *mockWorkqueue) Add(arg0 types.NamespacedName) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callsToAdd = append(m.callsToAdd, arg0)
}

// addCalls returns a snapshot of the Add calls received so far. The informers
// call Add from their own goroutines, so the mutex is required.
func (m *mockWorkqueue) addCalls() []types.NamespacedName {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.callsToAdd)
}

func (m *mockWorkqueue) reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callsToAdd = nil
}

func (m *mockWorkqueue) AddAfter(arg0 types.NamespacedName, arg1 time.Duration) {
	m.t.Error("workqueue.AddAfter was called but was not expected to be called")
}

func (m *mockWorkqueue) AddRateLimited(arg0 types.NamespacedName) {
	m.t.Error("workqueue.AddRateLimited was called but was not expected to be called")
}

func (m *mockWorkqueue) Done(arg0 types.NamespacedName) {
	m.t.Error("workqueue.Done was called but was not expected to be called")
}

func (m *mockWorkqueue) Forget(arg0 types.NamespacedName) {
	m.t.Error("workqueue.Forget was called but was not expected to be called")
}

func (m *mockWorkqueue) Get() (types.NamespacedName, bool) {
	m.t.Error("workqueue.Get was called but was not expected to be called")
	return types.NamespacedName{}, false
}

func (m *mockWorkqueue) Len() int {
	m.t.Error("workqueue.Len was called but was not expected to be called")
	return 0
}

func (m *mockWorkqueue) NumRequeues(arg0 types.NamespacedName) int {
	m.t.Error("workqueue.NumRequeues was called but was not expected to be called")
	return 0
}

func (m *mockWorkqueue) ShutDown() {
	m.t.Error("workqueue.ShutDown was called but was not expected to be called")
}

func (m *mockWorkqueue) ShutDownWithDrain() {
	m.t.Error("workqueue.ShutDownWithDrain was called but was not expected to be called")
}

func (m *mockWorkqueue) ShuttingDown() bool {
	m.t.Error("workqueue.ShuttingDown was called but was not expected to be called")
	return false
}
