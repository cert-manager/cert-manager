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

package informers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certificatesv1 "k8s.io/api/certificates/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	"k8s.io/client-go/tools/cache"

	"github.com/cert-manager/cert-manager/internal/controller/controllerclass"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

// Test that the CertificateSigningRequest informer of both KubeInformerFactory
// implementations only lists the CertificateSigningRequests of the controller
// class.
func TestCertificateSigningRequests_ControllerClass(t *testing.T) {
	csrs := []runtime.Object{
		&certificatesv1.CertificateSigningRequest{Name: "no-class"},
		&certificatesv1.CertificateSigningRequest{Name: "tenant-a", Labels: map[string]string{cmapi.ControllerClassLabelKey: "tenant-a"}},
		&certificatesv1.CertificateSigningRequest{Name: "tenant-b", Labels: map[string]string{cmapi.ControllerClassLabelKey: "tenant-b"}},
	}

	factories := map[string]func(class string) KubeInformerFactory{
		"base": func(class string) KubeInformerFactory {
			return NewBaseKubeInformerFactory(fake.NewClientset(csrs...), 0, "", controllerclass.TweakListOptions(class))
		},
		"filtered secrets": func(class string) KubeInformerFactory {
			metadataClient := metadatafake.NewSimpleMetadataClient(metadatafake.NewTestScheme())
			return NewFilteredSecretsKubeInformerFactory(t.Context(), fake.NewClientset(csrs...), metadataClient, 0, "", controllerclass.TweakListOptions(class))
		},
	}

	classes := map[string][]string{
		"":         {"no-class"},
		"tenant-a": {"tenant-a"},
		"tenant-b": {"tenant-b"},
	}

	for factoryName, newFactory := range factories {
		for class, want := range classes {
			t.Run(factoryName+"/"+class, func(t *testing.T) {
				f := newFactory(class)
				informer := f.CertificateSigningRequests()
				// Make sure the informer is registered before starting the factory.
				informer.Informer()

				// Shutdown waits for the informers to stop, so the stop
				// channel must be closed before Shutdown is called.
				ctx, cancel := context.WithCancel(t.Context())
				defer f.Shutdown()
				defer cancel()
				f.Start(ctx.Done())
				require.True(t, cache.WaitForCacheSync(ctx.Done(), informer.Informer().HasSynced))

				got, err := informer.Lister().List(labels.Everything())
				require.NoError(t, err)

				var names []string
				for _, csr := range got {
					names = append(names, csr.Name)
				}
				assert.ElementsMatch(t, want, names)
			})
		}
	}
}
