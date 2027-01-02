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

package rfc2136

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	whapi "github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
)

func TestBuildDNSProviderSecretRefs(t *testing.T) {
	indexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "tsig", Namespace: "issuer"}, Data: map[string][]byte{
		"key-name": []byte("original"), "algorithm": []byte("hmacsha256"), "secret": []byte("first"),
	}}
	require.NoError(t, indexer.Add(secret))
	other := secret.DeepCopy()
	other.Namespace = "other"
	other.Data["key-name"] = []byte("wrong")
	require.NoError(t, indexer.Add(other))
	solver := New(WithSecretsLister(corelisters.NewSecretLister(indexer)))
	ch := &whapi.ChallengeRequest{ResourceNamespace: "issuer", Config: &apiextensionsv1.JSON{Raw: []byte(`{
 "nameserver":"127.0.0.1",
 "tsigSecretSecretRef":{"name":"tsig","key":"secret"},
 "tsigKeyNameSecretRef":{"name":"tsig","key":"key-name"},
 "tsigAlgorithmSecretRef":{"name":"tsig","key":"algorithm"}
 }`)}}
	check := func(name, algorithm, value string) {
		t.Helper()
		p, err := solver.buildDNSProvider(ch)
		require.NoError(t, err)
		require.Equal(t, name, p.tsigKeyName)
		require.Equal(t, algorithm, p.tsigAlgorithm)
		require.Equal(t, value, p.tsigSecret)
	}
	check("original", dns.HmacSHA256, "first")
	rotated := secret.DeepCopy()
	rotated.Data = map[string][]byte{"key-name": []byte("rotated"), "algorithm": []byte("HmAcShA512"), "secret": []byte("second")}
	require.NoError(t, indexer.Update(rotated))
	check("rotated", dns.HmacSHA512, "second")
	for _, key := range []string{"key-name", "algorithm", "secret"} {
		for _, failure := range []string{"missing", "empty"} {
			t.Run(key+"/"+failure, func(t *testing.T) {
				broken := rotated.DeepCopy()
				if failure == "missing" {
					delete(broken.Data, key)
				} else {
					broken.Data[key] = nil
				}
				require.NoError(t, indexer.Update(broken))
				p, err := solver.buildDNSProvider(ch)
				require.ErrorContains(t, err, key)
				require.Nil(t, p)
			})
		}
	}
	broken := rotated.DeepCopy()
	broken.Data["algorithm"] = []byte("unknown")
	require.NoError(t, indexer.Update(broken))
	_, err := solver.buildDNSProvider(ch)
	require.ErrorContains(t, err, "not supported")
}
