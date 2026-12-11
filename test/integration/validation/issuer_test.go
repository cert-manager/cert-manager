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

package validation

import (
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/cert-manager/cert-manager/integration-tests/framework"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
)

var issuerGVK = schema.GroupVersionKind{
	Group:   "cert-manager.io",
	Version: "v1",
	Kind:    "Issuer",
}

// Regression tests to check Issuer configurations which are expected to pass
// the OpenAPI and webhook validation but which have been accidentally forbidden
// in the past by inconsistent use of validation annotations in the Go types or
// by incorrect logic in the validating webhook functions.
func TestValidationIssuer(t *testing.T) {
	yamlFile := "files/issuers.valid.yaml"
	yamlBytes, err := os.Open(yamlFile)
	require.NoError(t, err)

	config, stopFn := framework.RunControlPlane(t)
	t.Cleanup(stopFn)

	framework.WaitForOpenAPIResourcesToBeLoaded(t, t.Context(), config, issuerGVK)

	cl, err := client.New(config, client.Options{Scheme: api.Scheme})
	require.NoError(t, err)

	dec := yaml.NewYAMLOrJSONDecoder(yamlBytes, 4096)
	documentIndex := 0
	for {
		obj := &unstructured.Unstructured{}
		err := dec.Decode(obj)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		name := fmt.Sprintf("%s:%d:%s/%s", yamlFile, documentIndex, obj.GetNamespace(), obj.GetName())
		t.Run(name, func(t *testing.T) {
			err = cl.Create(t.Context(), obj)
			assert.NoError(t, err)
		})
		documentIndex++
	}
}

// warningRecorder records the warnings that the API server returns.
type warningRecorder struct {
	warnings []string
}

func (r *warningRecorder) HandleWarningHeader(_ int, _ string, text string) {
	r.warnings = append(r.warnings, text)
}

// The webhook warns about a weak RFC2136 TSIG algorithm when an Issuer is
// created and when its spec is updated, but not when only its status or
// metadata is updated.
func TestIssuerWeakTSIGAlgorithmWarnings(t *testing.T) {
	config, stopFn := framework.RunControlPlane(t)
	t.Cleanup(stopFn)

	framework.WaitForOpenAPIResourcesToBeLoaded(t, t.Context(), config, issuerGVK)

	recorder := &warningRecorder{}
	config = rest.CopyConfig(config)
	config.WarningHandler = recorder
	cl, err := client.New(config, client.Options{Scheme: api.Scheme})
	require.NoError(t, err)

	// takeWarnings returns the warnings recorded since the last call.
	takeWarnings := func() []string {
		warnings := recorder.warnings
		recorder.warnings = nil
		return warnings
	}
	weakWarning := []string{`ACME issuer solver field "spec.acme.solvers[0].dns01.rfc2136.tsigAlgorithm" uses the weak TSIG algorithm "HMACMD5". RFC 8945 says HMAC-MD5 must not be used and HMAC-SHA1 is not recommended. Use HMACSHA256 or HMACSHA512.`}

	iss := &cmapi.Issuer{
		ObjectMeta: metav1.ObjectMeta{Name: "weak-tsig", Namespace: "default"},
		Spec: cmapi.IssuerSpec{
			IssuerConfig: cmapi.IssuerConfig{
				ACME: &cmacme.ACMEIssuer{
					Server:     "https://acme.example.com",
					PrivateKey: cmmeta.SecretKeySelector{LocalObjectReference: cmmeta.LocalObjectReference{Name: "testing-acme-private-key"}},
					Solvers: []cmacme.ACMEChallengeSolver{{
						DNS01: &cmacme.ACMEChallengeSolverDNS01{
							RFC2136: &cmacme.ACMEIssuerDNS01ProviderRFC2136{
								Nameserver:    "127.0.0.1:53",
								TSIGAlgorithm: "HMACMD5",
							},
						},
					}},
				},
			},
		},
	}

	require.NoError(t, cl.Create(t.Context(), iss))
	assert.Equal(t, weakWarning, takeWarnings(), "create")

	iss.Spec.ACME.Email = "user@example.com"
	require.NoError(t, cl.Update(t.Context(), iss))
	assert.Equal(t, weakWarning, takeWarnings(), "update of another spec field")

	iss.Status.Conditions = []cmapi.IssuerCondition{{Type: cmapi.IssuerConditionReady, Status: cmmeta.ConditionFalse}}
	require.NoError(t, cl.Status().Update(t.Context(), iss))
	assert.Empty(t, takeWarnings(), "update of the status")

	iss.Labels = map[string]string{"example.com/label": "value"}
	require.NoError(t, cl.Update(t.Context(), iss))
	assert.Empty(t, takeWarnings(), "update of the metadata")
}
