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

package http

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	coretesting "k8s.io/client-go/testing"

	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	"github.com/cert-manager/cert-manager/pkg/controller"
	testpkg "github.com/cert-manager/cert-manager/pkg/controller/test"
)

func TestFilterACMEIdentityLabels(t *testing.T) {
	tests := map[string]struct {
		input    map[string]string
		expected map[string]string
	}{
		"should filter out all ACME identity labels": {
			input: map[string]string{
				cmacme.DomainLabelKey:               "hash",
				cmacme.TokenLabelKey:                "hash",
				cmacme.SolverIdentificationLabelKey: "true",
			},
			expected: map[string]string{},
		},
		"should preserve non-ACME labels": {
			input: map[string]string{
				"custom-label": "custom-value",
				"app":          "my-app",
			},
			expected: map[string]string{
				"custom-label": "custom-value",
				"app":          "my-app",
			},
		},
		"should filter ACME identity labels while preserving non-ACME labels": {
			input: map[string]string{
				cmacme.DomainLabelKey:               "hash",
				cmacme.TokenLabelKey:                "hash",
				cmacme.SolverIdentificationLabelKey: "true",
				"custom-label":                      "custom-value",
			},
			expected: map[string]string{
				"custom-label": "custom-value",
			},
		},
		"should handle nil input without panicking": {
			input:    nil,
			expected: nil,
		},
		"should handle empty map": {
			input:    map[string]string{},
			expected: map[string]string{},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := filterACMEIdentityLabels(tt.input)
			assert.Equal(t, tt.expected, got, "filterACMEIdentityLabels returned unexpected result")
		})
	}
}

func TestEnsurePod(t *testing.T) {
	type testT struct {
		builder     *testpkg.Builder
		chal        *cmacme.Challenge
		expectedErr bool
	}
	cpuRequest, err := resource.ParseQuantity("10m")
	assert.NoError(t, err)
	cpuLimit, err := resource.ParseQuantity("100m")
	assert.NoError(t, err)
	memoryRequest, err := resource.ParseQuantity("64Mi")
	assert.NoError(t, err)
	memoryLimit, err := resource.ParseQuantity("64Mi")
	assert.NoError(t, err)
	var (
		testNamespace = "foo"
		chal          = &cmacme.Challenge{
			Namespace: testNamespace,
			Spec: cmacme.ChallengeSpec{
				DNSName: "example.com",
				Token:   "token",
				Key:     "key",
				Solver: cmacme.ACMEChallengeSolver{
					HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
						Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
					},
				},
			},
		}
		pod = &corev1.Pod{
			GenerateName: "cm-acme-http-solver-",
			Namespace:    testNamespace,
			Labels:       podLabels(chal),
			Annotations: map[string]string{
				"sidecar.istio.io/inject":                        "false",
				"cluster-autoscaler.kubernetes.io/safe-to-evict": "true",
			},
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(chal, challengeGvk)},
			Spec: corev1.PodSpec{
				AutomountServiceAccountToken: new(false),
				EnableServiceLinks:           new(false),
				NodeSelector: map[string]string{
					"kubernetes.io/os": "linux",
				},
				RestartPolicy: corev1.RestartPolicyOnFailure,
				SecurityContext: &corev1.PodSecurityContext{
					RunAsNonRoot: new(true),
					SeccompProfile: &corev1.SeccompProfile{
						Type: corev1.SeccompProfileTypeRuntimeDefault,
					},
				},
				Containers: []corev1.Container{
					{
						Name:            "acmesolver",
						ImagePullPolicy: corev1.PullIfNotPresent,
						Args: []string{
							fmt.Sprintf("--listen-port=%d", acmeSolverListenPort),
							fmt.Sprintf("--domain=%s", chal.Spec.DNSName),
							fmt.Sprintf("--token=%s", chal.Spec.Token),
							fmt.Sprintf("--key=%s", chal.Spec.Key),
						},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    cpuRequest,
								corev1.ResourceMemory: memoryRequest,
							},
							Limits: corev1.ResourceList{
								corev1.ResourceCPU:    cpuLimit,
								corev1.ResourceMemory: memoryLimit,
							},
						},
						Ports: []corev1.ContainerPort{
							{
								Name:          "http",
								ContainerPort: acmeSolverListenPort,
							},
						},
						SecurityContext: &corev1.SecurityContext{
							ReadOnlyRootFilesystem:   new(true),
							AllowPrivilegeEscalation: new(false),
							Capabilities: &corev1.Capabilities{
								Drop: []corev1.Capability{"ALL"},
							},
						},
					},
				},
			},
		}
		podMeta = &metav1.PartialObjectMetadata{
			APIVersion: "v1",
			Kind:       "Pod",
			ObjectMeta: pod.ObjectMeta,
		}
		acmeOptions = controller.ACMEOptions{
			HTTP01SolverResourceRequestCPU:    cpuRequest,
			HTTP01SolverResourceRequestMemory: memoryRequest,
			HTTP01SolverResourceLimitsCPU:     cpuLimit,
			HTTP01SolverResourceLimitsMemory:  memoryLimit,
			ACMEHTTP01SolverRunAsNonRoot:      true,
		}
	)
	scPod := pod.DeepCopy()
	scPod.Spec.SecurityContext.RunAsUser = new(int64(1020))
	scPod.Spec.SecurityContext.RunAsNonRoot = nil
	scPod.Spec.ImagePullSecrets = []corev1.LocalObjectReference{}
	scPod.Spec.Tolerations = []corev1.Toleration{}

	ppACMEOptions := acmeOptions
	ppACMEOptions.ACMEHTTP01SolverProxyProtocol = true
	ppPod := pod.DeepCopy()
	ppPod.Spec.Containers[0].Args = []string{
		fmt.Sprintf("--listen-port=%d", acmeSolverListenPort),
		fmt.Sprintf("--domain=%s", chal.Spec.DNSName),
		fmt.Sprintf("--token=%s", chal.Spec.Token),
		fmt.Sprintf("--key=%s", chal.Spec.Key),
		"--proxy-protocol",
	}

	tests := map[string]testT{
		"should do nothing if pod already exists": {
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{podMeta},
				ExpectedActions:        []testpkg.Action{},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
			chal: chal,
		},
		"should create a new pod if one does not exist": {
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{},
				ExpectedActions:        []testpkg.Action{testpkg.NewAction(coretesting.NewCreateAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, pod))},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
			chal: chal,
		},
		"should have the correct default security context": {
			chal: &cmacme.Challenge{
				Namespace: testNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
						},
					},
				},
			},
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{},
				ExpectedActions:        []testpkg.Action{testpkg.NewAction(coretesting.NewCreateAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, pod))},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
		},
		"security context should be configurable": {
			chal: &cmacme.Challenge{
				Namespace: testNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										SecurityContext: &cmacme.ACMEChallengeSolverHTTP01IngressPodSecurityContext{
											RunAsUser: new(int64(1020)),
											SeccompProfile: &corev1.SeccompProfile{
												Type: corev1.SeccompProfileTypeRuntimeDefault,
											},
										},
									},
								},
							},
						},
					},
				},
			},
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{},
				ExpectedActions:        []testpkg.Action{testpkg.NewAction(coretesting.NewCreateAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, scPod))},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
		},
		"security context should be configurable using gateway-api": {
			chal: &cmacme.Challenge{
				Namespace: testNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										SecurityContext: &cmacme.ACMEChallengeSolverHTTP01IngressPodSecurityContext{
											RunAsUser: new(int64(1020)),
											SeccompProfile: &corev1.SeccompProfile{
												Type: corev1.SeccompProfileTypeRuntimeDefault,
											},
										},
									},
								},
							},
						},
					},
				},
			},
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{},
				ExpectedActions:        []testpkg.Action{testpkg.NewAction(coretesting.NewCreateAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, scPod))},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
		},
		"should clean up if multiple pods exist": {
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{podMeta, func(p metav1.PartialObjectMetadata) *metav1.PartialObjectMetadata { p.Name = "foobar"; return &p }(*podMeta)},
				KubeObjects:            []runtime.Object{pod, func(p corev1.Pod) *corev1.Pod { p.Name = "foobar"; return &p }(*pod)},
				ExpectedActions: []testpkg.Action{testpkg.NewAction(coretesting.NewDeleteAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, "foobar")),
					testpkg.NewAction(coretesting.NewDeleteAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, ""))},
				Context: &controller.Context{
					ACMEOptions: acmeOptions,
				},
			},
			chal:        chal,
			expectedErr: true,
		},
		"proxy protocol should be configurable": {
			chal: chal,
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{},
				ExpectedActions:        []testpkg.Action{testpkg.NewAction(coretesting.NewCreateAction(corev1.SchemeGroupVersion.WithResource("pods"), testNamespace, ppPod))},
				Context: &controller.Context{
					ACMEOptions: ppACMEOptions,
				},
			},
		},
	}
	for name, scenario := range tests {
		t.Run(name, func(t *testing.T) {
			scenario.builder.T = t
			scenario.builder.InitWithRESTConfig()
			s := &Solver{
				Context:   scenario.builder.Context,
				podLister: scenario.builder.HTTP01ResourceMetadataInformersFactory.ForResource(corev1.SchemeGroupVersion.WithResource("pods")).Lister(),
			}

			scenario.builder.Start()
			defer scenario.builder.Stop()
			err := s.ensurePod(t.Context(), scenario.chal)
			if err != nil != scenario.expectedErr {
				t.Fatalf("unexpected error: wants err: %t, got err %v", scenario.expectedErr, err)

			}
			scenario.builder.CheckAndFinish()
		})

	}
}

func TestBuildDefaultPodLoggingFormat(t *testing.T) {
	chal := &cmacme.Challenge{
		Namespace: "foo",
		Spec: cmacme.ChallengeSpec{
			DNSName: "example.com",
			Token:   "token",
			Key:     "key",
		},
	}
	baseArgs := []string{
		fmt.Sprintf("--listen-port=%d", acmeSolverListenPort),
		"--domain=example.com",
		"--token=token",
		"--key=key",
	}
	tests := map[string]struct {
		loggingFormat string
		expectedArgs  []string
	}{
		"no logging flag is passed when the format is not set": {
			expectedArgs: baseArgs,
		},
		"no logging flag is passed for the default text format": {
			loggingFormat: "text",
			expectedArgs:  baseArgs,
		},
		"the controller's logging format is passed when it is not the default": {
			loggingFormat: "json",
			expectedArgs:  append(append([]string{}, baseArgs...), "--logging-format=json"),
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			s := &Solver{Context: &controller.Context{}}
			s.Context.ACMEOptions = controller.ACMEOptions{HTTP01SolverLoggingFormat: test.loggingFormat}
			pod := s.buildDefaultPod(chal)
			assert.Equal(t, test.expectedArgs, pod.Spec.Containers[0].Args)
		})
	}
}

func TestGetPodsForChallenge(t *testing.T) {
	type testT struct {
		builder        *testpkg.Builder
		chal           *cmacme.Challenge
		wantedPodMetas []*metav1.PartialObjectMetadata
		wantsErr       bool
	}
	var (
		testNamespace = "foo"
		chal          = &cmacme.Challenge{
			Namespace: testNamespace,
			Spec: cmacme.ChallengeSpec{
				DNSName: "example.com",
				Token:   "token",
				Key:     "key",
				Solver: cmacme.ACMEChallengeSolver{
					HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
						Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
					},
				},
			},
		}
		pod = &corev1.Pod{
			GenerateName:    "cm-acme-http-solver-",
			Namespace:       testNamespace,
			Labels:          podLabels(chal),
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(chal, challengeGvk)},
		}
		podMeta = &metav1.PartialObjectMetadata{
			APIVersion: "v1",
			Kind:       "Pod",
			ObjectMeta: pod.ObjectMeta,
		}
		podMeta2 = &metav1.PartialObjectMetadata{
			APIVersion: "v1",
			Kind:       "Pod",
			ObjectMeta: *pod.ObjectMeta.DeepCopy(),
		}
		podMetaWithExtraLabels = &metav1.PartialObjectMetadata{
			APIVersion: "v1",
			Kind:       "Pod",
			ObjectMeta: *pod.ObjectMeta.DeepCopy(),
		}
	)
	podMeta2.Labels[cmacme.DomainLabelKey] = "foo"
	podMetaWithExtraLabels.Labels["custom-extra"] = "value"
	tests := map[string]testT{
		"should return one pod that matches": {
			chal: chal,
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{podMeta},
			},
			wantedPodMetas: []*metav1.PartialObjectMetadata{podMeta},
		},
		"should not return a pod for the same certificate but different domain": {
			chal: chal,
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{&metav1.PartialObjectMetadata{}},
			},
		},
		"should not be affected by extra labels on solver": {
			chal: chal,
			builder: &testpkg.Builder{
				PartialMetadataObjects: []runtime.Object{podMetaWithExtraLabels},
			},
			wantedPodMetas: []*metav1.PartialObjectMetadata{podMetaWithExtraLabels},
		},
	}
	for name, scenario := range tests {
		t.Run(name, func(t *testing.T) {
			scenario.builder.T = t
			scenario.builder.InitWithRESTConfig()
			s := &Solver{
				Context:   scenario.builder.Context,
				podLister: scenario.builder.HTTP01ResourceMetadataInformersFactory.ForResource(corev1.SchemeGroupVersion.WithResource("pods")).Lister(),
			}
			defer scenario.builder.Stop()
			scenario.builder.Start()
			gotPodMetas, err := s.getPodsForChallenge(s.RootContext, scenario.chal)
			if err != nil != scenario.wantsErr {
				t.Fatalf("unexpected error: wants error: %t, got error: %v", scenario.wantsErr, err)
			}
			assert.ElementsMatch(t, gotPodMetas, scenario.wantedPodMetas)
			scenario.builder.CheckAndFinish()
		})
	}
}

func TestMergePodObjectMetaWithPodTemplate(t *testing.T) {
	const (
		createdPodKey = "createdPod"

		defaultCPURequest    = "10m"
		defaultCPULimit      = "100m"
		defaultMemoryRequest = "64Mi"
		defaultMemoryLimit   = "64Mi"
	)

	// setupACMEOptionsWithDefaultsResources sets up ACMEOptions with default resource values from global controller flags
	setupACMEOptionsWithDefaultsResources := func(s *solverFixture) {
		s.Solver.ACMEOptions.HTTP01SolverResourceRequestCPU = resource.MustParse(defaultCPURequest)
		s.Solver.ACMEOptions.HTTP01SolverResourceRequestMemory = resource.MustParse(defaultMemoryRequest)
		s.Solver.ACMEOptions.HTTP01SolverResourceLimitsCPU = resource.MustParse(defaultCPULimit)
		s.Solver.ACMEOptions.HTTP01SolverResourceLimitsMemory = resource.MustParse(defaultMemoryLimit)
	}

	tests := map[string]solverFixture{
		"should use labels, annotations and spec fields from template": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										"this is a":           "label",
										cmacme.DomainLabelKey: "44655555555",
									},
									Annotations: map[string]string{
										"sidecar.istio.io/inject":                        "true",
										"cluster-autoscaler.kubernetes.io/safe-to-evict": "false",
										"foo": "bar",
									},
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										PriorityClassName: "high",
										NodeSelector: map[string]string{
											"node": "selector",
										},
										Tolerations: []corev1.Toleration{
											{
												Key:      "key",
												Operator: "Exists",
												Effect:   "NoSchedule",
											},
										},
										ServiceAccountName: "cert-manager",
										ImagePullSecrets:   []corev1.LocalObjectReference{{Name: "cred"}},
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				resultingPod.Labels = podLabels(s.Challenge)
				resultingPod.Labels["this is a"] = "label"
				resultingPod.Annotations = map[string]string{
					"sidecar.istio.io/inject":                        "true",
					"cluster-autoscaler.kubernetes.io/safe-to-evict": "false",
					"foo": "bar",
				}
				resultingPod.Spec.NodeSelector = map[string]string{
					"kubernetes.io/os": "linux",
					"node":             "selector",
				}
				resultingPod.Spec.Tolerations = []corev1.Toleration{
					{
						Key:      "key",
						Operator: "Exists",
						Effect:   "NoSchedule",
					},
				}
				resultingPod.Spec.PriorityClassName = "high"
				resultingPod.Spec.ServiceAccountName = "cert-manager"
				resultingPod.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "cred"}}
				s.testResources[createdPodKey] = resultingPod

				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)

				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				// ignore pointer differences here
				resultingPod.OwnerReferences = resp.OwnerReferences

				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated from merge\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should use labels, annotations and spec fields from template when using gateway-api": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							GatewayHTTPRoute: &cmacme.ACMEChallengeSolverHTTP01GatewayHTTPRoute{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										"this is a":           "label",
										cmacme.DomainLabelKey: "44655555555",
									},
									Annotations: map[string]string{
										"sidecar.istio.io/inject":                        "true",
										"cluster-autoscaler.kubernetes.io/safe-to-evict": "false",
										"foo": "bar",
									},
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										PriorityClassName: "high",
										NodeSelector: map[string]string{
											"node": "selector",
										},
										Tolerations: []corev1.Toleration{
											{
												Key:      "key",
												Operator: "Exists",
												Effect:   "NoSchedule",
											},
										},
										ServiceAccountName: "cert-manager",
										ImagePullSecrets:   []corev1.LocalObjectReference{{Name: "cred"}},
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				resultingPod.Labels = podLabels(s.Challenge)
				resultingPod.Labels["this is a"] = "label"
				resultingPod.Annotations = map[string]string{
					"sidecar.istio.io/inject":                        "true",
					"cluster-autoscaler.kubernetes.io/safe-to-evict": "false",
					"foo": "bar",
				}
				resultingPod.Spec.NodeSelector = map[string]string{
					"kubernetes.io/os": "linux",
					"node":             "selector",
				}
				resultingPod.Spec.Tolerations = []corev1.Toleration{
					{
						Key:      "key",
						Operator: "Exists",
						Effect:   "NoSchedule",
					},
				}
				resultingPod.Spec.PriorityClassName = "high"
				resultingPod.Spec.ServiceAccountName = "cert-manager"
				resultingPod.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "cred"}}
				s.testResources[createdPodKey] = resultingPod

				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)

				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				// ignore pointer differences here
				resultingPod.OwnerReferences = resp.OwnerReferences

				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated from merge\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should use default if nothing has changed in template": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				s.testResources[createdPodKey] = resultingPod

				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)

				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				// Owner references need to be checked individually
				if len(resultingPod.OwnerReferences) != len(resp.OwnerReferences) {
					t.Errorf("mismatch owner references length, exp=%d got=%d",
						len(resultingPod.OwnerReferences), len(resp.OwnerReferences))
				} else {
					for i := range resp.OwnerReferences {
						if resp.OwnerReferences[i].String() !=
							resultingPod.OwnerReferences[i].String() {
							t.Errorf("unexpected pod owner references generated from merge\nexp=%s\ngot=%s",
								resp.OwnerReferences[i].String(), resultingPod.OwnerReferences[i].String())
						}
					}
				}

				resp.OwnerReferences = resultingPod.OwnerReferences

				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated from merge\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should use ACMEOptions values when podTemplate resources are not set": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										// No resources specified in template
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				setupACMEOptionsWithDefaultsResources(s)
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				container := resp.Spec.Containers[0]

				// Verify that actual container resources match values from ACMEOptions
				expectedRequests := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse(defaultCPURequest),
					corev1.ResourceMemory: resource.MustParse(defaultMemoryRequest),
				}
				expectedLimits := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse(defaultCPULimit),
					corev1.ResourceMemory: resource.MustParse(defaultMemoryLimit),
				}
				validateContainerResources(t, container, expectedRequests, expectedLimits)
			},
		},
		"should override ACMEOptions values when podTemplate resources are set": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										Resources: &cmacme.ACMEChallengeSolverHTTP01IngressPodResources{
											Requests: corev1.ResourceList{
												corev1.ResourceCPU:    resource.MustParse("75m"),
												corev1.ResourceMemory: resource.MustParse("96Mi"),
											},
											Limits: corev1.ResourceList{
												corev1.ResourceCPU:    resource.MustParse("150m"),
												corev1.ResourceMemory: resource.MustParse("192Mi"),
											},
										},
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				setupACMEOptionsWithDefaultsResources(s)
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				container := resp.Spec.Containers[0]

				// Verify that actual container resources match values from podTemplate
				expectedRequests := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("75m"),
					corev1.ResourceMemory: resource.MustParse("96Mi"),
				}
				expectedLimits := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("150m"),
					corev1.ResourceMemory: resource.MustParse("192Mi"),
				}
				validateContainerResources(t, container, expectedRequests, expectedLimits)
			},
		},
		"should apply extra labels from HTTP01SolverExtraLabels and filter ACME identity labels": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				s.Solver.Context.ACMEOptions.HTTP01SolverExtraLabels = map[string]string{
					cmacme.DomainLabelKey: "badvalue",
					"custom-extra-label":  "custom-extra-value",
				}
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				s.testResources[createdPodKey] = resultingPod
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}
				// ACME identity label should not be overridden by extra labels
				if resp.Labels[cmacme.DomainLabelKey] == "badvalue" {
					t.Errorf("ACME identity label %s should not be overridden by extra labels, got %q",
						cmacme.DomainLabelKey, resp.Labels[cmacme.DomainLabelKey])
				}
				// Non-ACME label should be present
				if resp.Labels["custom-extra-label"] != "custom-extra-value" {
					t.Errorf("expected non-ACME extra label %s=%s, got %q",
						"custom-extra-label", "custom-extra-value", resp.Labels["custom-extra-label"])
				}
				resultingPod.OwnerReferences = resp.OwnerReferences
				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should allow pod template to override extra labels from HTTP01SolverExtraLabels": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										"custom-extra-label": "overridden-by-template",
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				s.Solver.Context.ACMEOptions.HTTP01SolverExtraLabels = map[string]string{
					"custom-extra-label": "custom-extra-value",
					"extra-only-label":   "extra-only-value",
				}
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				expectedLabels := podLabels(s.Challenge)
				expectedLabels["custom-extra-label"] = "overridden-by-template"
				expectedLabels["extra-only-label"] = "extra-only-value"
				resultingPod.Labels = expectedLabels
				s.testResources[createdPodKey] = resultingPod
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}
				resultingPod.OwnerReferences = resp.OwnerReferences
				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should not allow pod template labels to override ACME identity labels": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Labels: map[string]string{
										cmacme.DomainLabelKey:               "other",
										cmacme.TokenLabelKey:                "other",
										cmacme.SolverIdentificationLabelKey: "other",
										"custom-template-label":             "custom-template-value",
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				resultingPod := s.Solver.buildDefaultPod(s.Challenge)
				resultingPod.Labels = podLabels(s.Challenge)
				resultingPod.Labels["custom-template-label"] = "custom-template-value"
				s.testResources[createdPodKey] = resultingPod
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resultingPod := s.testResources[createdPodKey].(*corev1.Pod)
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}
				resultingPod.OwnerReferences = resp.OwnerReferences
				if resp.String() != resultingPod.String() {
					t.Errorf("unexpected pod generated\nexp=%s\ngot=%s",
						resultingPod, resp)
					t.Fail()
				}
			},
		},
		"should handle partial resources in podTemplate by merging with ACMEOptions values": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								PodTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressPodTemplate{
									Spec: cmacme.ACMEChallengeSolverHTTP01IngressPodSpec{
										Resources: &cmacme.ACMEChallengeSolverHTTP01IngressPodResources{
											// Only CPU request specified
											Requests: corev1.ResourceList{
												corev1.ResourceCPU: resource.MustParse("25m"),
											},
										},
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				setupACMEOptionsWithDefaultsResources(s)
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resp, ok := args[0].(*corev1.Pod)
				if !ok {
					t.Errorf("expected pod to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				container := resp.Spec.Containers[0]

				// Verify that actual container resources match CPU request from template override, others from ACMEOptions
				expectedRequests := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("25m"),
					corev1.ResourceMemory: resource.MustParse(defaultMemoryRequest),
				}
				expectedLimits := corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse(defaultCPULimit),
					corev1.ResourceMemory: resource.MustParse(defaultMemoryLimit),
				}
				validateContainerResources(t, container, expectedRequests, expectedLimits)
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp := test.Solver.buildPod(test.Challenge)
			test.Finish(t, resp, nil)
		})
	}
}

// validateContainerResources checks that container resources match expected values
func validateContainerResources(t *testing.T, container corev1.Container, expectedRequests, expectedLimits corev1.ResourceList) {
	for resourceType, expectedQuantity := range expectedRequests {
		actualQuantity := container.Resources.Requests[resourceType]
		if !actualQuantity.Equal(expectedQuantity) {
			t.Errorf("%s request mismatch: got %v, expected %v", resourceType, actualQuantity, expectedQuantity)
		}
	}
	for resourceType, expectedQuantity := range expectedLimits {
		actualQuantity := container.Resources.Limits[resourceType]
		if !actualQuantity.Equal(expectedQuantity) {
			t.Errorf("%s limit mismatch: got %v, expected %v", resourceType, actualQuantity, expectedQuantity)
		}
	}
}

func TestCleanupPods(t *testing.T) {
	testNamespace := "foo"
	chal := &cmacme.Challenge{
		Namespace: testNamespace,
		Spec: cmacme.ChallengeSpec{
			DNSName: "example.com",
			Token:   "token",
			Key:     "key",
			Solver: cmacme.ACMEChallengeSolver{
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}
	podMeta := &metav1.PartialObjectMetadata{
		APIVersion:      "v1",
		Kind:            "Pod",
		Name:            "cm-acme-http-solver-fghij",
		Namespace:       testNamespace,
		Labels:          podLabels(chal),
		OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(chal, challengeGvk)},
	}

	tests := map[string]struct {
		deleteErr   error
		expectedErr bool
	}{
		// The metadata lister has the pod but the API server does not, which
		// is what a delete that already happened looks like from here.
		"should not return an error if the pod is already gone": {},
		"should return an error if a delete fails": {
			deleteErr:   fmt.Errorf("simulated error"),
			expectedErr: true,
		},
	}

	for name, scenario := range tests {
		t.Run(name, func(t *testing.T) {
			builder := &testpkg.Builder{
				T:                      t,
				PartialMetadataObjects: []runtime.Object{podMeta},
			}
			builder.InitWithRESTConfig()
			s := &Solver{
				Context:   builder.Context,
				podLister: builder.HTTP01ResourceMetadataInformersFactory.ForResource(corev1.SchemeGroupVersion.WithResource("pods")).Lister(),
			}
			if scenario.deleteErr != nil {
				builder.FakeKubeClient().PrependReactor("delete", "pods", func(action coretesting.Action) (bool, runtime.Object, error) {
					return true, nil, scenario.deleteErr
				})
			}
			builder.Start()
			defer builder.Stop()

			err := s.cleanupPods(t.Context(), chal)
			if err != nil && !scenario.expectedErr {
				t.Errorf("expected no error, got: %v", err)
			}
			if err == nil && scenario.expectedErr {
				t.Error("expected an error, got none")
			}
		})
	}
}
