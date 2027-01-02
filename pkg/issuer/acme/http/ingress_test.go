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
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	coretesting "k8s.io/client-go/testing"
	featuregatetesting "k8s.io/component-base/featuregate/testing"

	internalfeature "github.com/cert-manager/cert-manager/internal/controller/feature"
	"github.com/cert-manager/cert-manager/internal/test/testutil"
	cmacme "github.com/cert-manager/cert-manager/pkg/apis/acme/v1"
	"github.com/cert-manager/cert-manager/pkg/controller/test"
	"github.com/cert-manager/cert-manager/pkg/util/feature"
)

func TestGetIngressesForChallenge(t *testing.T) {
	const createdIngressKey = "createdIngress"
	tests := map[string]solverFixture{
		"should return one ingress that matches": {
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
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				s.testResources[createdIngressKey] = ing
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp := args[0].([]*networkingv1.Ingress)
				if len(resp) != 1 {
					t.Errorf("expected one ingress to be returned, but got %d", len(resp))
					t.Fail()
					return
				}
				testutil.AssertEqual(t, createdIngress, resp[0])
			},
		},
		"should return one ingress with pathType Exact": {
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
				featuregatetesting.SetFeatureGateDuringTest(t, feature.DefaultFeatureGate, internalfeature.ACMEHTTP01IngressPathTypeExact, true)
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				s.testResources[createdIngressKey] = ing
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp := args[0].([]*networkingv1.Ingress)
				if len(resp) != 1 {
					t.Errorf("expected one ingress to be returned, but got %d", len(resp))
					t.Fail()
					return
				}
				testutil.AssertEqual(t, createdIngress, resp[0])
				if *resp[0].Spec.Rules[0].HTTP.Paths[0].PathType != networkingv1.PathTypeExact {
					t.Errorf("Expected pathType to be Exact, but got %s", *resp[0].Spec.Rules[0].HTTP.Paths[0].PathType)
				}
			},
		},
		"should return one ingress with pathType ImplementationSpecific": {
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
				featuregatetesting.SetFeatureGateDuringTest(t, feature.DefaultFeatureGate, internalfeature.ACMEHTTP01IngressPathTypeExact, false)
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				s.testResources[createdIngressKey] = ing
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp := args[0].([]*networkingv1.Ingress)
				if len(resp) != 1 {
					t.Errorf("expected one ingress to be returned, but got %d", len(resp))
					t.Fail()
					return
				}
				testutil.AssertEqual(t, createdIngress, resp[0])
				if *resp[0].Spec.Rules[0].HTTP.Paths[0].PathType != networkingv1.PathTypeImplementationSpecific {
					t.Errorf("Expected pathType to be ImplementationSpecific, but got %s", *resp[0].Spec.Rules[0].HTTP.Paths[0].PathType)
				}
			},
		},
		"should return one ingress for IP that matches": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "10.0.0.1",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				s.testResources[createdIngressKey] = ing
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp := args[0].([]*networkingv1.Ingress)
				if len(resp) != 1 {
					t.Errorf("expected one ingress to be returned, but got %d", len(resp))
					t.Fail()
					return
				}
				testutil.AssertEqual(t, createdIngress, resp[0])
			},
		},
		"should not return an ingress for the same certificate but different domain": {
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
				differentChallenge := s.Challenge.DeepCopy()
				differentChallenge.Spec.DNSName = "notexample.com"
				_, err := s.Solver.createIngress(t.Context(), differentChallenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				resp := args[0].([]*networkingv1.Ingress)
				if len(resp) != 0 {
					t.Errorf("expected zero ingresses to be returned, but got %d", len(resp))
					t.Fail()
					return
				}
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp, err := test.Solver.getIngressesForChallenge(t.Context(), test.Challenge)
			if err != nil && !test.Err {
				t.Errorf("Expected function to not error, but got: %v", err)
			}
			if err == nil && test.Err {
				t.Errorf("Expected function to get an error, but got: %v", err)
			}
			test.Finish(t, resp, err)
		})
	}
}

func TestCleanupIngresses(t *testing.T) {
	const createdIngressKey = "createdIngress"
	tests := map[string]solverFixture{
		"should delete ingress resource": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				s.testResources[createdIngressKey] = ing
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				ing, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), createdIngress.Name, metav1.GetOptions{})
				if err != nil && !apierrors.IsNotFound(err) {
					t.Errorf("error when getting test ingress, expected 'not found' but got: %v", err)
				}
				if !apierrors.IsNotFound(err) {
					t.Errorf("expected ingress %q to not exist, but the resource was found: %+v", createdIngress.Name, ing)
				}
			},
		},
		"should not delete ingress resources without appropriate labels": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				differentChallenge := s.Challenge.DeepCopy()
				differentChallenge.Spec.DNSName = "notexample.com"
				ing, err := s.Solver.createIngress(t.Context(), differentChallenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				s.testResources[createdIngressKey] = ing
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				createdIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				_, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), createdIngress.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(err) {
					t.Errorf("expected ingress resource %q to not be deleted, but it was deleted", createdIngress.Name)
				}
				if err != nil {
					t.Errorf("error getting ingress resource: %v", err)
				}
			},
		},
		"should clean up an ingress with a single challenge path inserted": {
			Builder: &test.Builder{
				KubeObjects: []runtime.Object{
					&networkingv1.Ingress{
						Name:      "testingress",
						Namespace: defaultTestNamespace,
						Spec: networkingv1.IngressSpec{
							DefaultBackend: &networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: "",
									Port: networkingv1.ServiceBackendPort{
										Number: 8080,
									},
								},
							},
							Rules: []networkingv1.IngressRule{
								{
									Host: "example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/.well-known/acme-challenge/abcd",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "solversvc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Challenge: &cmacme.Challenge{
				Name:      "testchal",
				Namespace: defaultTestNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Name: "testingress",
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIng := s.KubeObjects[0].(*networkingv1.Ingress).DeepCopy()
				expectedIng.Spec.Rules = nil

				actualIng, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), expectedIng.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(err) {
					t.Errorf("expected ingress resource %q to not be deleted, but it was deleted", expectedIng.Name)
				}
				if err != nil {
					t.Errorf("error getting ingress resource: %v", err)
				}

				testutil.AssertEqual(t, expectedIng, actualIng)
			},
		},
		"should clean up an ingress with a single challenge path inserted without removing second HTTP rule": {
			Builder: &test.Builder{
				KubeObjects: []runtime.Object{
					&networkingv1.Ingress{
						Name:      "testingress",
						Namespace: defaultTestNamespace,
						Spec: networkingv1.IngressSpec{
							DefaultBackend: &networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: "testsvc",
									Port: networkingv1.ServiceBackendPort{
										Number: 8080,
									},
								},
							},
							Rules: []networkingv1.IngressRule{
								{
									Host: "example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/.well-known/acme-challenge/abcd",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "solversvc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
										},
									},
								},
								{
									Host: "a.example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "real-backend-svc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Challenge: &cmacme.Challenge{
				Name:      "testchal",
				Namespace: defaultTestNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Name: "testingress",
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIng := s.KubeObjects[0].(*networkingv1.Ingress).DeepCopy()
				expectedIng.Spec.Rules = []networkingv1.IngressRule{expectedIng.Spec.Rules[1]}

				actualIng, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), expectedIng.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(err) {
					t.Errorf("expected ingress resource %q to not be deleted, but it was deleted", expectedIng.Name)
				}
				if err != nil {
					t.Errorf("error getting ingress resource: %v", err)
				}

				expectedIng.ManagedFields = actualIng.ManagedFields

				testutil.AssertEqual(t, expectedIng, actualIng)
			},
		},
		"should remove two identical solver paths without panicking": {
			Builder: &test.Builder{
				KubeObjects: []runtime.Object{
					&networkingv1.Ingress{
						Name:      "testingress",
						Namespace: defaultTestNamespace,
						Spec: networkingv1.IngressSpec{
							DefaultBackend: &networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: "testsvc",
									Port: networkingv1.ServiceBackendPort{
										Number: 8080,
									},
								},
							},
							Rules: []networkingv1.IngressRule{
								{
									Host: "example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/.well-known/acme-challenge/abcd",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "solversvc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
											{
												Path: "/",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "real-backend-svc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8080,
														},
													},
												},
											},
											{
												Path: "/.well-known/acme-challenge/abcd",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "solversvc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
										},
									},
								},
								{
									Host: "a.example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "real-backend-svc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8081,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Challenge: &cmacme.Challenge{
				Name:      "testchal",
				Namespace: defaultTestNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Name: "testingress",
							},
						},
					},
				},
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIng := s.KubeObjects[0].(*networkingv1.Ingress).DeepCopy()
				expectedIng.Spec.Rules[0].HTTP.Paths = []networkingv1.HTTPIngressPath{expectedIng.Spec.Rules[0].HTTP.Paths[1]}

				actualIng, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), expectedIng.Name, metav1.GetOptions{})
				if apierrors.IsNotFound(err) {
					t.Errorf("expected ingress resource %q to not be deleted, but it was deleted", expectedIng.Name)
					return
				}
				if err != nil {
					t.Errorf("error getting ingress resource: %v", err)
					return
				}

				expectedIng.ManagedFields = actualIng.ManagedFields

				testutil.AssertEqual(t, expectedIng, actualIng)
			},
		},
		"should not return an error if the ingress is already gone": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}

				// the lister still has the ingress, the API server no longer does
				s.Builder.FakeKubeClient().PrependReactor("delete", "ingresses", func(action coretesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, nil, apierrors.NewNotFound(networkingv1.Resource("ingresses"), ing.Name)
				})
			},
		},
		"should return an error if a delete fails": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
							},
						},
					},
				},
			},
			Err: true,
			PreFn: func(t *testing.T, s *solverFixture) {
				s.Builder.FakeKubeClient().PrependReactor("delete", "ingresses", func(action coretesting.Action) (handled bool, ret runtime.Object, err error) {
					return true, nil, fmt.Errorf("simulated error")
				})
				ing, err := s.Solver.createIngress(t.Context(), s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				s.testResources[createdIngressKey] = ing
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			err := test.Solver.cleanupIngresses(t.Context(), test.Challenge)
			if err != nil && !test.Err {
				t.Errorf("Expected function to not error, but got: %v", err)
			}
			if err == nil && test.Err {
				t.Errorf("Expected function to get an error, but got: %v", err)
			}
			test.Finish(t)
		})
	}
}

func TestEnsureIngress(t *testing.T) {
	emptyRulesChallenge := &cmacme.Challenge{
		Name:      "testchal",
		Namespace: defaultTestNamespace,
		Spec: cmacme.ChallengeSpec{
			DNSName: "example.com",
			Token:   "abcd",
			Solver: cmacme.ACMEChallengeSolver{
				HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
					Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{},
				},
			},
		},
	}
	tests := map[string]solverFixture{
		"should clean up if service name changes": {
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
			Err: true,
			PreFn: func(t *testing.T, s *solverFixture) {
				_, err := s.Solver.createIngress(t.Context(), s.Challenge, "anotherfakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				ingresses, err := s.Solver.ingressLister.List(labels.NewSelector())
				if err != nil {
					t.Errorf("error listing ingresses: %v", err)
					t.Fail()
					return
				}
				if len(ingresses) != 0 {
					t.Errorf("expected ingresses to have been cleaned up, but there were %d ingresses left", len(ingresses))
				}
			},
		},
		"should return an error when the only solver ingress has no rules": {
			Builder: &test.Builder{
				KubeObjects: []runtime.Object{
					&networkingv1.Ingress{
						Name:            "solver-ingress",
						Namespace:       defaultTestNamespace,
						Labels:          podLabels(emptyRulesChallenge),
						OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(emptyRulesChallenge, challengeGvk)},
					},
				},
			},
			Challenge: emptyRulesChallenge,
			Err:       true,
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				ing, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), "solver-ingress", metav1.GetOptions{})
				if err != nil {
					t.Errorf("expected solver ingress to still exist, but got: %v", err)
					return
				}
				if len(ing.Spec.Rules) != 0 {
					t.Errorf("expected solver ingress rules to stay empty, got %d rules", len(ing.Spec.Rules))
				}
			},
		},
		"class field is passed to ingress as the annotation kubernetes.io/ingress.class": {
			Challenge: &cmacme.Challenge{Spec: cmacme.ChallengeSpec{Solver: cmacme.ACMEChallengeSolver{HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					Class: new("nginx"),
				}}}},
			},
			CheckFn: checkOneIngress(func(t *testing.T, ingress *networkingv1.Ingress) {
				assert.Equal(t, "nginx", ingress.Annotations["kubernetes.io/ingress.class"])
				assert.Empty(t, ingress.Spec.IngressClassName)
			}),
		},
		"ingressClassName field is passed to the ingress": {
			Challenge: &cmacme.Challenge{Spec: cmacme.ChallengeSpec{Solver: cmacme.ACMEChallengeSolver{HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
				Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
					IngressClassName: new("nginx"),
				}}}},
			},
			CheckFn: checkOneIngress(func(t *testing.T, ingress *networkingv1.Ingress) {
				assert.Empty(t, ingress.Annotations["kubernetes.io/ingress.class"])
				assert.Equal(t, new("nginx"), ingress.Spec.IngressClassName)
			}),
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp, err := test.Solver.ensureIngress(t.Context(), test.Challenge, "fakeservice")
			if err != nil && !test.Err {
				t.Errorf("Expected function to not error, but got: %v", err)
			}
			if err == nil && test.Err {
				t.Errorf("Expected function to get an error, but got: %v", err)
			}
			test.Finish(t, resp, err)
		})
	}
}

func TestAddChallengePathToIngress(t *testing.T) {
	tests := map[string]solverFixture{
		"should replace a resource backend on the matching challenge path": {
			Builder: &test.Builder{
				KubeObjects: []runtime.Object{
					&networkingv1.Ingress{
						Name:      "testingress",
						Namespace: defaultTestNamespace,
						Spec: networkingv1.IngressSpec{
							Rules: []networkingv1.IngressRule{
								{
									Host: "example.com",
									HTTP: &networkingv1.HTTPIngressRuleValue{
										Paths: []networkingv1.HTTPIngressPath{
											{
												Path: "/.well-known/acme-challenge/abcd",
												Backend: networkingv1.IngressBackend{
													Resource: &corev1.TypedLocalObjectReference{
														APIGroup: new("storage.k8s.io"),
														Kind:     "StorageBucket",
														Name:     "challenge-bucket",
													},
												},
											},
											{
												Path: "/",
												Backend: networkingv1.IngressBackend{
													Service: &networkingv1.IngressServiceBackend{
														Name: "real-backend-svc",
														Port: networkingv1.ServiceBackendPort{
															Number: 8080,
														},
													},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			Challenge: &cmacme.Challenge{
				Name:      "testchal",
				Namespace: defaultTestNamespace,
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "abcd",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Name: "testingress",
							},
						},
					},
				},
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				ing, err := s.Builder.FakeKubeClient().NetworkingV1().Ingresses(s.Challenge.Namespace).Get(t.Context(), "testingress", metav1.GetOptions{})
				if err != nil {
					t.Errorf("error getting ingress resource: %v", err)
					return
				}
				if len(ing.Spec.Rules) != 1 || ing.Spec.Rules[0].HTTP == nil || len(ing.Spec.Rules[0].HTTP.Paths) != 2 {
					t.Errorf("expected the matching path to be replaced in place, got %#v", ing.Spec.Rules)
					return
				}
				testutil.AssertEqual(t, ingressPath(s.Challenge.Spec.Token, "fakeservice"), ing.Spec.Rules[0].HTTP.Paths[0])
				original := s.KubeObjects[0].(*networkingv1.Ingress)
				testutil.AssertEqual(t, original.Spec.Rules[0].HTTP.Paths[1], ing.Spec.Rules[0].HTTP.Paths[1])
			},
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp, err := test.Solver.addChallengePathToIngress(t.Context(), test.Challenge, "fakeservice")
			if err != nil && !test.Err {
				t.Errorf("Expected function to not error, but got: %v", err)
			}
			if err == nil && test.Err {
				t.Errorf("Expected function to get an error, but got: %v", err)
			}
			test.Finish(t, resp, err)
		})
	}
}

func checkOneIngress(check func(*testing.T, *networkingv1.Ingress)) func(*testing.T, *solverFixture, ...any) {
	return func(t *testing.T, s *solverFixture, _ ...any) {
		ingresses, err := s.Solver.ingressLister.List(labels.NewSelector())
		assert.NoError(t, err)
		require.Len(t, ingresses, 1)
		check(t, ingresses[0])
	}
}

func TestMergeIngressObjectMetaWithIngressResourceTemplate(t *testing.T) {
	const createdIngressKey = "createdIngressKey"
	tests := map[string]solverFixture{
		"should use labels and annotations from the template": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
								IngressTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressTemplate{
									Labels: map[string]string{
										"this is a":           "label",
										cmacme.DomainLabelKey: "44655555555",
									},
									Annotations: map[string]string{
										"nginx.ingress.kubernetes.io/whitelist-source-range":  "0.0.0.0/0,::/0",
										"nginx.org/mergeable-ingress-type":                    "minion",
										"traefik.ingress.kubernetes.io/frontend-entry-points": "http",
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				expectedIngress, err := s.Solver.buildIngressResource(s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				expectedIngress.Labels = map[string]string{
					"this is a":                         "label",
					cmacme.DomainLabelKey:               "44655555555",
					cmacme.TokenLabelKey:                "1",
					cmacme.SolverIdentificationLabelKey: "true",
				}
				expectedIngress.Annotations = map[string]string{
					"nginx.ingress.kubernetes.io/whitelist-source-range":  "0.0.0.0/0,::/0",
					"nginx.org/mergeable-ingress-type":                    "minion",
					"traefik.ingress.kubernetes.io/frontend-entry-points": "http",
					"kubernetes.io/ingress.class":                         "nginx",
				}
				s.testResources[createdIngressKey] = expectedIngress
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)

				resp, ok := args[0].(*networkingv1.Ingress)
				if !ok {
					t.Errorf("expected ingress to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				expectedIngress.APIVersion = resp.APIVersion
				expectedIngress.Kind = resp.Kind
				expectedIngress.OwnerReferences = resp.OwnerReferences
				expectedIngress.ManagedFields = resp.ManagedFields
				expectedIngress.Name = resp.Name

				testutil.AssertEqual(t, expectedIngress, resp)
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
				expectedIngress, err := s.Solver.buildIngressResource(s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error building ingress: %v", err)
				}
				s.testResources[createdIngressKey] = expectedIngress
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp, ok := args[0].(*networkingv1.Ingress)
				if !ok {
					t.Errorf("expected ingress to be returned, but got %v", args[0])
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
				expectedIngress.APIVersion = resp.APIVersion
				expectedIngress.Kind = resp.Kind
				expectedIngress.OwnerReferences = resp.OwnerReferences
				expectedIngress.ManagedFields = resp.ManagedFields
				expectedIngress.Name = resp.Name
				testutil.AssertEqual(t, expectedIngress, resp)
			},
		},
		"should allow ingress template to override extra labels from HTTP01SolverExtraLabels": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Token:   "token",
					Key:     "key",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								IngressTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressTemplate{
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
				expectedIngress, err := s.Solver.buildIngressResource(s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error building ingress: %v", err)
				}
				// Apply ingress template (same as createIngress does)
				expectedIngress = s.Solver.mergeIngressObjectMetaWithIngressResourceTemplate(expectedIngress, s.Challenge.Spec.Solver.HTTP01.Ingress.IngressTemplate)
				s.testResources[createdIngressKey] = expectedIngress
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)
				resp, ok := args[0].(*networkingv1.Ingress)
				if !ok {
					t.Errorf("expected ingress to be returned, but got %v", args[0])
					t.Fail()
					return
				}
				expectedIngress.APIVersion = resp.APIVersion
				expectedIngress.Kind = resp.Kind
				expectedIngress.OwnerReferences = resp.OwnerReferences
				expectedIngress.ManagedFields = resp.ManagedFields
				expectedIngress.Name = resp.Name
				testutil.AssertEqual(t, expectedIngress, resp)
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp, err := test.Solver.createIngress(t.Context(), test.Challenge, "fakeservice")
			test.Finish(t, resp, err)
		})
	}
}

func TestOverrideNginxIngressWhitelistAnnotation(t *testing.T) {
	const createdIngressKey = "createdIngressKey"
	tests := map[string]solverFixture{
		"should use labels and annotations from the template": {
			Challenge: &cmacme.Challenge{
				Spec: cmacme.ChallengeSpec{
					DNSName: "example.com",
					Solver: cmacme.ACMEChallengeSolver{
						HTTP01: &cmacme.ACMEChallengeSolverHTTP01{
							Ingress: &cmacme.ACMEChallengeSolverHTTP01Ingress{
								Class: new("nginx"),
								IngressTemplate: &cmacme.ACMEChallengeSolverHTTP01IngressTemplate{
									Labels: map[string]string{
										"this is a":           "label",
										cmacme.DomainLabelKey: "44655555555",
									},
									Annotations: map[string]string{
										"ingress.kubernetes.io/whitelist-source-range":        "0.0.0.0/0,::/0",
										"nginx.org/mergeable-ingress-type":                    "minion",
										"traefik.ingress.kubernetes.io/frontend-entry-points": "http",
									},
								},
							},
						},
					},
				},
			},
			PreFn: func(t *testing.T, s *solverFixture) {
				expectedIngress, err := s.Solver.buildIngressResource(s.Challenge, "fakeservice")
				if err != nil {
					t.Errorf("error preparing test: %v", err)
				}
				expectedIngress.Labels = map[string]string{
					"this is a":                         "label",
					cmacme.DomainLabelKey:               "44655555555",
					cmacme.TokenLabelKey:                "1",
					cmacme.SolverIdentificationLabelKey: "true",
				}
				expectedIngress.Annotations = map[string]string{
					"ingress.kubernetes.io/whitelist-source-range":        "0.0.0.0/0,::/0",
					"nginx.org/mergeable-ingress-type":                    "minion",
					"traefik.ingress.kubernetes.io/frontend-entry-points": "http",
					"kubernetes.io/ingress.class":                         "nginx",
				}
				s.testResources[createdIngressKey] = expectedIngress
				s.Builder.Sync()
			},
			CheckFn: func(t *testing.T, s *solverFixture, args ...any) {
				expectedIngress := s.testResources[createdIngressKey].(*networkingv1.Ingress)

				resp, ok := args[0].(*networkingv1.Ingress)
				if !ok {
					t.Errorf("expected ingress to be returned, but got %v", args[0])
					t.Fail()
					return
				}

				expectedIngress.APIVersion = resp.APIVersion
				expectedIngress.Kind = resp.Kind
				expectedIngress.OwnerReferences = resp.OwnerReferences
				expectedIngress.ManagedFields = resp.ManagedFields
				expectedIngress.Name = resp.Name

				testutil.AssertEqual(t, expectedIngress, resp)
			},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			test.Setup(t)
			resp, err := test.Solver.createIngress(t.Context(), test.Challenge, "fakeservice")
			test.Finish(t, resp, err)
		})
	}
}
