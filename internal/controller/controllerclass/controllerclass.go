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

// Package controllerclass contains the helpers used to make a cert-manager
// controller only see the resources that belong to its controller class.
// See design/20261126.controller-class.md.
package controllerclass

import (
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"k8s.io/apimachinery/pkg/util/validation"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

// Selector returns the label selector that matches the resources that
// belong to the given controller class.
// For a non-empty class, it matches resources that have the
// cert-manager.io/controller-class label set to that class.
// For an empty class, it matches resources that do not have the
// cert-manager.io/controller-class label at all.
func Selector(class string) labels.Selector {
	op, values := selection.Equals, []string{class}
	if class == "" {
		op, values = selection.DoesNotExist, nil
	}
	r, err := labels.NewRequirement(cmapi.ControllerClassLabelKey, op, values)
	if err != nil {
		panic(fmt.Errorf("internal error: failed to build controller class label selector for class %q: %w", class, err))
	}
	return labels.NewSelector().Add(*r)
}

// TweakListOptions returns a function that adds the controller class label
// selector to the list options of an informer.
func TweakListOptions(class string) func(*metav1.ListOptions) {
	selector := Selector(class).String()
	return func(listOptions *metav1.ListOptions) {
		if listOptions.LabelSelector == "" {
			listOptions.LabelSelector = selector
			return
		}
		listOptions.LabelSelector = listOptions.LabelSelector + "," + selector
	}
}

// Matches returns true if the object belongs to the given controller class.
// It must be used for resources that are watched without the controller
// class label selector, such as Ingresses and Gateways.
func Matches(obj metav1.Object, class string) bool {
	return Selector(class).Matches(labels.Set(obj.GetLabels()))
}

// Validate returns a list of errors if the controller class is not valid.
// An empty class is valid. A non-empty class must be a valid DNS-1123 label,
// so that it is a valid label value and can be used in resource names, such
// as the name of the leader election Lease.
func Validate(class string) []string {
	if class == "" {
		return nil
	}
	return validation.IsDNS1123Label(class)
}

// LeaderElectionLockName returns the name of the leader election Lease for
// the given base name and controller class. Each controller class gets its
// own Lease so that cert-manager controllers with different classes can run
// at the same time.
func LeaderElectionLockName(base, class string) string {
	if class == "" {
		return base
	}
	return base + "-" + class
}
