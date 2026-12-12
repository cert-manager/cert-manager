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

package controllerclass

import (
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

func TestMatches(t *testing.T) {
	tests := map[string]struct {
		labels map[string]string
		class  string
		want   bool
	}{
		"no class, no label": {
			labels: nil,
			class:  "",
			want:   true,
		},
		"no class, other labels": {
			labels: map[string]string{"foo": "bar"},
			class:  "",
			want:   true,
		},
		"no class, labelled resource": {
			labels: map[string]string{cmapi.ControllerClassLabelKey: "tenant-a"},
			class:  "",
			want:   false,
		},
		"no class, label with empty value": {
			labels: map[string]string{cmapi.ControllerClassLabelKey: ""},
			class:  "",
			want:   false,
		},
		"class, no label": {
			labels: nil,
			class:  "tenant-a",
			want:   false,
		},
		"class, same label": {
			labels: map[string]string{cmapi.ControllerClassLabelKey: "tenant-a"},
			class:  "tenant-a",
			want:   true,
		},
		"class, other label": {
			labels: map[string]string{cmapi.ControllerClassLabelKey: "tenant-b"},
			class:  "tenant-a",
			want:   false,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			obj := &metav1.ObjectMeta{Labels: test.labels}
			assert.Equal(t, test.want, Matches(obj, test.class))
		})
	}
}

func TestTweakListOptions(t *testing.T) {
	tests := map[string]struct {
		existing string
		class    string
		want     string
	}{
		"no class": {
			class: "",
			want:  "!cert-manager.io/controller-class",
		},
		"class": {
			class: "tenant-a",
			want:  "cert-manager.io/controller-class=tenant-a",
		},
		"class with existing selector": {
			existing: "foo=bar",
			class:    "tenant-a",
			want:     "foo=bar,cert-manager.io/controller-class=tenant-a",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			opts := &metav1.ListOptions{LabelSelector: test.existing}
			TweakListOptions(test.class)(opts)
			assert.Equal(t, test.want, opts.LabelSelector)
		})
	}
}

func TestValidate(t *testing.T) {
	assert.Empty(t, Validate(""))
	assert.Empty(t, Validate("tenant-a"))
	assert.NotEmpty(t, Validate("Tenant_A"))
	assert.NotEmpty(t, Validate("tenant.a"))
	assert.NotEmpty(t, Validate("-tenant"))
}

func TestLeaderElectionLockName(t *testing.T) {
	assert.Equal(t, "cert-manager-controller", LeaderElectionLockName("cert-manager-controller", ""))
	assert.Equal(t, "cert-manager-controller-tenant-a", LeaderElectionLockName("cert-manager-controller", "tenant-a"))
}
