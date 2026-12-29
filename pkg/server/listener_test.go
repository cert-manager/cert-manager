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

package server

import (
	"errors"
	"testing"
)

func TestListenAppliesOptionsBeforeBinding(t *testing.T) {
	want := errors.New("invalid listener configuration")
	fail := func(*ListenerConfig) error { return want }

	// An invalid network makes any attempt to listen return a different error.
	_, err := Listen(t.Context(), "invalid-network", "", fail)
	if !errors.Is(err, want) {
		t.Fatalf("Listen() error = %v, want %v", err, want)
	}
}
