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

package feature

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

// TestHelmValuesFeatureGates checks that the example controller configuration
// in the Helm chart lists the feature gates shown by `controller --help`, with
// their stages and defaults.
func TestHelmValuesFeatureGates(t *testing.T) {
	values, err := os.ReadFile("../../../deploy/charts/cert-manager/values.yaml")
	require.NoError(t, err)

	var documented []string
	for _, m := range regexp.MustCompile(`(?m)^# +(\w+: \w+ # [A-Z]+ - default=\w+)$`).FindAllStringSubmatch(string(values), -1) {
		documented = append(documented, m[1])
	}

	helpLine := regexp.MustCompile(`^(\w+)=true\|false \((\w+) - default=(\w+)\)$`)
	var known []string
	for _, line := range utilfeature.DefaultFeatureGate.KnownFeatures() {
		// ValidateCAA has no effect, so the chart does not advertise it.
		if strings.HasPrefix(line, string(ValidateCAA)+"=") {
			continue
		}
		require.Regexp(t, helpLine, line)
		known = append(known, helpLine.ReplaceAllString(line, "$1: $3 # $2 - default=$3"))
	}

	assert.ElementsMatch(t, known, documented, "update the featureGates example in values.yaml, then run `make generate-helm-docs generate-helm-schema`")
}
