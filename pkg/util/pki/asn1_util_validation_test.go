/*
Copyright 2023 The cert-manager Authors.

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

package pki

import (
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseObjectIdentifierArcValidation(t *testing.T) {
	valid, err := ParseObjectIdentifier("2.999.1")
	require.NoError(t, err)
	assert.Equal(t, asn1.ObjectIdentifier{2, 999, 1}, valid)

	for _, oid := range []string{"1", "3.1", "0.40", "1.40", "-1.2", "1.-1"} {
		_, err := ParseObjectIdentifier(oid)
		assert.Error(t, err, oid)
	}
}
