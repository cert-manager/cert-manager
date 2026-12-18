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

package vault

import (
	"os"
	"strings"
	"testing"
)

// TestMain detaches the package from whatever AWS configuration the machine
// running the tests happens to have.
//
// The AWS login tests build the login request with the AWS SDK, which prefers
// a profile from AWS_PROFILE to the static keys that the tests set, and reads
// ~/.aws. A developer with a profile exported therefore sees failures that
// have nothing to do with their change, and a profile that exists can make a
// network call. Tests that need a value set it themselves with t.Setenv, which
// overrides what is cleared here for the duration of the test.
func TestMain(m *testing.M) {
	// Every AWS_ variable is cleared rather than a fixed list, because the SDK
	// reads many of them and new releases add more.
	for _, kv := range os.Environ() {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "AWS_") {
			if err := os.Unsetenv(key); err != nil {
				panic(err)
			}
		}
	}

	// Pointed at an empty file rather than unset, so that the SDK reads no
	// configuration instead of falling back to the default ~/.aws paths.
	for key, value := range map[string]string{
		"AWS_CONFIG_FILE":             os.DevNull,
		"AWS_SHARED_CREDENTIALS_FILE": os.DevNull,
	} {
		if err := os.Setenv(key, value); err != nil {
			panic(err)
		}
	}

	m.Run()
}
