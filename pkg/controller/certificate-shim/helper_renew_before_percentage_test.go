/*
Copyright 2027 The cert-manager Authors.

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

package shimhelper

import (
	"testing"

	cmapi "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
)

func TestTranslateAnnotationsRenewBeforePercentageRange(t *testing.T) {
	for _, value := range []string{"0", "-10", "100", "150"} {
		t.Run(value, func(t *testing.T) {
			crt := &cmapi.Certificate{}
			err := translateAnnotations(crt, map[string]string{
				cmapi.RenewBeforePercentageAnnotationKey: value,
			})
			if err == nil {
				t.Fatalf("translateAnnotations() with renew-before-percentage %q returned no error", value)
			}
		})
	}
}
