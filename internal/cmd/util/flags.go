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

package util

import (
	"github.com/spf13/pflag"
)

// ResetSliceFlags empties all slice flags that have been set. pflag only
// replaces the value of a slice flag the first time it is set and appends after
// that. So before parsing the flags a second time, the slices have to be emptied
// for the flags to override the values from the config file.
func ResetSliceFlags(fs *pflag.FlagSet) error {
	var err error
	fs.Visit(func(f *pflag.Flag) {
		if v, ok := f.Value.(pflag.SliceValue); ok && err == nil {
			err = v.Replace([]string{})
		}
	})
	return err
}
