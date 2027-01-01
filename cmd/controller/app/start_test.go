/*
Copyright 2021 The cert-manager Authors.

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

package app

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"testing"

	config "github.com/cert-manager/cert-manager/internal/apis/config/controller"
	"github.com/cert-manager/cert-manager/internal/controller/feature"
	"github.com/cert-manager/cert-manager/internal/test/testutil"
	internalvault "github.com/cert-manager/cert-manager/internal/vault"
	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
	"github.com/go-logr/logr"
	featuregatetesting "k8s.io/component-base/featuregate/testing"
	logsapi "k8s.io/component-base/logs/api/v1"

	"github.com/cert-manager/cert-manager/controller-binary/app/options"
)

func testCmdCommand(t *testing.T, tempDir string, yaml string, args func(string) []string) (*config.ControllerConfiguration, error) {
	var tempFilePath string

	func() {
		tempFile, err := os.CreateTemp(tempDir, "config-*.yaml")
		if err != nil {
			t.Error(err)
		}
		defer tempFile.Close()

		tempFilePath = tempFile.Name()

		if _, err := tempFile.WriteString(yaml); err != nil {
			t.Error(err)
		}
	}()

	var finalConfig *config.ControllerConfiguration

	if err := logsapi.ResetForTest(nil); err != nil {
		t.Error(err)
	}
	cmd := newServerCommand(t.Context(), func(ctx context.Context, cc *config.ControllerConfiguration) error {
		finalConfig = cc
		return nil
	}, args(tempFilePath))

	cmd.SetErr(io.Discard)
	cmd.SetOut(io.Discard)

	err := cmd.ExecuteContext(t.Context())
	return finalConfig, err
}

func TestFlagsAndConfigFile(t *testing.T) {
	type testCase struct {
		yaml      string
		args      func(string) []string
		expError  bool
		expConfig func(string) *config.ControllerConfiguration
	}

	configFromDefaults := func(
		fn func(string, *config.ControllerConfiguration),
	) func(string) *config.ControllerConfiguration {
		defaults, err := options.NewControllerConfiguration()
		if err != nil {
			t.Error(err)
		}
		return func(tempDir string) *config.ControllerConfiguration {
			fn(tempDir, defaults)
			return defaults
		}
	}

	tests := []testCase{
		{
			yaml: ``,
			args: func(tempFilePath string) []string {
				return []string{"--kubeconfig=valid"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.KubeConfig = "valid"
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
kubeConfig: "<invalid>"
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--kubeconfig=valid"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.KubeConfig = "valid"
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
kubeConfig: valid
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.KubeConfig = path.Join(tempDir, "valid")
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
ingressShimConfig: {}
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
ingressShimConfig: nil
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expError: true,
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
ingressShimConfig:
    defaultIssuerName: aaaa
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--default-issuer-kind=bbbb"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.IngressShimConfig.DefaultIssuerName = "aaaa"
				cc.IngressShimConfig.DefaultIssuerKind = "bbbb"
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
logging:
    verbosity: 2
    format: text
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.Logging.Verbosity = 2
				cc.Logging.Format = "text"
			}),
		},
		{
			yaml: `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
ingressShimConfig: {}
`,
			args: func(tempFilePath string) []string {
				return []string{"--config=" + tempFilePath, "--extra-certificate-annotations", "venafi.cert-manager.io/custom-fields"}
			},
			expConfig: configFromDefaults(func(tempDir string, cc *config.ControllerConfiguration) {
				cc.IngressShimConfig.ExtraCertificateAnnotations = []string{"venafi.cert-manager.io/custom-fields"}
			}),
		},
	}

	for i, tc := range tests {
		t.Run(fmt.Sprintf("test-%d", i), func(t *testing.T) {
			tempDir := t.TempDir()

			config, err := testCmdCommand(t, tempDir, tc.yaml, tc.args)
			if tc.expError != (err != nil) {
				if err == nil {
					t.Error("expected error, got nil")
				} else {
					t.Errorf("unexpected error: %v", err)
				}
			} else if !tc.expError {
				expConfig := tc.expConfig(tempDir)
				testutil.AssertEqual(t, expConfig, config)
			}
		})
	}
}

func TestConfigurePEMSizeLimits(t *testing.T) {
	// Create a discarding logger for tests
	log := logr.Discard()

	tests := []struct {
		name      string
		config    *config.ControllerConfiguration
		expectErr bool
		errMsg    string
	}{
		{
			name:      "nil configuration",
			config:    nil,
			expectErr: true,
			errMsg:    "controller configuration is nil",
		},
		{
			name: "valid configuration",
			config: &config.ControllerConfiguration{
				PEMSizeLimitsConfig: config.PEMSizeLimitsConfig{
					MaxCertificateSize: 6500,
					MaxPrivateKeySize:  13000,
					MaxChainLength:     10,
					MaxBundleSize:      330000,
				},
			},
			expectErr: false,
		},
		{
			name: "zero certificate size",
			config: &config.ControllerConfiguration{
				PEMSizeLimitsConfig: config.PEMSizeLimitsConfig{
					MaxCertificateSize: 0,
					MaxPrivateKeySize:  13000,
					MaxChainLength:     10,
					MaxBundleSize:      330000,
				},
			},
			expectErr: true,
			errMsg:    "maxCertificateSize must be greater than 0, got 0",
		},
		{
			name: "certificate size larger than bundle size",
			config: &config.ControllerConfiguration{
				PEMSizeLimitsConfig: config.PEMSizeLimitsConfig{
					MaxCertificateSize: 400000,
					MaxPrivateKeySize:  13000,
					MaxChainLength:     10,
					MaxBundleSize:      330000,
				},
			},
			expectErr: true,
			errMsg:    "maxCertificateSize (400000) must not be larger than maxBundleSize (330000)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := configurePEMSizeLimits(tt.config, log)

			if tt.expectErr {
				if err == nil {
					t.Errorf("expected error containing %q, got nil", tt.errMsg)
					return
				}
				if tt.errMsg != "" && err.Error() != tt.errMsg {
					t.Errorf("expected error %q, got %q", tt.errMsg, err.Error())
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestVaultTokenCacheFollowsFeatureGate(t *testing.T) {
	featuregatetesting.SetFeatureGateDuringTest(t, utilfeature.DefaultMutableFeatureGate, feature.VaultTokenCache, false)
	t.Cleanup(internalvault.DisableTokenCache)

	run := func(t *testing.T, yaml string, args func(string) []string) {
		t.Helper()
		if err := utilfeature.DefaultMutableFeatureGate.SetFromMap(map[string]bool{
			string(feature.VaultTokenCache): false,
		}); err != nil {
			t.Fatal(err)
		}
		internalvault.DisableTokenCache()

		if _, err := testCmdCommand(t, t.TempDir(), yaml, args); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("default off", func(t *testing.T) {
		run(t, "", func(string) []string {
			return []string{"--kubeconfig=valid"}
		})
		if internalvault.TokenCacheEnabled() {
			t.Fatal("cache enabled with VaultTokenCache off")
		}
	})

	t.Run("flag on", func(t *testing.T) {
		run(t, "", func(string) []string {
			return []string{"--kubeconfig=valid", "--feature-gates=VaultTokenCache=true"}
		})
		if !internalvault.TokenCacheEnabled() {
			t.Fatal("cache disabled with VaultTokenCache on")
		}
	})

	t.Run("config file on", func(t *testing.T) {
		run(t, `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
featureGates:
  VaultTokenCache: true
`, func(configPath string) []string {
			return []string{"--kubeconfig=valid", "--config=" + configPath}
		})
		if !internalvault.TokenCacheEnabled() {
			t.Fatal("cache disabled when the config file enables VaultTokenCache")
		}
	})

	t.Run("flag overrides config file", func(t *testing.T) {
		run(t, `
apiVersion: controller.config.cert-manager.io/v1alpha1
kind: ControllerConfiguration
featureGates:
  VaultTokenCache: true
`, func(configPath string) []string {
			return []string{"--kubeconfig=valid", "--config=" + configPath, "--feature-gates=VaultTokenCache=false"}
		})
		if internalvault.TokenCacheEnabled() {
			t.Fatal("cache stayed enabled after the flag turned VaultTokenCache off")
		}
	})
}
