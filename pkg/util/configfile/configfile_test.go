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

package configfile

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/cert-manager/cert-manager/pkg/webhook/configfile"
)

func TestFSLoader_Load(t *testing.T) {
	expectedFilename := filepath.FromSlash("/path/to/config/file")
	const kubeConfigPath = "path/to/kubeconfig/file"

	webhookConfig := configfile.New()

	loader, err := NewConfigurationFSLoader(func(filename string) ([]byte, error) {
		if filename != expectedFilename {
			t.Fatalf("unexpected filename %q passed to ReadFile", filename)
			return nil, fmt.Errorf("unexpected filename %q", filename)
		}
		return fmt.Appendf(nil, `apiVersion: webhook.config.cert-manager.io/v1alpha1
kind: WebhookConfiguration
kubeConfig: %s`, kubeConfigPath), nil
	}, expectedFilename)
	if err != nil {
		t.Fatal(err)
	}

	if err := loader.Load(webhookConfig); err != nil {
		t.Fatal(err)
	}

	// the config loader will force paths to be 'absolute' if they are provided as relative.
	absKubeConfigPath := filepath.Join(filepath.Dir(expectedFilename), kubeConfigPath)
	if webhookConfig.Config.KubeConfig != absKubeConfigPath {
		t.Errorf("expected kubeConfig to be set to %q but got %q", absKubeConfigPath, webhookConfig.Config.KubeConfig)
	}
}

func TestFSLoaderRelativeFilename(t *testing.T) {
	filename := filepath.Join("config", "webhook.yaml")
	loader, err := NewConfigurationFSLoader(func(path string) ([]byte, error) {
		if path != filename {
			t.Fatalf("read %q, want %q", path, filename)
		}
		return []byte(`apiVersion: webhook.config.cert-manager.io/v1alpha1
kind: WebhookConfiguration
kubeConfig: ../client/kubeconfig`), nil
	}, filename)
	if err != nil {
		t.Fatal(err)
	}

	cfg := configfile.New()
	if err := loader.Load(cfg); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Abs(filepath.Join("client", "kubeconfig"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Config.KubeConfig; got != want {
		t.Errorf("kubeConfig = %q, want %q", got, want)
	}
}
