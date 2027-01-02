# Copyright 2023 The cert-manager Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

.PHONY: verify-modules
verify-modules: | $(NEEDS_CMREL)
	$(CMREL) validate-gomod --path $(shell pwd) --no-dummy-modules github.com/cert-manager/cert-manager/integration-tests

shared_verify_targets += verify-modules

.PHONY: verify-chart
verify-chart: $(bin_dir)/cert-manager-$(VERSION).tgz | $(NEEDS_CTR)
	DOCKER=$(CTR) ./hack/verify-chart-version.sh $<

.PHONY: verify-errexit
verify-errexit:
	./hack/verify-errexit.sh

shared_verify_targets += verify-errexit

.PHONY: generate-codegen
generate-codegen: | $(NEEDS_CLIENT-GEN) $(NEEDS_DEEPCOPY-GEN) $(NEEDS_INFORMER-GEN) $(NEEDS_LISTER-GEN) $(NEEDS_DEFAULTER-GEN) $(NEEDS_CONVERSION-GEN) $(NEEDS_OPENAPI-GEN) $(NEEDS_APPLYCONFIGURATION-GEN)
	./hack/k8s-codegen.sh \
		$(CLIENT-GEN) \
		$(DEEPCOPY-GEN) \
		$(INFORMER-GEN) \
		$(LISTER-GEN) \
		$(DEFAULTER-GEN) \
		$(CONVERSION-GEN) \
		$(OPENAPI-GEN) \
		$(APPLYCONFIGURATION-GEN)

shared_generate_targets_dirty += generate-codegen

gcp_infra_chart_dir := deploy/charts/infra/gcp

.PHONY: generate-helm-docs
generate-helm-docs: deploy/charts/cert-manager/README.template.md deploy/charts/cert-manager/values.yaml | $(NEEDS_HELM-TOOL)
	$(HELM-TOOL) inject \
		--header-search '^<!-- AUTO-GENERATED -->' \
		--footer-search '^<!-- /AUTO-GENERATED -->' \
		-i deploy/charts/cert-manager/values.yaml \
		-o deploy/charts/cert-manager/README.template.md
	$(HELM-TOOL) inject \
		--header-search '^<!-- AUTO-GENERATED -->' \
		--footer-search '^<!-- /AUTO-GENERATED -->' \
		-i $(gcp_infra_chart_dir)/values.yaml \
		-o $(gcp_infra_chart_dir)/README.md

shared_generate_targets += generate-helm-docs

.PHONY: generate-helm-schema
## Generate Helm chart schema.
## @category [shared] Generate/ Verify
generate-helm-schema: | $(NEEDS_HELM-TOOL) $(NEEDS_GOJQ)
	$(HELM-TOOL) schema -i deploy/charts/cert-manager/values.yaml | $(GOJQ) > deploy/charts/cert-manager/values.schema.json
	$(HELM-TOOL) schema -i $(gcp_infra_chart_dir)/values.yaml | $(GOJQ) > $(gcp_infra_chart_dir)/values.schema.json

shared_generate_targets += generate-helm-schema

.PHONY: verify-helm-values
## Verify Helm chart values using helm-tool.
## @category [shared] Generate/ Verify
verify-helm-values: | $(NEEDS_HELM-TOOL) $(NEEDS_GOJQ)
	$(HELM-TOOL) lint -i deploy/charts/cert-manager/values.yaml -d deploy/charts/cert-manager/templates -e deploy/charts/cert-manager/values.linter.exceptions
	$(HELM-TOOL) lint -i $(gcp_infra_chart_dir)/values.yaml -d $(gcp_infra_chart_dir)/templates -e $(gcp_infra_chart_dir)/values.linter.exceptions

shared_verify_targets += verify-helm-values

.PHONY: verify-helm-unittest
## Run Helm chart unit tests using helm-unittest.
## @category [shared] Generate/ Verify
verify-helm-unittest: | $(NEEDS_HELM-UNITTEST)
	$(HELM-UNITTEST) -f 'tests/**/*.yaml' deploy/charts/cert-manager
	$(HELM-UNITTEST) -f 'tests/**/*.yaml' $(gcp_infra_chart_dir)

shared_verify_targets += verify-helm-unittest

.PHONY: verify-gcp-infra-helm-lint
verify-gcp-infra-helm-lint: | $(NEEDS_HELM)
	$(HELM) lint --strict $(gcp_infra_chart_dir) -f $(gcp_infra_chart_dir)/ci/main-values.yaml

shared_verify_targets += verify-gcp-infra-helm-lint

.PHONY: update-helm-unittest-snapshots
## Update Helm chart unit test snapshots using helm-unittest.
## @category [shared] Generate/ Verify
update-helm-unittest-snapshots: | $(NEEDS_HELM-UNITTEST)
	$(HELM-UNITTEST) -u -f 'tests/**/*.yaml' deploy/charts/cert-manager

.PHONY: ci-presubmit
## Run all checks (but not Go tests) which should pass before any given pull
## request or change is merged.
##
## @category CI
ci-presubmit: verify

.PHONY: generate-all
## Update CRDs, code generation and licenses to the latest versions.
## This is provided as a convenience to run locally before creating a PR, to ensure
## that everything is up-to-date.
##
## @category Development
generate-all: generate
