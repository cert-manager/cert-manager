# Copyright 2026 The cert-manager Authors.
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

.PHONY: verify-pinact
## Verify all actions have pinned digests with matching version comment
## @category [shared] Generate/ Verify
verify-pinact: | $(NEEDS_PINACT)
	$(PINACT) run --check --verify-comment

shared_verify_targets += verify-pinact

.PHONY: fix-pinact
## Fix all actions have pinned digests with matching version comment
## @category [shared] Generate/ Verify
fix-pinact: | $(NEEDS_PINACT)
	$(PINACT) run --fix --verify-comment

# The files and directories that zizmor audits. Given a directory, zizmor
# audits the workflows in its .github/workflows directory.
zizmor_inputs ?= .
# Findings below this severity are not reported and do not fail the target.
# One of: informational, low, medium, high.
zizmor_min_severity ?= high

# --offline skips the audits that call the GitHub API, so that the result does
# not depend on the network or on whether a GitHub token is set.
zizmor_flags := --offline --no-progress --min-severity $(zizmor_min_severity)

.PHONY: verify-zizmor
## Verify GitHub Actions workflows have no security findings
## @category [shared] Generate/ Verify
verify-zizmor: | $(NEEDS_ZIZMOR)
	$(ZIZMOR) $(zizmor_flags) $(zizmor_inputs)

shared_verify_targets += verify-zizmor

.PHONY: fix-zizmor
## Fix security findings in GitHub Actions workflows, where zizmor has a fix.
## Review the changes: a workflow that pushes with the checkout token needs it
## to persist.
## @category [shared] Generate/ Verify
fix-zizmor: | $(NEEDS_ZIZMOR)
	$(ZIZMOR) $(zizmor_flags) --fix=all $(zizmor_inputs)

# Only repositories in the cert-manager organization get the shared workflows.
# Other repositories, including private ones, can use the rest of this module
# without having their own workflows overwritten or deleted.
ifneq (,$(filter github.com/cert-manager/%,$(repo_name)))

gh_workflows_base_dir := $(dir $(lastword $(MAKEFILE_LIST)))base

.PHONY: generate-gh-workflows
## Generate the shared GitHub Actions workflows in the repository
## @category [shared] Generate/ Verify
generate-gh-workflows:
	cp -r $(gh_workflows_base_dir)/. ./
	# TODO: Remove when cert-manager/cert-manager uses scorecards.yaml
	rm -f ./.github/workflows/scorecards.yml

shared_generate_targets += generate-gh-workflows

endif # github.com/cert-manager/%
