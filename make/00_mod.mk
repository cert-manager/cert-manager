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

repo_name := github.com/cert-manager/cert-manager

# Helm chart versions are plain semver: the OCI tag and the packaged
# filename (cert-manager-<version>.tgz, as recorded in the provenance
# file) omit the leading "v" that VERSION carries for git tags and
# container image tags. Keep appVersion as $(VERSION) so the chart
# still defaults to the v-prefixed image tags. Recursive so it sees
# VERSION once the shared Makefile logic defines it, and defined here
# so make/ci.mk prerequisites (included before make/manifests.mk)
# expand it correctly.
CHART_VERSION = $(patsubst v%,%,$(VERSION))

include make/util.mk

# SOURCES contains all go files except those in $(bin_dir), the old bindir `bin`, or in
# the make dir.
# NB: we skip `bin/` since users might have a `bin` directory left over in repos they were
# using before the bin dir was renamed
SOURCES := $(call get-sources,cat -) go.mod go.sum

# SOURCE_DIRS contains all the directories that contain go files
SOURCE_DIRS := $(call get-sources,cut -d'/' -f2 | sort | uniq | tr '\n' ' ')

## GOBUILDPROCS is passed to GOMAXPROCS when running go build; if you're running
## make in parallel using "-jN" then you'll probably want to reduce the value
## of GOBUILDPROCS or else you could end up running N parallel invocations of
## go build, each of which will spin up as many threads as are available on your
## system.
## @category Build
GOBUILDPROCS ?=

include make/git.mk

## By default, we don't link Go binaries to the libc. In some case, you might
## want to build libc-linked binaries, in which case you can set this to "1".
## @category Build
CGO_ENABLED ?= 0

## This flag is passed to `go build` to enable Go experiments. It's empty by default
## @category Build
GOEXPERIMENT ?=  # empty by default

## Extra flags passed to 'go' when building. For example, use GOFLAGS=-v to turn on the
## verbose output.
## @category Build
GOFLAGS := -trimpath

## Extra linking flags passed to 'go' via '-ldflags' when building.
## @category Build
GOLDFLAGS := -w -s \
	-X github.com/cert-manager/cert-manager/pkg/util.AppVersion=$(VERSION) \
    -X github.com/cert-manager/cert-manager/pkg/util.AppGitCommit=$(GITCOMMIT)

golangci_lint_config := .golangci.yaml

GINKGO_VERSION ?= $(shell awk '/ginkgo\/v2/ {print $$2}' test/e2e/go.mod)

build_names := controller acmesolver webhook cainjector startupapicheck

go_controller_mod_dir := ./cmd/controller
go_acmesolver_mod_dir := ./cmd/acmesolver
go_webhook_mod_dir := ./cmd/webhook
go_cainjector_mod_dir := ./cmd/cainjector
go_startupapicheck_mod_dir := ./cmd/startupapicheck

crds_expression := or .Values.crds.enabled .Values.installCRDs

helm_chart_source_dir := deploy/charts/cert-manager
helm_labels_template_name := cert-manager.crd-labels
