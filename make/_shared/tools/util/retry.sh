#!/usr/bin/env bash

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

set -o errexit
set -o nounset
set -o pipefail

# Runs the given command, retrying it up to 3 times in total with a growing
# delay. Used for "go install", which (unlike our curl downloads) has no retry
# of its own, so a single dropped connection to the module proxy or checksum
# database fails the whole build.

if [[ $# -eq 0 ]]; then
	echo "usage: $0 <command> [args...]"
	exit 1
fi

max_attempts=3

for ((attempt = 1; ; attempt++)); do
	if "$@"; then
		exit 0
	fi

	if ((attempt >= max_attempts)); then
		echo "Command failed after $attempt attempts: $*" >&2
		exit 1
	fi

	delay=$((attempt * 10))
	echo "Command failed (attempt $attempt of $max_attempts), retrying in ${delay}s: $*" >&2
	sleep "$delay"
done
