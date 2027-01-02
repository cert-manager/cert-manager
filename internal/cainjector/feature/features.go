/*
Copyright 2022 The cert-manager Authors.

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

// feature contains cainjector feature gate setup code. Do not import this
// package into any code that's shared with other components to prevent
// overwriting other component's feature gates, see i.e
// https://github.com/cert-manager/cert-manager/issues/6011
package feature

import (
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/component-base/featuregate"

	utilfeature "github.com/cert-manager/cert-manager/pkg/util/feature"
)

// see https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates/#feature-stages

const (
	// Copy & paste the following template when you add a new feature gate:
	// ========================== START TEMPLATE ==========================
	// Owner: @username
	//
	// FeatureName will enable XYZ feature.
	// Fill this section out with additional details about the feature.
	// FeatureName featuregate.Feature = "FeatureName"
	// =========================== END TEMPLATE ===========================

	// Owner: @inteon
	// Flag deprecated: v1.21
	//
	// ServerSideApply is deprecated and has no effect in cainjector.
	// It is kept only for backward compatibility so existing configurations
	// using this feature gate do not fail with an unrecognized feature gate error.
	ServerSideApply featuregate.Feature = "ServerSideApply"

	// Owner: @ThatsMrTalbot
	//
	// CAInjectorMerging changes the ca-injector to merge new certs in instead
	// of replacing them outright.
	CAInjectorMerging featuregate.Feature = "CAInjectorMerging"
)

func init() {
	utilruntime.Must(utilfeature.DefaultMutableFeatureGate.AddVersioned(cainjectorFeatureGates))
}

// cainjectorFeatureGates defines all feature gates for the cainjector component.
// To add a new feature, define a key for it above and add it here.
// To check whether a feature is enabled, use:
//
//	utilfeature.DefaultFeatureGate.Enabled(feature.FeatureName)
//
// Where utilfeature is github.com/cert-manager/cert-manager/pkg/util/feature.
//
// Each gate lists all its stages, oldest first, with the minor release that
// introduced each stage. To promote a gate, append a stage and keep the others.
var cainjectorFeatureGates = map[featuregate.Feature]featuregate.VersionedSpecs{
	CAInjectorMerging: {
		{Version: version.MustParse("1.17"), Default: false, PreRelease: featuregate.Alpha},
		{Version: version.MustParse("1.19"), Default: true, PreRelease: featuregate.Beta},
		{Version: version.MustParse("1.21"), Default: true, PreRelease: featuregate.GA},
	},

	// NB: Deprecated + removed feature gates are kept here.
	// `featuregate.Deprecated` exists, but will cause the featuregate library
	// to emit its own warning when the gate is set:
	// > W...] Setting deprecated feature gate ServerSideApply=false. It will be removed in a future release.
	// So we have to set to Alpha to avoid that. `PreAlpha` also exists, but
	// setting a PreAlpha gate is an error.

	// If we simply remove the gate from here, then anyone still setting it will
	// see an error and the cainjector will enter CrashLoopBackOff:
	// > E...] "error executing command" err="failed to set feature gates from initial flags-based config: unrecognized feature gate: ServerSideApply" logger="cert-manager"
	// So we leave it here, set to alpha.
	ServerSideApply: {
		{Version: version.MustParse("1.12"), Default: false, PreRelease: featuregate.Alpha},
	},
}
