// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"maps"
	"slices"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
)

// The API module checks template syntax with a list of function names instead
// of importing sprig. The list must match the renderer: a missing name rejects
// templates that would render, an extra one admits templates that fail to
// render. toYaml, fromYaml and resourceQuantity are the exception: the check
// accepted them before the list existed, though the renderer lacks them.
func TestTemplateSyntaxKnowsRendererFunctions(t *testing.T) {
	want := slices.Collect(maps.Keys(NewTemplateRenderer().buildFuncMap()))
	want = append(want, "toYaml", "fromYaml", "resourceQuantity")
	slices.Sort(want)

	got := breakglassv1alpha1.TemplateSyntaxFunctionNames()
	slices.Sort(got)
	if len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Errorf("api/v1alpha1/template_functions.go lists a name twice")
	}

	for _, name := range want {
		if _, found := slices.BinarySearch(got, name); !found {
			t.Errorf("the renderer provides %q: add it to api/v1alpha1/template_functions.go", name)
		}
	}
	for _, name := range got {
		if _, found := slices.BinarySearch(want, name); !found {
			t.Errorf("the renderer does not provide %q: remove it from api/v1alpha1/template_functions.go", name)
		}
	}
}
