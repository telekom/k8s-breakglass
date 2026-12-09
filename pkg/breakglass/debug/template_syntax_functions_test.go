// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"fmt"
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
)

// The API module checks template syntax with a list of function names instead
// of importing sprig. Every function the renderer provides must be in it, or
// admission rejects templates that would render.
func TestTemplateSyntaxKnowsRendererFunctions(t *testing.T) {
	for name := range NewTemplateRenderer().buildFuncMap() {
		tmpl := &breakglassv1alpha1.DebugPodTemplate{Spec: breakglassv1alpha1.DebugPodTemplateSpec{
			TemplateString: "{{ if false }}{{ " + name + " }}{{ end }}",
		}}
		notDefined := fmt.Sprintf("function %q not defined", name)
		for _, err := range breakglassv1alpha1.ValidateDebugPodTemplate(tmpl).Errors {
			if strings.Contains(err.Error(), notDefined) {
				t.Errorf("%s: add it to api/v1alpha1/template_functions.go", err)
			}
		}
	}
}
