// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/util/yaml"
)

// TestSamplesAreValid validates deployment samples and shared dev ClusterConfig examples
// can be parsed and conform to the CRD schema. This ensures samples are always up-to-date
// with the API types and don't have typos or missing required fields.
func TestSamplesAreValid(t *testing.T) {
	// Build the scheme with all our types
	scheme := runtime.NewScheme()
	if err := breakglassv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatalf("Failed to add scheme: %v", err)
	}

	// Create a decoder for our types
	codecFactory := serializer.NewCodecFactory(scheme)
	decoder := codecFactory.UniversalDeserializer()

	// Find samples directory relative to this test file
	samplesDir := findSamplesDir(t)

	// Get all YAML files in the samples directory
	files, err := filepath.Glob(filepath.Join(samplesDir, "*.yaml"))
	if err != nil {
		t.Fatalf("Failed to glob samples: %v", err)
	}

	if len(files) == 0 {
		t.Fatalf("No sample files found in %s", samplesDir)
	}

	files = append(files, filepath.Join(samplesDir, "..", "dev", "resources", "crs", "cluster-configs-test.yaml"))
	t.Logf("Found %d sample/config fixtures", len(files))

	// Track validated resources by kind for coverage reporting
	validatedKinds := make(map[string]int)
	totalDocs := 0
	skippedDocs := 0

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatalf("Failed to read file: %v", err)
			}

			// Split multi-document YAML files
			docs := splitYAMLDocuments(t, data)

			for i, doc := range docs {
				totalDocs++

				// Skip empty documents
				if len(bytes.TrimSpace(doc)) == 0 {
					skippedDocs++
					continue
				}

				// Skip non-breakglass resources (e.g., Secrets, ConfigMaps in samples)
				if !isBreakglassResource(doc) {
					skippedDocs++
					continue
				}

				// Decode the object
				obj, gvk, err := decoder.Decode(doc, nil, nil)
				if err != nil {
					t.Errorf("Document %d: failed to decode: %v\nContent:\n%s", i+1, err, truncateForError(doc))
					continue
				}

				// Run validation based on type
				if err := validateDecodedObject(obj); err != nil {
					t.Errorf("Document %d (%s): validation failed: %v", i+1, gvk.Kind, err)
					continue
				}

				validatedKinds[gvk.Kind]++
				t.Logf("Document %d: successfully validated %s", i+1, gvk.Kind)
			}
		})
	}

	// Report coverage
	t.Logf("\n=== Sample Validation Summary ===")
	t.Logf("Total documents: %d", totalDocs)
	t.Logf("Skipped (non-breakglass): %d", skippedDocs)
	t.Logf("Validated resources by kind:")
	for kind, count := range validatedKinds {
		t.Logf("  - %s: %d", kind, count)
	}

	// Ensure we have samples for all CRD types
	requiredKinds := []string{
		"BreakglassEscalation",
		"BreakglassSession",
		"ClusterConfig",
		"IdentityProvider",
		"MailProvider",
		"DenyPolicy",
		"DebugSessionTemplate",
		"DebugPodTemplate",
		"DebugSession",
		"AuditConfig",
	}

	for _, kind := range requiredKinds {
		if validatedKinds[kind] == 0 {
			t.Errorf("Missing sample for CRD kind: %s", kind)
		}
	}
}

// findSamplesDir locates the config/samples directory relative to the test file
func findSamplesDir(t *testing.T) string {
	// Try relative paths from the test file location
	candidates := []string{
		"../../config/samples",    // From api/v1alpha1
		"../../../config/samples", // Fallback
		"./config/samples",        // From project root
		"../../config/samples",    // Another relative path
	}

	// Also try using the GOMOD to find project root
	if wd, err := os.Getwd(); err == nil {
		projectRoot := findProjectRoot(wd)
		if projectRoot != "" {
			candidates = append([]string{filepath.Join(projectRoot, "config", "samples")}, candidates...)
		}
	}

	for _, dir := range candidates {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			absDir, _ := filepath.Abs(dir)
			return absDir
		}
	}

	t.Fatalf("Could not find config/samples directory. Tried: %v", candidates)
	return ""
}

// findProjectRoot walks up the directory tree to find go.mod
func findProjectRoot(startDir string) string {
	dir := startDir
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// splitYAMLDocuments splits a multi-document YAML file into individual documents
func splitYAMLDocuments(t *testing.T, data []byte) [][]byte {
	var docs [][]byte
	reader := yaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))

	for {
		doc, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("Failed to read YAML document: %v", err)
		}
		docs = append(docs, doc)
	}

	return docs
}

// isBreakglassResource checks if a YAML document is a breakglass CRD
func isBreakglassResource(doc []byte) bool {
	// Quick check for our API group
	return bytes.Contains(doc, []byte("breakglass.t-caas.telekom.com"))
}

// validateDecodedObject runs validation on a decoded object
func validateDecodedObject(obj runtime.Object) error {
	switch o := obj.(type) {
	case *breakglassv1alpha1.BreakglassEscalation:
		result := breakglassv1alpha1.ValidateBreakglassEscalation(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.BreakglassSession:
		result := breakglassv1alpha1.ValidateBreakglassSession(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.ClusterConfig:
		result := ValidateClusterConfig(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.IdentityProvider:
		result := ValidateIdentityProvider(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.MailProvider:
		result := breakglassv1alpha1.ValidateMailProvider(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.DenyPolicy:
		result := breakglassv1alpha1.ValidateDenyPolicy(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.DebugSessionTemplate:
		result := breakglassv1alpha1.ValidateDebugSessionTemplate(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.DebugPodTemplate:
		result := breakglassv1alpha1.ValidateDebugPodTemplate(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.DebugSession:
		result := breakglassv1alpha1.ValidateDebugSession(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	case *breakglassv1alpha1.AuditConfig:
		result := breakglassv1alpha1.ValidateAuditConfig(o)
		if len(result.Errors) > 0 {
			return fmt.Errorf("validation errors: %v", result.Errors)
		}
	default:
		// Unknown type - just ensure it decoded successfully
		return nil
	}
	return nil
}

// truncateForError truncates content for error messages
func truncateForError(data []byte) string {
	s := string(data)
	lines := strings.Split(s, "\n")
	if len(lines) > 15 {
		return strings.Join(lines[:15], "\n") + "\n... (truncated)"
	}
	return s
}
