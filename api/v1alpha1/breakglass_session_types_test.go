/*
Copyright 2026.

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

package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBreakglassSessionSetCondition(t *testing.T) {
	bs := &BreakglassSession{}
	cond := metav1.Condition{Type: "Ready", Status: metav1.ConditionTrue}
	bs.SetCondition(cond)
	if len(bs.Status.Conditions) != 1 {
		t.Fatalf("expected 1 condition, got %d", len(bs.Status.Conditions))
	}
	bs.SetCondition(metav1.Condition{Type: "Ready", Status: metav1.ConditionFalse})
	got := bs.GetCondition("Ready")
	if got == nil || got.Status != metav1.ConditionFalse {
		t.Fatalf("expected Ready condition to be updated, got %#v", got)
	}
}

func TestBreakglassSessionGetConditionMissing(t *testing.T) {
	bs := &BreakglassSession{}
	if bs.GetCondition("does-not-exist") != nil {
		t.Fatal("expected missing condition to return nil")
	}
}
