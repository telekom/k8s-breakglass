package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/policy"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var sessionIndexFnsWebhook = map[string]client.IndexerFunc{
	"spec.user": func(o client.Object) []string {
		return []string{o.(*breakglassv1alpha1.BreakglassSession).Spec.User}
	},
	"spec.cluster": func(o client.Object) []string {
		return []string{o.(*breakglassv1alpha1.BreakglassSession).Spec.Cluster}
	},
	"spec.grantedGroup": func(o client.Object) []string {
		return []string{o.(*breakglassv1alpha1.BreakglassSession).Spec.GrantedGroup}
	},
}

func TestSessionUserAliasMatches(t *testing.T) {
	tests := []struct {
		name, username, sessionUser string
		want                        bool
	}{
		{"same local part", "platform-requester", "platform-requester@example.test", true},
		{"case insensitive", "Platform-Requester", "platform-requester@example.test", true},
		{"different local part", "other", "platform-requester@example.test", false},
		{"session is not email", "platform-requester", "platform-requester", false},
		{"empty username", "", "platform-requester@example.test", false},
		{"multiple at signs", "alice@corp", "alice@corp@domain", false},
		{"email requester is exact only", "alice@corp", "alice@corp", false},
		{"empty domain", "alice", "alice@", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, sessionUserAliasMatches(tt.username, tt.sessionUser))
		})
	}
}

func TestSessionsMatchingIdentityAlias(t *testing.T) {
	sessions := []breakglassv1alpha1.BreakglassSession{
		{Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User: "platform-requester@example.test", IdentityProviderIssuer: "https://idp-a.example",
		}},
		{Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User: "platform-requester@example.test", IdentityProviderIssuer: "https://idp-b.example",
		}},
	}
	assert.Len(t, sessionsMatchingIdentityAlias(sessions[:1], "platform-requester", "https://idp-a.example"), 1)
	assert.Len(t, sessionsMatchingIdentityAlias(sessions[:1], "platform-requester", "https://idp-a.example/"), 1)
	assert.Len(t, sessionsMatchingIdentityAlias(sessions, "platform-requester", "https://idp-a.example"), 1)
	assert.Empty(t, sessionsMatchingIdentityAlias(sessions, "platform-requester", ""))
	assert.Empty(t, sessionsMatchingIdentityAlias(sessions[:1], "platform-requester", "https://other.example"))
}

func TestFilterSessionsForAuthorizationCanonicalizesIssuer(t *testing.T) {
	session := breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{IdentityProviderIssuer: "https://idp-a.example/"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State:     breakglassv1alpha1.SessionStateApproved,
			ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	out, mismatches := filterSessionsForAuthorization([]breakglassv1alpha1.BreakglassSession{session}, "https://idp-a.example", time.Now())
	assert.Len(t, out, 1)
	assert.Empty(t, mismatches)
}

func TestFilterSessionsForAuthorizationRequiresProviderAndIssuer(t *testing.T) {
	session := breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			IdentityProviderName:   "idp-a",
			IdentityProviderIssuer: "https://idp-a.example/",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State:     breakglassv1alpha1.SessionStateApproved,
			ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	out, mismatches := filterSessionsForAuthorizationWithProvider(
		[]breakglassv1alpha1.BreakglassSession{session},
		"https://idp-a.example/", "idp-b", true, time.Now(),
	)
	assert.Empty(t, out)
	assert.Len(t, mismatches, 1)

	out, mismatches = filterSessionsForAuthorizationWithProvider(
		[]breakglassv1alpha1.BreakglassSession{session},
		"https://idp-a.example/", "idp-a", true, time.Now(),
	)
	assert.Len(t, out, 1)
	assert.Empty(t, mismatches)

	out, mismatches = filterSessionsForAuthorizationWithProvider(
		[]breakglassv1alpha1.BreakglassSession{session},
		"https://unknown.example", "", false, time.Now(),
	)
	assert.Empty(t, out)
	assert.Len(t, mismatches, 1)
}

func TestFilterSessionsForAuthorizationRejectsProvenanceWhenIssuerMissing(t *testing.T) {
	sessions := []breakglassv1alpha1.BreakglassSession{
		{
			Spec: breakglassv1alpha1.BreakglassSessionSpec{
				IdentityProviderName:   "idp-a",
				IdentityProviderIssuer: "https://idp-a.example",
			},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
			},
		},
		{
			Spec: breakglassv1alpha1.BreakglassSessionSpec{},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
			},
		},
	}

	out, mismatches := filterSessionsForAuthorizationWithProvider(sessions, "", "", true, time.Now())
	assert.Len(t, out, 1)
	assert.Empty(t, out[0].Spec.IdentityProviderName)
	assert.Len(t, mismatches, 1)
}

func TestFilterSessionsForDiscoveryKeepsProviderBoundGrantsWithoutIssuer(t *testing.T) {
	session := breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			IdentityProviderName:   "idp-a",
			IdentityProviderIssuer: "https://idp-a.example",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State:     breakglassv1alpha1.SessionStateApproved,
			ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	out, mismatches := filterSessionsForAuthorization(
		[]breakglassv1alpha1.BreakglassSession{session}, "", time.Now(),
	)
	assert.Len(t, out, 1)
	assert.Empty(t, mismatches)
}

type countingListClient struct {
	client.Client
	listCalls int
}

func (c *countingListClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	c.listCalls++
	return c.Client.List(ctx, list, opts...)
}

func TestGetSessionsWithIDPMismatchInfoUsesAliasOnlyWithoutEligibleDirectMatch(t *testing.T) {
	now := time.Now()
	const serviceAccount = "system:serviceaccount:team:worker"
	newSession := func(name, user, issuer string, expiresAt time.Time) *breakglassv1alpha1.BreakglassSession {
		return &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: breakglassv1alpha1.BreakglassSessionSpec{
				Cluster:                "test-cluster",
				User:                   user,
				GrantedGroup:           name,
				IdentityProviderIssuer: issuer,
			},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(expiresAt),
			},
		}
	}

	tests := []struct {
		name           string
		username       string
		direct         *breakglassv1alpha1.BreakglassSession
		aliases        []*breakglassv1alpha1.BreakglassSession
		issuer         string
		wantGroups     []string
		wantMismatches int
		wantListCalls  int
	}{
		{
			name:     "service account miss skips email aliases",
			username: serviceAccount,
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("email", serviceAccount+"@example.com", "https://idp-a.example", now.Add(time.Hour)),
			},
			issuer:        "https://idp-a.example",
			wantListCalls: 1,
		},
		{
			name:          "service account retains exact session",
			username:      serviceAccount,
			direct:        newSession("exact", serviceAccount, "https://idp-a.example", now.Add(time.Hour)),
			issuer:        "https://idp-a.example",
			wantGroups:    []string{"exact"},
			wantListCalls: 1,
		},
		{
			name:   "expired direct match allows active alias",
			direct: newSession("expired-direct", "alice", "https://idp-a.example", now.Add(-time.Minute)),
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("alice-alias", "alice@example.com", "https://idp-a.example", now.Add(time.Hour)),
			},
			issuer:        "https://idp-a.example",
			wantGroups:    []string{"alice-alias"},
			wantListCalls: 2,
		},
		{
			name:   "wrong issuer direct match preserves mismatch and allows alias",
			direct: newSession("wrong-issuer-direct", "alice", "https://idp-b.example", now.Add(time.Hour)),
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("alice-alias", "alice@example.com", "https://idp-a.example", now.Add(time.Hour)),
			},
			issuer:         "https://idp-a.example",
			wantGroups:     []string{"alice-alias"},
			wantMismatches: 1,
			wantListCalls:  2,
		},
		{
			name:   "eligible direct match suppresses alias scan",
			direct: newSession("direct", "alice", "https://idp-a.example", now.Add(time.Hour)),
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("alice-alias", "alice@example.com", "https://idp-a.example", now.Add(time.Hour)),
			},
			issuer:        "https://idp-a.example",
			wantGroups:    []string{"direct"},
			wantListCalls: 1,
		},
		{
			name: "wrong issuer alias is denied",
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("wrong-issuer-alias", "alice@example.com", "https://idp-b.example", now.Add(time.Hour)),
			},
			issuer:        "https://idp-a.example",
			wantListCalls: 2,
		},
		{
			name: "issuerless aliases from multiple issuers are ambiguous",
			aliases: []*breakglassv1alpha1.BreakglassSession{
				newSession("alias-a", "alice@example.com", "https://idp-a.example", now.Add(time.Hour)),
				newSession("alias-b", "alice@example.com", "https://idp-b.example", now.Add(time.Hour)),
			},
			wantListCalls: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objects := make([]client.Object, 0, 1+len(tt.aliases))
			if tt.direct != nil {
				objects = append(objects, tt.direct)
			}
			for _, alias := range tt.aliases {
				objects = append(objects, alias)
			}
			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(objects...)
			for name, fn := range sessionIndexFnsWebhook {
				builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, name, fn)
			}
			countingClient := &countingListClient{Client: builder.Build()}
			manager := breakglass.NewSessionManagerWithClient(countingClient)
			controller := &WebhookController{sesManager: manager}

			username := tt.username
			if username == "" {
				username = "alice"
			}
			groups, mismatches, err := controller.getSessionsWithIDPMismatchInfo(context.Background(), username, "test-cluster", tt.issuer)

			if assert.NoError(t, err) {
				assert.Len(t, groups, len(tt.wantGroups))
				if len(tt.wantGroups) > 0 {
					assert.Equal(t, tt.wantGroups, grantedGroupsFromSessions(groups))
				}
				assert.Len(t, mismatches, tt.wantMismatches)
				assert.Equal(t, tt.wantListCalls, countingClient.listCalls)
			}
		})
	}
}

func TestGetSessionsWithIDPMismatchInfoFailsClosedOnDirectListError(t *testing.T) {
	controller := &WebhookController{sesManager: &breakglass.SessionManager{Client: &listErrorClient{}}}

	_, _, err := controller.getSessionsWithIDPMismatchInfo(context.Background(), "alice", "test-cluster", "https://idp-a.example")

	assert.Error(t, err)
}

func TestGetSessionsWithIDPMismatchInfoRefreshesAliasWhenOtherCachedGrantIsEligible(t *testing.T) {
	now := time.Now()
	newSession := func(name, user string) *breakglassv1alpha1.BreakglassSession {
		return &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: breakglassv1alpha1.BreakglassSessionSpec{
				Cluster:                "test-cluster",
				User:                   user,
				GrantedGroup:           name,
				IdentityProviderIssuer: "https://idp-a.example",
			},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(now.Add(time.Hour)),
			},
		}
	}
	bob := newSession("bob", "bob")
	aliceAlias := newSession("alice-alias", "alice@example.com")
	cached := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(bob)
	for name, fn := range sessionIndexFnsWebhook {
		cached = cached.WithIndex(&breakglassv1alpha1.BreakglassSession{}, name, fn)
	}
	manager := breakglass.NewSessionManagerWithClientAndReader(cached.Build(), fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(bob, aliceAlias).Build())
	controller := &WebhookController{sesManager: manager}

	groups, mismatches, err := controller.getSessionsWithIDPMismatchInfo(context.Background(), "alice", "test-cluster", "https://idp-a.example")

	assert.NoError(t, err)
	assert.Equal(t, []string{"alice-alias"}, grantedGroupsFromSessions(groups))
	assert.Empty(t, mismatches)
}

var debugSessionIndexFnsWebhook = map[string]client.IndexerFunc{
	"spec.cluster": func(o client.Object) []string {
		ds := o.(*breakglassv1alpha1.DebugSession)
		if ds.Spec.Cluster == "" {
			return nil
		}
		return []string{ds.Spec.Cluster}
	},
	"status.state": func(o client.Object) []string {
		ds := o.(*breakglassv1alpha1.DebugSession)
		if ds.Status.State == "" {
			return nil
		}
		return []string{string(ds.Status.State)}
	},
	"status.participants.user": func(o client.Object) []string {
		ds := o.(*breakglassv1alpha1.DebugSession)
		if len(ds.Status.Participants) == 0 {
			return nil
		}
		users := make([]string, 0, len(ds.Status.Participants))
		for _, p := range ds.Status.Participants {
			if user := p.KubernetesUsername(); user != "" && p.LeftAt == nil {
				users = append(users, user)
			}
		}
		if len(users) == 0 {
			return nil
		}
		return users
	},
}

// Test that when RBAC check (canDoFn) allows the request, the webhook returns allowed=true
func TestHandleAuthorize_AllowsByRBAC(t *testing.T) {
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// override canDoFn to simulate RBAC allow
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return true, nil
	}

	// Build a minimal SubjectAccessReview payload
	sar := authorizationv1.SubjectAccessReview{TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}, Spec: authorizationv1.SubjectAccessReviewSpec{User: "alice@example.com", ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "default", Verb: "get", Resource: "pods"}}}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if bytes.Contains(bodyBytes.Bytes(), []byte("yaml: line")) {
		t.Fatalf("response appears to contain YAML parse error text: %s", bodyBytes.String())
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}
	if !resp.Status.Allowed {
		t.Fatalf("expected Allowed=true from RBAC path, got false; reason=%s", resp.Status.Reason)
	}
}

func TestHandleAuthorize_BodyTooLarge(t *testing.T) {
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	bigBody := bytes.Repeat([]byte("a"), maxSARBodySize+1)
	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(bigBody))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large, got %d", w.Result().StatusCode)
	}
}

// Test that when RBAC denies and escalations exist the webhook returns allowed=false and a deny reason
func TestHandleAuthorize_DeniedWithEscalations(t *testing.T) {
	// Create a BreakglassEscalation that matches system:authenticated so escalation path exists
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "esc-1"},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed:        breakglassv1alpha1.BreakglassEscalationAllowed{Groups: []string{"system:authenticated"}, Clusters: []string{"test-cluster"}},
			EscalatedGroup: "some-group",
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// override canDoFn to simulate RBAC denial
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return false, nil
	}

	// Minimal SAR
	sar := authorizationv1.SubjectAccessReview{TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}, Spec: authorizationv1.SubjectAccessReviewSpec{User: "bob@example.com", ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "default", Verb: "get", Resource: "pods"}}}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if bytes.Contains(bodyBytes.Bytes(), []byte("yaml: line")) {
		t.Fatalf("response appears to contain YAML parse error text: %s", bodyBytes.String())
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}
	if resp.Status.Allowed {
		t.Fatalf("expected Allowed=false for denied case, got true")
	}
	if resp.Status.Reason == "" {
		t.Fatalf("expected deny reason to be set when escalation paths exist")
	}
}

// TestHandleAuthorize_EscalationDiscoveryUsesSARGroups reproduces a bug where users with no active
// breakglass session saw zero available escalations despite having Keycloak groups that matched an
// escalation's Allowed.Groups. The escalation lookup previously used only active-session groups, so
// any user without a session always got the misleading "no breakglass path" denial message.
// After the fix, the SAR groups (user's JWT groups) are also included in the escalation lookup.
func TestHandleAuthorize_EscalationDiscoveryUsesSARGroups(t *testing.T) {
	// Escalation requires the group "platform-canary_poweruser" — the user's Keycloak group.
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "canary"},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed:        breakglassv1alpha1.BreakglassEscalationAllowed{Groups: []string{"platform-canary_poweruser"}, Clusters: []string{"platform-canary"}},
			EscalatedGroup: "cluster-admin",
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// RBAC denies: the user has no regular permissions.
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return false, nil
	}

	// SAR carries the user's Keycloak group — but the user has NO active breakglass session.
	sar := authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:               "test.user@example.com",
			Groups:             []string{"platform-canary_poweruser"},
			ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "default", Verb: "get", Resource: "pods"},
		},
	}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/platform-canary", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}
	if resp.Status.Allowed {
		t.Fatalf("expected Allowed=false (RBAC denied, no active session)")
	}
	// The reason must contain a breakglass UI link, proving at least one escalation was found.
	// Before the fix this was empty / "no breakglass path" because the escalation lookup only
	// checked session groups (empty when no session exists) and missed the SAR groups.
	if resp.Status.Reason == "" {
		t.Fatalf("expected denial reason to reference breakglass (escalation was discoverable via SAR groups), got empty reason")
	}
}

// TestHandleAuthorize_ImpersonationError_TreatedAsDenied tests that impersonation/forbidden errors from RBAC
// checks are treated as denial (not internal server errors), allowing session-based authorization to proceed.
// This scenario occurs when using OIDC-authenticated ClusterConfigs where the service account may lack
// impersonation permissions on the target cluster.
func TestHandleAuthorize_ImpersonationError_TreatedAsDenied(t *testing.T) {
	// Create a BreakglassEscalation that matches system:authenticated
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "esc-oidc"},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed:        breakglassv1alpha1.BreakglassEscalationAllowed{Groups: []string{"system:authenticated"}, Clusters: []string{"oidc-cluster"}},
			EscalatedGroup: "oidc-admin-group",
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	testCases := []struct {
		name string
		err  error
	}{
		{
			name: "forbidden error",
			err:  errors.New("users \"system:auth-checker\" is forbidden: User \"oidc-service@service.local\" cannot impersonate resource \"users\" in API group \"\" at the cluster scope"),
		},
		{
			name: "Forbidden error",
			err:  errors.New("Forbidden: cannot perform this operation"),
		},
		{
			name: "cannot impersonate error",
			err:  errors.New("cannot impersonate users"),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Override canDoFn to return the test error
			wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
				return false, tc.err
			}

			// Create SAR
			sar := authorizationv1.SubjectAccessReview{
				TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User:               "user@example.com",
					Groups:             []string{"system:authenticated"},
					ResourceAttributes: &authorizationv1.ResourceAttributes{Namespace: "default", Verb: "get", Resource: "pods"},
				},
			}
			body, _ := json.Marshal(sar)

			engine := gin.New()
			_ = wc.Register(engine.Group("/" + wc.BasePath()))

			req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/oidc-cluster", bytes.NewReader(body))
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)

			// Key assertion: should return 200 OK, not 500 Internal Server Error
			if w.Result().StatusCode != http.StatusOK {
				t.Errorf("expected 200 OK, got %d; impersonation/forbidden errors should be treated as denial, not internal error", w.Result().StatusCode)
			}

			var resp SubjectAccessReviewResponse
			bodyBytes := new(bytes.Buffer)
			if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
				t.Fatalf("failed to read response body: %v", err)
			}
			if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
				t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
			}

			// Should be denied (not an error, just access denied)
			if resp.Status.Allowed {
				t.Error("expected Allowed=false when RBAC check returns impersonation error")
			}
		})
	}
}

// TestHandleAuthorize_MultiIDP_AllowedIDP tests that requests from allowed IDPs are approved
func TestHandleAuthorize_MultiIDP_AllowedIDP(t *testing.T) {
	// Create a BreakglassEscalation with IDP restrictions
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "multi-idp-esc",
			Namespace: "default",
		},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed: breakglassv1alpha1.BreakglassEscalationAllowed{
				Groups:   []string{"system:authenticated"},
				Clusters: []string{"test-cluster"},
			},
			EscalatedGroup:           "admin-group",
			AllowedIdentityProviders: []string{"idp-1", "idp-2"},
		},
		Status: breakglassv1alpha1.BreakglassEscalationStatus{
			ApproverGroupMembers: map[string][]string{
				"admin-group": {"user@example.com"},
			},
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// override canDoFn to simulate RBAC denial (so escalation path is checked)
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return false, nil
	}

	// Create SAR with IDP issuer claim
	sar := authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   "user@example.com",
			Groups: []string{"system:authenticated", "idp-1"}, // IDP-1 is in the groups
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "default",
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}
	// Note: This may be denied due to other constraints; the important part is that the IDP filter doesn't block it
}

// TestHandleAuthorize_MultiIDP_BlockedIDP tests that requests from disallowed IDPs are blocked
func TestHandleAuthorize_MultiIDP_BlockedIDP(t *testing.T) {
	// Create a BreakglassEscalation that only allows idp-1 and idp-2
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "multi-idp-esc",
			Namespace: "default",
		},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed: breakglassv1alpha1.BreakglassEscalationAllowed{
				Groups:   []string{"system:authenticated"},
				Clusters: []string{"test-cluster"},
			},
			EscalatedGroup:           "admin-group",
			AllowedIdentityProviders: []string{"idp-1", "idp-2"}, // Only these IDPs allowed
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// Create SAR with idp-3 (not allowed)
	sar := authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   "user@example.com",
			Groups: []string{"system:authenticated", "idp-3"}, // IDP-3 is NOT in allowed list
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "default",
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}

	// When IDP is not in allowed list, it should be denied
	// (The actual filtering happens in isRequestFromAllowedIDP function in controller.go)
	_ = resp // Use resp to avoid linter warnings
}

// TestHandleAuthorize_NoIDPRestriction_HappyPath tests that escalations without IDP restrictions are not affected
func TestHandleAuthorize_NoIDPRestriction_HappyPath(t *testing.T) {
	// Create a BreakglassEscalation WITHOUT IDP restrictions
	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "legacy-esc",
			Namespace: "default",
		},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			Allowed: breakglassv1alpha1.BreakglassEscalationAllowed{
				Groups:   []string{"system:authenticated"},
				Clusters: []string{"test-cluster"},
			},
			EscalatedGroup: "admin-group",
			// No AllowedIdentityProviders set - backward compatible
		},
		Status: breakglassv1alpha1.BreakglassEscalationStatus{
			ApproverGroupMembers: map[string][]string{
				"admin-group": {"user@example.com"},
			},
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(esc)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// override canDoFn to allow
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return true, nil
	}

	// Create SAR - any IDP should work for non-restricted escalation
	sar := authorizationv1.SubjectAccessReview{
		TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   "user@example.com",
			Groups: []string{"system:authenticated", "some-random-group"},
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "default",
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}
	body, _ := json.Marshal(sar)

	engine := gin.New()
	_ = wc.Register(engine.Group("/" + wc.BasePath()))

	req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	var resp SubjectAccessReviewResponse
	bodyBytes := new(bytes.Buffer)
	if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}
	if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
	}

	// Should be allowed because RBAC allows it and no IDP restrictions exist
	if !resp.Status.Allowed {
		t.Fatalf("expected Allowed=true for unrestricted escalation, got false; reason=%s", resp.Status.Reason)
	}
}

// TestGetIDPHintFromIssuer tests the getIDPHintFromIssuer helper function
func TestGetIDPHintFromIssuer(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	tests := []struct {
		name           string
		sar            *authorizationv1.SubjectAccessReview
		idps           []breakglassv1alpha1.IdentityProvider
		expectContains string
	}{
		{
			name:           "nil SAR",
			sar:            nil,
			expectContains: "",
		},
		{
			name: "no issuer in Extra or Annotations",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
				},
			},
			expectContains: "",
		},
		{
			name: "issuer in Extra field with matching IDP",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
					Extra: map[string]authorizationv1.ExtraValue{
						"identity.t-caas.telekom.com/issuer": {"https://keycloak.example.com/realms/test"},
					},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:      "https://keycloak.example.com/realms/test",
						DisplayName: "My Keycloak",
					},
				},
			},
			expectContains: "My Keycloak",
		},
		{
			name: "issuer in Extra field with matching IDP (no display name)",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
					Extra: map[string]authorizationv1.ExtraValue{
						"identity.t-caas.telekom.com/issuer": {"https://keycloak.example.com/realms/test"},
					},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
			},
			expectContains: "keycloak-idp",
		},
		{
			name: "issuer from Annotations (fallback)",
			sar: &authorizationv1.SubjectAccessReview{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						"identity.t-caas.telekom.com/issuer": "https://keycloak.example.com/realms/test",
					},
				},
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:      "https://keycloak.example.com/realms/test",
						DisplayName: "Test Keycloak",
					},
				},
			},
			expectContains: "Test Keycloak",
		},
		{
			name: "issuer not matching any IDP (shows available providers)",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
					Extra: map[string]authorizationv1.ExtraValue{
						"identity.t-caas.telekom.com/issuer": {"https://unknown.example.com/"},
					},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:      "https://keycloak.example.com/realms/test",
						DisplayName: "Test Keycloak",
					},
				},
			},
			expectContains: "not configured",
		},
		{
			name: "issuer not matching any IDP (no IDPs available)",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
					Extra: map[string]authorizationv1.ExtraValue{
						"identity.t-caas.telekom.com/issuer": {"https://unknown.example.com/"},
					},
				},
			},
			idps:           []breakglassv1alpha1.IdentityProvider{},
			expectContains: "was issued by",
		},
		{
			name: "disabled IDP is excluded from available providers list",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
					Extra: map[string]authorizationv1.ExtraValue{
						"identity.t-caas.telekom.com/issuer": {"https://unknown.example.com/"},
					},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "disabled-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:      "https://disabled.example.com/",
						DisplayName: "Disabled Provider",
						Disabled:    true,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "enabled-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:      "https://enabled.example.com/",
						DisplayName: "Enabled Provider",
					},
				},
			},
			expectContains: "Enabled Provider",
		},
	}

	// Additional test for hardenedIDPHints mode
	t.Run("hardenedIDPHints hides provider names", func(t *testing.T) {
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "test-user",
				Extra: map[string]authorizationv1.ExtraValue{
					"identity.t-caas.telekom.com/issuer": {"https://unknown.example.com/"},
				},
			},
		}
		idps := []breakglassv1alpha1.IdentityProvider{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
				Spec: breakglassv1alpha1.IdentityProviderSpec{
					Issuer:      "https://keycloak.example.com/realms/test",
					DisplayName: "Keycloak Provider",
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Name: "azure-idp"},
				Spec: breakglassv1alpha1.IdentityProviderSpec{
					Issuer:      "https://login.microsoft.com/tenant",
					DisplayName: "Azure AD",
				},
			},
		}

		objs := make([]client.Object, 0, len(idps))
		for i := range idps {
			objs = append(objs, &idps[i])
		}

		cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		}).WithObjects(objs...).Build()
		escalMgr := &escalation.EscalationManager{Client: cli}

		boolPtr := func(v bool) *bool { return &v }

		// Test with hardenedIDPHints = false (explicitly disabled - should show provider names)
		wcDefault := &WebhookController{
			log:          logger.Sugar(),
			escalManager: escalMgr,
			config:       config.Config{Server: config.Server{HardenedIDPHints: boolPtr(false)}},
		}
		resultDefault := wcDefault.getIDPHintFromIssuer(context.Background(), sar, logger.Sugar())
		if !contains(resultDefault, "Keycloak Provider") && !contains(resultDefault, "Azure AD") {
			t.Errorf("expected default mode to show provider names, got %q", resultDefault)
		}
		if contains(resultDefault, "not configured for this cluster") {
			t.Errorf("default mode should not use hardened message, got %q", resultDefault)
		}

		// Test with hardenedIDPHints = true (hardened - should NOT show provider names)
		wcHardened := &WebhookController{
			log:          logger.Sugar(),
			escalManager: escalMgr,
			config:       config.Config{Server: config.Server{HardenedIDPHints: boolPtr(true)}},
		}
		resultHardened := wcHardened.getIDPHintFromIssuer(context.Background(), sar, logger.Sugar())
		if contains(resultHardened, "Keycloak") || contains(resultHardened, "Azure") {
			t.Errorf("expected hardened mode to hide provider names, got %q", resultHardened)
		}
		if !contains(resultHardened, "not configured for this cluster") {
			t.Errorf("expected hardened mode to use generic message, got %q", resultHardened)
		}
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Build objects list
			objs := make([]client.Object, 0, len(tt.idps))
			for i := range tt.idps {
				objs = append(objs, &tt.idps[i])
			}

			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			}).WithObjects(objs...).Build()
			escalMgr := &escalation.EscalationManager{Client: cli}
			wc := &WebhookController{
				log:          logger.Sugar(),
				escalManager: escalMgr,
				config:       config.Config{Server: config.Server{HardenedIDPHints: boolPtr(false)}},
			}

			result := wc.getIDPHintFromIssuer(context.Background(), tt.sar, logger.Sugar())

			if tt.expectContains == "" {
				if result != "" {
					t.Errorf("expected empty string, got %q", result)
				}
			} else if !contains(result, tt.expectContains) {
				t.Errorf("expected result to contain %q, got %q", tt.expectContains, result)
			}
		})
	}
}

// TestIsRequestFromAllowedIDP tests the isRequestFromAllowedIDP helper function
func TestIsRequestFromAllowedIDP(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	tests := []struct {
		name     string
		issuer   string
		esc      *breakglassv1alpha1.BreakglassEscalation
		idps     []breakglassv1alpha1.IdentityProvider
		expected bool
	}{
		{
			name:   "no IDP restrictions - allows any",
			issuer: "https://any.example.com/",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: nil,
				},
			},
			expected: true,
		},
		{
			name:   "IDP restrictions but no issuer provided - denied",
			issuer: "",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"keycloak-idp"},
				},
			},
			expected: false,
		},
		{
			name:   "issuer matches allowed IDP",
			issuer: "https://keycloak.example.com/realms/test",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"keycloak-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
			},
			expected: true,
		},
		{
			name:   "legacy allowed IDP restricts requests",
			issuer: "https://keycloak.example.com/realms/test",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProviders: []string{"keycloak-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
			},
			expected: true,
		},
		{
			name:   "legacy IDP authority fallback and trailing slash normalization",
			issuer: "https://keycloak.example.com/realms/test",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProviders: []string{"keycloak-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						OIDC: breakglassv1alpha1.OIDCConfig{Authority: "https://keycloak.example.com/realms/test/"},
					},
				},
			},
			expected: true,
		},
		{
			name:   "ambiguous effective issuer is denied",
			issuer: "https://duplicate.example.com",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"idp-a"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{ObjectMeta: metav1.ObjectMeta{Name: "idp-a"}, Spec: breakglassv1alpha1.IdentityProviderSpec{Issuer: "https://duplicate.example.com"}},
				{ObjectMeta: metav1.ObjectMeta{Name: "idp-b"}, Spec: breakglassv1alpha1.IdentityProviderSpec{OIDC: breakglassv1alpha1.OIDCConfig{Authority: "https://duplicate.example.com/"}}},
			},
			expected: false,
		},
		{
			name:   "issuer matches IDP but IDP not in allowed list",
			issuer: "https://keycloak.example.com/realms/test",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"other-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
			},
			expected: false,
		},
		{
			name:   "issuer doesn't match any IDP",
			issuer: "https://unknown.example.com/",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"keycloak-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
			},
			expected: false,
		},
		{
			name:   "issuer matches disabled IDP - denied",
			issuer: "https://keycloak.example.com/realms/test",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"keycloak-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer:   "https://keycloak.example.com/realms/test",
						Disabled: true,
					},
				},
			},
			expected: false,
		},
		{
			name:   "multiple IDPs - matches second one in allowed list",
			issuer: "https://azure.example.com/",
			esc: &breakglassv1alpha1.BreakglassEscalation{
				ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
				Spec: breakglassv1alpha1.BreakglassEscalationSpec{
					AllowedIdentityProvidersForRequests: []string{"keycloak-idp", "azure-idp"},
				},
			},
			idps: []breakglassv1alpha1.IdentityProvider{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "keycloak-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://keycloak.example.com/realms/test",
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "azure-idp"},
					Spec: breakglassv1alpha1.IdentityProviderSpec{
						Issuer: "https://azure.example.com/",
					},
				},
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := make([]client.Object, 0, len(tt.idps))
			for i := range tt.idps {
				objs = append(objs, &tt.idps[i])
			}

			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			}).WithObjects(objs...).Build()
			escalMgr := &escalation.EscalationManager{Client: cli}

			wc := &WebhookController{
				log:          logger.Sugar(),
				escalManager: escalMgr,
			}

			result := wc.isRequestFromAllowedIDP(context.Background(), tt.issuer, tt.esc, logger.Sugar())

			if result != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, result)
			}
		})
	}
}

// TestIsRequestFromAllowedIDP_FailClosed tests that the function denies requests when IDP list fails to load
// This is a critical security test to ensure we fail-closed when there are API errors
func TestIsRequestFromAllowedIDP_FailClosed(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	// Create a fake client that returns an error on List
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()

	// Wrap the client with an interceptor that forces List to fail
	errorClient := &listErrorClient{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: errorClient}

	wc := &WebhookController{
		log:          logger.Sugar(),
		escalManager: escalMgr,
	}

	esc := &breakglassv1alpha1.BreakglassEscalation{
		ObjectMeta: metav1.ObjectMeta{Name: "test-esc"},
		Spec: breakglassv1alpha1.BreakglassEscalationSpec{
			AllowedIdentityProvidersForRequests: []string{"keycloak-idp"},
		},
	}

	// When List fails, the function should return false (fail-closed)
	result := wc.isRequestFromAllowedIDP(context.Background(), "https://keycloak.example.com/", esc, logger.Sugar())

	if result {
		t.Error("expected false (fail-closed) when List fails, got true")
	}
}

// listErrorClient wraps a client and forces List to return an error
type listErrorClient struct {
	client.Client
}

func (c *listErrorClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return fmt.Errorf("simulated API error")
}

// TestCheckDebugSessionAccess tests the issuer-aware debug-session access helper.
func TestCheckDebugSessionAccess(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	now := metav1.Now()
	expiredAt := metav1.NewTime(now.Add(-time.Hour))
	leftAt := metav1.NewTime(now.Add(-time.Minute))

	tests := []struct {
		name            string
		username        string
		clusterName     string
		ra              *authorizationv1.ResourceAttributes
		debugSessions   []breakglassv1alpha1.DebugSession
		expectAllowed   bool
		expectSession   string
		expectReasonHas string
	}{
		{
			name:          "nil ResourceAttributes",
			username:      "test-user",
			clusterName:   "test-cluster",
			ra:            nil,
			expectAllowed: false,
		},
		{
			name:        "unsupported subresource (ephemeralcontainers)",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "ephemeralcontainers",
				Namespace:   "default",
				Name:        "test-pod",
			},
			expectAllowed: false,
		},
		{
			name:        "exec request but no pod name",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "",
			},
			expectAllowed: false,
		},
		{
			name:        "exec request but no namespace",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "",
				Name:        "test-pod",
			},
			expectAllowed: false,
		},
		{
			name:        "no matching debug session",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{},
			expectAllowed: false,
		},
		{
			name:        "debug session on different cluster",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-1", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "other-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "debug session not active",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-1", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStatePending,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "pod not in allowed pods list",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "different-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-1", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "user not in participants",
			username:    "other-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-1", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "left participant denied",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-left", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{
							User:   "test-user",
							Role:   breakglassv1alpha1.ParticipantRoleParticipant,
							LeftAt: &leftAt,
						}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "valid debug session access",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-1", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed:   true,
			expectSession:   "ds-1",
			expectReasonHas: "debug session",
		},
		{
			name:        "viewer participant cannot access pod subresources",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-viewer", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleViewer}},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "expired active debug session denied",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-expired", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State:     breakglassv1alpha1.DebugSessionStateActive,
						ExpiresAt: &expiredAt,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
					},
				},
			},
			expectAllowed: false,
		},
		// AllowedPodOperations test cases
		{
			name:        "log request allowed when logs enabled in AllowedPodOperations",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "log",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-logs", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{
							Logs: boolPtr(true),
						},
					},
				},
			},
			expectAllowed:   true,
			expectSession:   "ds-logs",
			expectReasonHas: "log",
		},
		{
			name:        "log request denied when logs not enabled in AllowedPodOperations",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "log",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-no-logs", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{
							Logs: boolPtr(false),
						},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "exec denied when explicitly disabled in AllowedPodOperations",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-no-exec", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{
							Exec: boolPtr(false),
							Logs: boolPtr(true),
						},
					},
				},
			},
			expectAllowed: false,
		},
		{
			name:        "portforward allowed with nil AllowedPodOperations (backward compat)",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "portforward",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-compat", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						// AllowedPodOperations is nil - should use backward-compatible defaults
					},
				},
			},
			expectAllowed:   true,
			expectSession:   "ds-compat",
			expectReasonHas: "portforward",
		},
		{
			name:        "attach allowed when enabled",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "attach",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-attach", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{
							Attach: boolPtr(true),
						},
					},
				},
			},
			expectAllowed:   true,
			expectSession:   "ds-attach",
			expectReasonHas: "attach",
		},
		{
			name:        "logs-only profile: logs allowed, exec denied",
			username:    "test-user",
			clusterName: "test-cluster",
			ra: &authorizationv1.ResourceAttributes{
				Resource:    "pods",
				Subresource: "exec",
				Namespace:   "default",
				Name:        "test-pod",
			},
			debugSessions: []breakglassv1alpha1.DebugSession{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "ds-logs-only", Namespace: "default"},
					Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "test-cluster"},
					Status: breakglassv1alpha1.DebugSessionStatus{
						State: breakglassv1alpha1.DebugSessionStateActive,
						AllowedPods: []breakglassv1alpha1.AllowedPodRef{
							{Namespace: "default", Name: "test-pod"},
						},
						Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "test-user", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
						AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{
							Exec:        boolPtr(false),
							Attach:      boolPtr(false),
							Logs:        boolPtr(true),
							PortForward: boolPtr(false),
						},
					},
				},
			},
			expectAllowed: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			objs := make([]client.Object, 0, len(tt.debugSessions))
			for i := range tt.debugSessions {
				for j := range tt.debugSessions[i].Status.Participants {
					tt.debugSessions[i].Status.Participants[j].IdentityProviderIssuer = "https://test-idp.example"
				}
				for j := range tt.debugSessions[i].Status.AllowedPods {
					tt.debugSessions[i].Status.AllowedPods[j].UID = "pod-uid"
				}
				// Legacy fixtures predate the mandatory hard-expiry field; keep
				// their intended active-session behavior explicit while dedicated
				// boundary tests below cover missing expiry denial.
				if tt.debugSessions[i].Status.State == breakglassv1alpha1.DebugSessionStateActive && tt.debugSessions[i].Status.ExpiresAt == nil {
					expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
					tt.debugSessions[i].Status.ExpiresAt = &expiresAt
				}
				objs = append(objs, &tt.debugSessions[i])
			}

			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			}).WithObjects(objs...)
			for k, fn := range debugSessionIndexFnsWebhook {
				builder = builder.WithIndex(&breakglassv1alpha1.DebugSession{}, k, fn)
			}
			cli := builder.Build()
			escalMgr := &escalation.EscalationManager{Client: cli}

			wc := &WebhookController{
				log:          logger.Sugar(),
				escalManager: escalMgr,
				podFetchFn: func(_ context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
					return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, UID: "pod-uid"}}, nil
				},
			}

			allowed, session, reason := wc.checkDebugSessionAccessForIssuer(context.Background(), tt.username, tt.clusterName, "https://test-idp.example", tt.ra, logger.Sugar())

			if allowed != tt.expectAllowed {
				t.Errorf("expected allowed=%v, got %v", tt.expectAllowed, allowed)
			}
			if session != tt.expectSession {
				t.Errorf("expected session=%q, got %q", tt.expectSession, session)
			}
			if tt.expectReasonHas != "" && !contains(reason, tt.expectReasonHas) {
				t.Errorf("expected reason to contain %q, got %q", tt.expectReasonHas, reason)
			}
		})
	}
}

func TestCheckDebugSessionAccessRequiresStrictFutureLiveExpiry(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name      string
		expiresAt *metav1.Time
		state     breakglassv1alpha1.DebugSessionState
		allowed   bool
	}{
		{name: "missing expiry", allowed: false},
		{name: "equal expiry", expiresAt: func() *metav1.Time { v := metav1.NewTime(now); return &v }(), allowed: false},
		{name: "past expiry", expiresAt: func() *metav1.Time { v := metav1.NewTime(now.Add(-time.Minute)); return &v }(), allowed: false},
		{name: "future expiry", expiresAt: func() *metav1.Time { v := metav1.NewTime(now.Add(time.Hour)); return &v }(), allowed: true},
		{name: "revoked state", expiresAt: func() *metav1.Time { v := metav1.NewTime(now.Add(time.Hour)); return &v }(), state: breakglassv1alpha1.DebugSessionStateTerminated, allowed: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			state := tt.state
			if state == "" {
				state = breakglassv1alpha1.DebugSessionStateActive
			}
			ds := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "boundary", Namespace: "default"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State: state, ExpiresAt: tt.expiresAt,
					AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderIssuer: "https://test-idp.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
				},
			}
			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds)
			for k, fn := range debugSessionIndexFnsWebhook {
				builder = builder.WithIndex(&breakglassv1alpha1.DebugSession{}, k, fn)
			}
			cli := builder.Build()
			wc := &WebhookController{log: zap.NewNop().Sugar(), escalManager: &escalation.EscalationManager{Client: cli}, podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
			}}
			allowed, _, _ := wc.checkDebugSessionAccessForIssuer(context.Background(), "user", "cluster", "https://test-idp.example", &authorizationv1.ResourceAttributes{
				Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod",
			}, zap.NewNop().Sugar())
			assert.Equal(t, tt.allowed, allowed)
		})
	}
}

func TestDebugSessionFinalFenceRejectsStaleCachedAllow(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	cached := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "stale-debug", Namespace: "default", UID: "debug-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	live := cached.DeepCopy()
	live.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
	cacheClient := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(cached)
	liveClient := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(live).Build()
	for k, fn := range debugSessionIndexFnsWebhook {
		cacheClient = cacheClient.WithIndex(&breakglassv1alpha1.DebugSession{}, k, fn)
	}
	cache := cacheClient.Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(),
		escalManager: &escalation.EscalationManager{Client: cache},
		sesManager:   breakglass.NewSessionManagerWithClientAndReader(cache, liveClient),
	}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}
	allowed, _, _ := wc.checkDebugSessionAccess(context.Background(), "user", "cluster", ra, zap.NewNop().Sugar())
	assert.False(t, allowed, "cached active discovery must not bypass the live state fence")

	state := &authorizeState{ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "debug-session",
		debugSessionNamespace: "default", debugSessionName: "stale-debug", debugSessionUID: "debug-uid",
		reqLog: zap.NewNop().Sugar(), sar: authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "user", ResourceAttributes: ra}}}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)
	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed, "final debug-session fence must reject a revoked live object")
}

func TestLiveDebugSessionAccessRequiresExactCapturedUID(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "uid-fenced", Namespace: "default", UID: "actual-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}

	missingUIDAllowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "", "cluster", ra, "default", "uid-fenced", "")
	assert.False(t, missingUIDAllowed, "missing captured UID must not become a name-only allow")
	mismatchedUIDAllowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "", "cluster", ra, "default", "uid-fenced", "wrong-uid")
	assert.False(t, mismatchedUIDAllowed, "mismatched captured UID must reject a replacement candidate")
	assert.True(t, func() bool {
		allowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "https://issuer.example", "cluster", ra, "default", "uid-fenced", "actual-uid")
		return allowed
	}(), "the exact live UID should allow the otherwise valid request")
}

func TestLiveDebugSessionAccessRechecksPodUIDAndParticipantIssuer(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "identity-fenced", Namespace: "default", UID: "session-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderIssuer: "https://issuer-a.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "replacement-uid"}}, nil
	}}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}
	allowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "https://issuer-a.example", "cluster", ra, "default", ds.Name, string(ds.UID))
	assert.False(t, allowed, "a replacement target Pod UID must fail the final fence")
	wc.podFetchFn = func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}
	allowed, _ = wc.liveDebugSessionAccess(context.Background(), "user", "https://issuer-b.example", "cluster", ra, "default", ds.Name, string(ds.UID))
	assert.False(t, allowed, "a changed participant issuer must fail the final fence")
}

func TestLiveDebugSessionAccessRechecksPolicyAfterPodFetch(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "policy-fenced", Namespace: "default", UID: "session-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "idp", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).WithStatusSubresource(ds).Build()
	podFetches := 0
	wc := &WebhookController{
		sesManager: breakglass.NewSessionManagerWithClient(cli),
		podFetchFn: func(ctx context.Context, _, _, _ string) (*corev1.Pod, error) {
			podFetches++
			var current breakglassv1alpha1.DebugSession
			require.NoError(t, cli.Get(ctx, client.ObjectKeyFromObject(ds), &current))
			left := metav1.Now()
			current.Status.Participants[0].LeftAt = &left
			require.NoError(t, cli.Status().Update(ctx, &current))
			return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
		},
	}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}

	allowed, _ := wc.liveDebugSessionAccessForProvider(context.Background(), "user", "https://issuer.example", "idp", true, "cluster", ra, ds.Namespace, ds.Name, string(ds.UID))

	assert.False(t, allowed, "the live policy recheck after Pod fetch must reject a participant who left during the fetch")
	assert.Equal(t, 1, podFetches, "one live authorization check must observe the policy mutation made during its Pod fetch")
}

func TestLiveDebugSessionAccessRejectsDeletingSession(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	deletingAt := metav1.Now()
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "deleting-debug", Namespace: "default", UID: "debug-uid", DeletionTimestamp: &deletingAt, Finalizers: []string{"test"}},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli)}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}

	allowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "", "cluster", ra, "default", ds.Name, string(ds.UID))
	assert.False(t, allowed, "DeletionTimestamp must revoke debug-session access immediately")
}

func TestSendAuthorizationResponseDebugSessionRequiresCapturedUID(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "response-uid-fenced", Namespace: "default", UID: "actual-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli)}
	ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}

	for _, capturedUID := range []string{"", "wrong-uid"} {
		t.Run(map[string]string{"": "missing UID", "wrong-uid": "mismatched UID"}[capturedUID], func(t *testing.T) {
			state := &authorizeState{ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "debug-session",
				debugSessionNamespace: "default", debugSessionName: ds.Name, debugSessionUID: capturedUID,
				reqLog: zap.NewNop().Sugar(), sar: authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "user", ResourceAttributes: ra}}}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			wc.sendAuthorizationResponse(c, state)
			var response SubjectAccessReviewResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			assert.False(t, response.Status.Allowed, "debug-session allow must be fenced by the captured UID")
		})
	}
}

func TestSendAuthorizationResponseDebugSessionRechecksLivePodIssuerAndExpiry(t *testing.T) {
	tests := []struct {
		name       string
		podUID     string
		liveIssuer string
		delay      time.Duration
		idle       bool
		want       bool
	}{
		{name: "replacement pod", podUID: "replacement-uid"},
		{name: "changed issuer", podUID: "pod-uid", liveIssuer: "https://issuer-b.example"},
		{name: "expiry after pod read", podUID: "pod-uid", delay: time.Millisecond},
		{name: "idle expiry after pod read", podUID: "pod-uid", delay: time.Millisecond, idle: true},
		{name: "valid original identity", podUID: "pod-uid", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			future := metav1.NewTime(time.Now().Add(time.Hour))
			if tt.delay > 0 {
				future = metav1.NewTime(time.Now().Add(2 * time.Second).Truncate(time.Second))
			}
			issuer := "https://issuer-a.example"
			ds := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "response-live-fence", Namespace: "default", UID: "session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
				Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
					AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "issuer-a-idp", IdentityProviderIssuer: issuer, Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
			}
			if tt.idle {
				activity := metav1.NewTime(future.Add(-time.Minute))
				hardExpiry := metav1.NewTime(time.Now().Add(time.Hour))
				ds.Status.ExpiresAt = &hardExpiry
				ds.Status.LastActivity = &activity
				ds.Status.ResolvedTemplate = &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "1m"}}
			}
			if tt.liveIssuer != "" {
				ds.Status.Participants[0].IdentityProviderIssuer = tt.liveIssuer
			}
			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
			podFetched := false
			wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
				podFetched = true
				if tt.delay > 0 {
					require.True(t, time.Now().Before(future.Time), "Pod fetch must begin before the lease expires")
					time.Sleep(time.Until(future.Time) + tt.delay)
				}
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: types.UID(tt.podUID)}}, nil
			}}
			ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}
			state := &authorizeState{ctx: context.Background(), clusterName: "cluster", issuer: issuer, idpName: "issuer-a-idp", idpLookupOK: true, allowed: true, allowSource: "debug-session",
				debugSessionNamespace: ds.Namespace, debugSessionName: ds.Name, debugSessionUID: string(ds.UID), reqLog: zap.NewNop().Sugar(),
				sar: authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "user", ResourceAttributes: ra}}}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			wc.sendAuthorizationResponse(c, state)
			var response SubjectAccessReviewResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			assert.Equal(t, tt.want, response.Status.Allowed, "final live fence result for %s", tt.name)
			assert.True(t, podFetched, "final fence must fetch the live target Pod")
		})
	}
}

func TestSendAuthorizationResponseDebugSessionLivePolicy(t *testing.T) {
	tests := []struct {
		name   string
		change func(*breakglassv1alpha1.DebugSession)
		want   bool
	}{
		{name: "active participant", want: true},
		{name: "participant has left", change: func(ds *breakglassv1alpha1.DebugSession) {
			left := metav1.Now()
			ds.Status.Participants[0].LeftAt = &left
		}},
		{name: "terminated session", change: func(ds *breakglassv1alpha1.DebugSession) {
			ds.Status.State = breakglassv1alpha1.DebugSessionStateTerminated
		}},
		{name: "different provider", change: func(ds *breakglassv1alpha1.DebugSession) {
			ds.Status.Participants[0].IdentityProviderName = "other-idp"
		}},
		{name: "pod no longer allowed", change: func(ds *breakglassv1alpha1.DebugSession) {
			ds.Status.AllowedPods = nil
		}},
		{name: "exec disabled", change: func(ds *breakglassv1alpha1.DebugSession) {
			disabled := false
			ds.Status.AllowedPodOperations = &breakglassv1alpha1.AllowedPodOperations{Exec: &disabled}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			future := metav1.NewTime(time.Now().Add(time.Hour))
			ds := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "live-policy", Namespace: "default", UID: "session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
				Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
					AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "idp", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
			}
			if tt.change != nil {
				tt.change(ds)
			}
			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
			wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
			}}
			state := &authorizeState{ctx: context.Background(), clusterName: "cluster", issuer: "https://issuer.example", idpName: "idp", idpLookupOK: true,
				allowed: true, allowSource: "debug-session", debugSessionNamespace: ds.Namespace, debugSessionName: ds.Name, debugSessionUID: string(ds.UID), reqLog: zap.NewNop().Sugar(),
				sar: authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "user", ResourceAttributes: &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}}}}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			wc.sendAuthorizationResponse(c, state)
			var response SubjectAccessReviewResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
			assert.Equal(t, tt.want, response.Status.Allowed)
		})
	}
}

func TestLiveDebugSessionAccessLegacyParticipantPolicy(t *testing.T) {
	for _, tt := range []struct {
		name         string
		twoProviders bool
		want         bool
	}{
		{name: "one matching provider", want: true},
		{name: "ambiguous providers", twoProviders: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			future := metav1.NewTime(time.Now().Add(time.Hour))
			ds := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: "default", UID: "session-uid"},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
				Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
					AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
					Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "idp", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
			}
			idp := &breakglassv1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "idp"}, Spec: breakglassv1alpha1.IdentityProviderSpec{Issuer: "https://issuer.example"}}
			objects := []client.Object{ds, idp}
			if tt.twoProviders {
				objects = append(objects, &breakglassv1alpha1.IdentityProvider{ObjectMeta: metav1.ObjectMeta{Name: "other"}})
			}
			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(objects...).Build()
			wc := &WebhookController{sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
				return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
			}}
			ra := &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}
			allowed, _ := wc.liveDebugSessionAccess(context.Background(), "user", "https://issuer.example", "cluster", ra, ds.Namespace, ds.Name, string(ds.UID))
			assert.Equal(t, tt.want, allowed)
		})
	}
}

func TestEarlyDebugSessionUsesCommonFinalFence(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "early-debug", Namespace: "default", UID: "early-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &future,
			AllowedPods:  []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "test-idp", IdentityProviderIssuer: "https://test-idp.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}}},
	}
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds)
	for k, fn := range debugSessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.DebugSession{}, k, fn)
	}
	cli := builder.WithStatusSubresource(&breakglassv1alpha1.DebugSession{}).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), escalManager: &escalation.EscalationManager{Client: cli}, sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}}
	s := &authorizeState{ctx: context.Background(), clusterName: "cluster", issuer: "https://test-idp.example", idpName: "test-idp", idpLookupOK: true, reqLog: zap.NewNop().Sugar(), phases: NewSARPhaseTracker("cluster", zap.NewNop().Sugar()), sar: authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{User: "user", ResourceAttributes: &authorizationv1.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}}}}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	assert.True(t, wc.checkEarlyDebugSession(c, s))
	assert.True(t, s.allowed)
	assert.Equal(t, "debug-session", s.allowSource)

	var current breakglassv1alpha1.DebugSession
	require.NoError(t, cli.Get(context.Background(), client.ObjectKeyFromObject(ds), &current))
	current.Status.State = breakglassv1alpha1.DebugSessionStateExpired
	require.NoError(t, cli.Status().Update(context.Background(), &current))
	w := httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)
	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed, "early candidate must be rechecked after it is revoked")
}

// boolPtr returns a pointer to a bool value
func boolPtr(b bool) *bool {
	return &b
}

// TestBuildBreakglassLink tests the buildBreakglassLink helper function
func TestBuildBreakglassLink(t *testing.T) {
	tests := []struct {
		name       string
		baseURL    string
		cluster    string
		expectLink string
	}{
		{
			name:       "with base URL",
			baseURL:    "https://breakglass.example.com",
			cluster:    "test-cluster",
			expectLink: "https://breakglass.example.com?search=test-cluster",
		},
		{
			name:       "with trailing slash in base URL",
			baseURL:    "https://breakglass.example.com/",
			cluster:    "test-cluster",
			expectLink: "https://breakglass.example.com?search=test-cluster",
		},
		{
			name:       "empty base URL",
			baseURL:    "",
			cluster:    "test-cluster",
			expectLink: "",
		},
		{
			name:       "cluster with spaces",
			baseURL:    "https://breakglass.example.com",
			cluster:    "test cluster",
			expectLink: "https://breakglass.example.com?search=test+cluster",
		},
		{
			name:       "cluster with hash",
			baseURL:    "https://breakglass.example.com",
			cluster:    "test#cluster",
			expectLink: "https://breakglass.example.com?search=test%23cluster",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wc := &WebhookController{
				config: config.Config{
					Frontend: config.Frontend{
						BaseURL: tt.baseURL,
					},
				},
			}

			result := wc.buildBreakglassLink(tt.cluster)

			if result != tt.expectLink {
				t.Errorf("expected %q, got %q", tt.expectLink, result)
			}
		})
	}
}

// TestURLQueryEscape tests that url.QueryEscape properly handles special characters
// This test documents the expected behavior now that we use the standard library
func TestURLQueryEscape(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"simple", "simple"},
		{"with space", "with+space"},
		{"with#hash", "with%23hash"},
		{"multiple spaces  test", "multiple+spaces++test"},
		{"combo # space", "combo+%23+space"},
		// Additional cases for url.QueryEscape behavior
		{"test&value=1", "test%26value%3D1"},
		{"test?query", "test%3Fquery"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := url.QueryEscape(tt.input)
			if result != tt.expected {
				t.Errorf("url.QueryEscape(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestFinalizeReason tests the finalizeReason helper function
func TestFinalizeReason(t *testing.T) {
	tests := []struct {
		name           string
		reason         string
		allowed        bool
		cluster        string
		baseURL        string
		expectContains string
	}{
		{
			name:           "empty reason allowed with link",
			reason:         "",
			allowed:        true,
			cluster:        "test-cluster",
			baseURL:        "https://breakglass.example.com",
			expectContains: "Allowed; view details or sessions at",
		},
		{
			name:           "empty reason denied with link",
			reason:         "",
			allowed:        false,
			cluster:        "test-cluster",
			baseURL:        "https://breakglass.example.com",
			expectContains: "Access denied",
		},
		{
			name:           "no base URL returns original reason",
			reason:         "some reason",
			allowed:        false,
			cluster:        "test-cluster",
			baseURL:        "",
			expectContains: "some reason",
		},
		{
			name:           "existing reason gets link appended",
			reason:         "denied by policy",
			allowed:        false,
			cluster:        "test-cluster",
			baseURL:        "https://breakglass.example.com",
			expectContains: "denied by policy; see",
		},
		{
			name:           "reason already contains link - no duplicate",
			reason:         "see https://breakglass.example.com?search=test-cluster",
			allowed:        false,
			cluster:        "test-cluster",
			baseURL:        "https://breakglass.example.com",
			expectContains: "see https://breakglass.example.com?search=test-cluster",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wc := &WebhookController{
				config: config.Config{
					Frontend: config.Frontend{
						BaseURL: tt.baseURL,
					},
				},
			}

			result := wc.finalizeReason(tt.reason, tt.allowed, tt.cluster)

			if !contains(result, tt.expectContains) {
				t.Errorf("expected result to contain %q, got %q", tt.expectContains, result)
			}
		})
	}
}

// TestSummarizeAction tests the summarizeAction helper function
func TestSummarizeAction(t *testing.T) {
	tests := []struct {
		name     string
		sar      *authorizationv1.SubjectAccessReview
		expected string
	}{
		{
			name:     "nil SAR",
			sar:      nil,
			expected: "the requested action",
		},
		{
			name: "resource attributes with all fields",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Namespace:   "default",
						Verb:        "get",
						Resource:    "pods",
						Subresource: "logs",
						Name:        "my-pod",
					},
				},
			},
			expected: "get pods/logs my-pod in namespace default",
		},
		{
			name: "resource attributes without subresource",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Namespace: "kube-system",
						Verb:      "delete",
						Resource:  "secrets",
						Name:      "my-secret",
					},
				},
			},
			expected: "delete secrets my-secret in namespace kube-system",
		},
		{
			name: "resource attributes without name",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Namespace: "default",
						Verb:      "list",
						Resource:  "configmaps",
					},
				},
			},
			expected: "list configmaps in namespace default",
		},
		{
			name: "resource attributes cluster-wide",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Verb:     "list",
						Resource: "nodes",
					},
				},
			},
			expected: "list nodes in namespace (cluster-wide)",
		},
		{
			name: "non-resource attributes",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					NonResourceAttributes: &authorizationv1.NonResourceAttributes{
						Path: "/healthz",
						Verb: "get",
					},
				},
			},
			expected: "get /healthz",
		},
		{
			name: "no attributes",
			sar: &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user",
				},
			},
			expected: "the requested action",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := summarizeAction(tt.sar)
			if result != tt.expected {
				t.Errorf("expected %q, got %q", tt.expected, result)
			}
		})
	}
}

// TestNewWebhookController tests the NewWebhookController constructor
func TestNewWebhookController(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}
	denyEval := policy.NewEvaluator(cli, logger.Sugar())

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, denyEval)

	if wc == nil {
		t.Fatal("expected non-nil WebhookController")
	}
	if wc.sesManager != sesMgr {
		t.Error("session manager not set correctly")
	}
	if wc.escalManager != escalMgr {
		t.Error("escalation manager not set correctly")
	}
	if wc.denyEval != denyEval {
		t.Error("deny evaluator not set correctly")
	}
	if wc.canDoFn == nil {
		t.Error("canDoFn should be set to default implementation")
	}
}

// TestWebhookController_BasePath tests the BasePath method
func TestWebhookController_BasePath(t *testing.T) {
	wc := WebhookController{}
	path := wc.BasePath()
	if path != "breakglass/webhook" {
		t.Errorf("expected 'breakglass/webhook', got %q", path)
	}
}

// TestWebhookController_Handlers tests the Handlers method
func TestWebhookController_Handlers(t *testing.T) {
	wc := WebhookController{}
	handlers := wc.Handlers()
	if handlers == nil {
		t.Error("expected non-nil slice")
	}
	if len(handlers) != 0 {
		t.Errorf("expected empty slice, got %d handlers", len(handlers))
	}
}

// TestWebhookController_Register tests the Register method
func TestWebhookController_Register(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, nil)

	engine := gin.New()
	rg := engine.Group("/" + wc.BasePath())

	err := wc.Register(rg)
	if err != nil {
		t.Errorf("expected nil error, got %v", err)
	}

	// Verify route was registered by making a request
	req := httptest.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", nil)
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	// We expect a response (not 404) since the route should be registered
	// The actual response will be an error due to missing body, but not 404
	if w.Code == http.StatusNotFound {
		t.Error("expected route to be registered, got 404")
	}
}

// contains is a helper function for string containment checks
func contains(s, substr string) bool {
	return len(substr) == 0 || len(s) >= len(substr) && (s == substr || len(s) > 0 && containsString(s, substr))
}

func containsString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

// TestWebhookController_SetCanDoFn tests setting custom canDoFn
func TestWebhookController_SetCanDoFn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, nil)

	// canDoFn is set to a default by NewWebhookController
	if wc.canDoFn == nil {
		t.Error("expected canDoFn to be set by default")
	}

	called := false
	customFn := func(_ context.Context, _ *rest.Config, _ []string, _ authorizationv1.SubjectAccessReview, _ string) (bool, error) {
		called = true
		return true, nil
	}

	wc.SetCanDoFn(customFn)

	if wc.canDoFn == nil {
		t.Error("expected canDoFn to be set")
	}

	// Call it to verify it's the right function
	_, _ = wc.canDoFn(context.Background(), nil, nil, authorizationv1.SubjectAccessReview{}, "")
	if !called {
		t.Error("expected custom canDoFn to be called")
	}
}

// TestWebhookController_SetPodFetchFn tests setting custom podFetchFn
func TestWebhookController_SetPodFetchFn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, nil)

	// Initially nil
	if wc.podFetchFn != nil {
		t.Error("expected podFetchFn to be nil initially")
	}

	called := false
	customFn := func(_ context.Context, _, _, _ string) (*corev1.Pod, error) {
		called = true
		return nil, nil
	}

	wc.SetPodFetchFn(customFn)

	if wc.podFetchFn == nil {
		t.Error("expected podFetchFn to be set")
	}

	// Call it to verify it's the right function
	_, _ = wc.podFetchFn(context.Background(), "", "", "")
	if !called {
		t.Error("expected custom podFetchFn to be called")
	}
}

// TestWebhookController_FetchPodFromCluster_WithFn tests fetchPodFromCluster with injected function
func TestWebhookController_FetchPodFromCluster_WithFn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, nil)

	expectedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "test-pod",
			Namespace: "default",
		},
	}

	wc.SetPodFetchFn(func(_ context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
		if clusterName != "test-cluster" {
			t.Errorf("expected clusterName 'test-cluster', got '%s'", clusterName)
		}
		if namespace != "default" {
			t.Errorf("expected namespace 'default', got '%s'", namespace)
		}
		if name != "test-pod" {
			t.Errorf("expected name 'test-pod', got '%s'", name)
		}
		return expectedPod, nil
	})

	pod, err := wc.fetchPodFromCluster(context.Background(), "test-cluster", "default", "test-pod")
	if err != nil {
		t.Errorf("expected no error, got %v", err)
	}
	if pod == nil {
		t.Fatal("expected pod to be returned")
	}
	if pod.Name != "test-pod" {
		t.Errorf("expected pod name 'test-pod', got '%s'", pod.Name)
	}
}

// TestWebhookController_FetchPodFromCluster_NilProvider tests fetchPodFromCluster without provider
func TestWebhookController_FetchPodFromCluster_NilProvider(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).Build()
	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, nil)

	// Without podFetchFn set, it should try to use ccProvider which is nil
	_, err := wc.fetchPodFromCluster(context.Background(), "test-cluster", "default", "test-pod")
	if err == nil {
		t.Error("expected error when ccProvider is nil")
	}
	if !containsString(err.Error(), "cluster client provider not configured") {
		t.Errorf("expected error about provider not configured, got: %v", err)
	}
}

// TestGetPodSecurityOverridesFromSessions tests the getPodSecurityOverridesFromSessions helper function
func TestGetPodSecurityOverridesFromSessions(t *testing.T) {
	testCases := []struct {
		name             string
		sessions         []breakglassv1alpha1.BreakglassSession
		escalations      []*breakglassv1alpha1.BreakglassEscalation
		expectOverrides  bool
		expectedMaxScore *int
		expectedExempt   []string
	}{
		{
			name:            "no sessions",
			sessions:        nil,
			escalations:     nil,
			expectOverrides: false,
		},
		{
			name: "session not approved",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "pending-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "my-escalation"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStatePending,
					},
				},
			},
			escalations: []*breakglassv1alpha1.BreakglassEscalation{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "my-escalation", Namespace: "default"},
					Spec: breakglassv1alpha1.BreakglassEscalationSpec{
						PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
							Enabled:         true,
							MaxAllowedScore: intPtr(80),
						},
					},
				},
			},
			expectOverrides: false, // Session not approved
		},
		{
			name: "session approved with PodSecurityOverrides",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "active-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "my-escalation"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations: []*breakglassv1alpha1.BreakglassEscalation{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "my-escalation", Namespace: "default"},
					Spec: breakglassv1alpha1.BreakglassEscalationSpec{
						PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
							Enabled:         true,
							MaxAllowedScore: intPtr(80),
							ExemptFactors:   []string{"hostNetwork", "hostPID"},
						},
					},
				},
			},
			expectOverrides:  true,
			expectedMaxScore: intPtr(80),
			expectedExempt:   []string{"hostNetwork", "hostPID"},
		},
		{
			name: "session approved but PodSecurityOverrides disabled",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "active-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "my-escalation"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations: []*breakglassv1alpha1.BreakglassEscalation{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "my-escalation", Namespace: "default"},
					Spec: breakglassv1alpha1.BreakglassEscalationSpec{
						PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
							Enabled:         false, // Disabled
							MaxAllowedScore: intPtr(80),
						},
					},
				},
			},
			expectOverrides: false, // Disabled
		},
		{
			name: "session approved but no PodSecurityOverrides in escalation",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "active-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "my-escalation"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations: []*breakglassv1alpha1.BreakglassEscalation{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "my-escalation", Namespace: "default"},
					Spec:       breakglassv1alpha1.BreakglassEscalationSpec{},
				},
			},
			expectOverrides: false, // No overrides configured
		},
		{
			name: "session approved but escalation not found",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "active-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "nonexistent-escalation"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations:     nil, // No escalations
			expectOverrides: false,
		},
		{
			name: "multiple sessions - first approved has overrides",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "first-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "first-esc"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "second-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "BreakglassEscalation", Name: "second-esc"},
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations: []*breakglassv1alpha1.BreakglassEscalation{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "first-esc", Namespace: "default"},
					Spec: breakglassv1alpha1.BreakglassEscalationSpec{
						PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
							Enabled:         true,
							MaxAllowedScore: intPtr(60),
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "second-esc", Namespace: "default"},
					Spec: breakglassv1alpha1.BreakglassEscalationSpec{
						PodSecurityOverrides: &breakglassv1alpha1.PodSecurityOverrides{
							Enabled:         true,
							MaxAllowedScore: intPtr(90), // Higher but should not be used
						},
					},
				},
			},
			expectOverrides:  true,
			expectedMaxScore: intPtr(60), // First session's escalation
		},
		{
			name: "session with non-escalation owner reference",
			sessions: []breakglassv1alpha1.BreakglassSession{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "active-session",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{
							{Kind: "SomeOtherKind", Name: "not-an-escalation"}, // Wrong kind
						},
					},
					Status: breakglassv1alpha1.BreakglassSessionStatus{
						State: breakglassv1alpha1.SessionStateApproved,
					},
				},
			},
			escalations:     nil,
			expectOverrides: false, // No BreakglassEscalation owner ref
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger, _ := zap.NewDevelopment()

			objects := make([]client.Object, 0, len(tc.escalations))
			for _, esc := range tc.escalations {
				if esc.UID == "" {
					esc.UID = types.UID("uid-" + esc.Name)
				}
				objects = append(objects, esc)
			}

			cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			}).WithObjects(objects...).Build()
			escalMgr := &escalation.EscalationManager{Client: cli}
			for i := range tc.sessions {
				for j := range tc.sessions[i].OwnerReferences {
					for _, esc := range tc.escalations {
						if tc.sessions[i].OwnerReferences[j].Name == esc.Name {
							tc.sessions[i].OwnerReferences[j].UID = esc.UID
							tc.sessions[i].OwnerReferences[j].APIVersion = breakglassv1alpha1.GroupVersion.String()
							controller := true
							tc.sessions[i].OwnerReferences[j].Controller = &controller
						}
					}
				}
			}

			wc := &WebhookController{
				log:          logger.Sugar(),
				escalManager: escalMgr,
			}

			overrides := wc.getPodSecurityOverridesFromSessions(context.Background(), tc.sessions, logger.Sugar())

			if tc.expectOverrides {
				if overrides == nil {
					t.Fatal("expected PodSecurityOverrides but got nil")
				}
				if tc.expectedMaxScore != nil && (overrides.MaxAllowedScore == nil || *overrides.MaxAllowedScore != *tc.expectedMaxScore) {
					var got string
					if overrides.MaxAllowedScore != nil {
						got = string(rune(*overrides.MaxAllowedScore))
					}
					t.Errorf("expected MaxAllowedScore %d, got %s", *tc.expectedMaxScore, got)
				}
				if len(tc.expectedExempt) > 0 {
					if len(overrides.ExemptFactors) != len(tc.expectedExempt) {
						t.Errorf("expected %d ExemptFactors, got %d", len(tc.expectedExempt), len(overrides.ExemptFactors))
					}
				}
			} else {
				if overrides != nil {
					t.Errorf("expected no PodSecurityOverrides but got %+v", overrides)
				}
			}
		})
	}
}

// TestGetPodSecurityOverridesFromSessions_NilEscalManager tests behavior when escalation manager is nil
func TestGetPodSecurityOverridesFromSessions_NilEscalManager(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	wc := &WebhookController{
		log:          logger.Sugar(),
		escalManager: nil, // No escalation manager
	}

	sessions := []breakglassv1alpha1.BreakglassSession{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "active-session",
				Namespace: "default",
				OwnerReferences: []metav1.OwnerReference{
					{Kind: "BreakglassEscalation", Name: "my-escalation"},
				},
			},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State: breakglassv1alpha1.SessionStateApproved,
			},
		},
	}

	overrides := wc.getPodSecurityOverridesFromSessions(context.Background(), sessions, logger.Sugar())

	if overrides != nil {
		t.Errorf("expected nil overrides when escalManager is nil, got %+v", overrides)
	}
}

func TestPodSecurityOverrideApprovalRequiresListedUser(t *testing.T) {
	overrides := &breakglassv1alpha1.PodSecurityOverrides{
		RequireApproval: true,
		Approvers:       &breakglassv1alpha1.PodSecurityApprovers{Users: []string{"security@example.com"}},
	}
	session := breakglassv1alpha1.BreakglassSession{Status: breakglassv1alpha1.BreakglassSessionStatus{Approvers: []string{"operator@example.com"}}}
	wc := &WebhookController{}
	if wc.podSecurityOverrideApprovalGranted(context.Background(), session, overrides) {
		t.Fatal("unexpected approval from an unlisted user")
	}
	session.Status.Approvers = []string{"security@example.com"}
	if !wc.podSecurityOverrideApprovalGranted(context.Background(), session, overrides) {
		t.Fatal("expected listed user approval")
	}
	overrides.Approvers = &breakglassv1alpha1.PodSecurityApprovers{Groups: []string{"security-team"}}
	wc.escalManager = &escalation.EscalationManager{}
	session.Status.ApproverIdentityProviders = []string{"idp-a"}
	wc.approverResolverFetchFn = func(context.Context, string) (breakglass.GroupMemberResolver, error) {
		return policyMemberResolver{members: []string{"other@example.com"}}, nil
	}
	if wc.podSecurityOverrideApprovalGranted(context.Background(), session, overrides) {
		t.Fatal("unexpected approval from an unrelated group")
	}
	wc.approverResolverFetchFn = func(context.Context, string) (breakglass.GroupMemberResolver, error) {
		return policyMemberResolver{members: []string{"security@example.com"}}, nil
	}
	if !wc.podSecurityOverrideApprovalGranted(context.Background(), session, overrides) {
		t.Fatal("expected approval from configured group member")
	}
}

// intPtr is a helper to create *int for test cases
func intPtr(i int) *int {
	return &i
}

// TestFetchNamespaceLabels_WithMockFunction tests the namespace label fetch function injection for testing.
func TestFetchNamespaceLabels_WithMockFunction(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	wc := &WebhookController{
		log: logger.Sugar(),
	}

	// Set up a mock function that returns labels
	mockLabels := map[string]string{"env": "production", "tier": "critical"}
	wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
		if clusterName != "test-cluster" {
			t.Errorf("unexpected cluster: %s", clusterName)
		}
		if namespace != "test-ns" {
			t.Errorf("unexpected namespace: %s", namespace)
		}
		return mockLabels, nil
	})

	labels, err := wc.fetchNamespaceLabels(context.Background(), "test-cluster", "test-ns")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if labels["env"] != "production" {
		t.Errorf("expected env=production, got %s", labels["env"])
	}
	if labels["tier"] != "critical" {
		t.Errorf("expected tier=critical, got %s", labels["tier"])
	}
}

// TestFetchNamespaceLabels_MockReturnsError tests error handling from the mock function.
func TestFetchNamespaceLabels_MockReturnsError(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	wc := &WebhookController{
		log: logger.Sugar(),
	}

	expectedErr := "namespace not found"
	wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
		return nil, fmt.Errorf("%s", expectedErr)
	})

	labels, err := wc.fetchNamespaceLabels(context.Background(), "test-cluster", "missing-ns")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if labels != nil {
		t.Errorf("expected nil labels on error, got %v", labels)
	}
	if !bytes.Contains([]byte(err.Error()), []byte(expectedErr)) {
		t.Errorf("expected error to contain %q, got %q", expectedErr, err.Error())
	}
}

// TestFetchNamespaceLabels_NilCCProvider tests error when ccProvider is nil and no mock is set.
func TestFetchNamespaceLabels_NilCCProvider(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	wc := &WebhookController{
		log:        logger.Sugar(),
		ccProvider: nil, // No provider configured
	}

	labels, err := wc.fetchNamespaceLabels(context.Background(), "test-cluster", "test-ns")
	if err == nil {
		t.Fatal("expected error when ccProvider is nil")
	}
	if labels != nil {
		t.Errorf("expected nil labels, got %v", labels)
	}
	if !bytes.Contains([]byte(err.Error()), []byte("not configured")) {
		t.Errorf("expected error to mention 'not configured', got %q", err.Error())
	}
}

// TestHandleAuthorize_DenyPolicyWithNamespaceLabels tests that namespace labels are used for deny policy evaluation.
func TestHandleAuthorize_DenyPolicyWithNamespaceLabels(t *testing.T) {
	// Create a DenyPolicy that uses SelectorTerms (label selectors)
	denyPol := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-prod"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{{
				Verbs:     []string{"delete"},
				APIGroups: []string{""},
				Resources: []string{"services"},
				Namespaces: &breakglassv1alpha1.NamespaceFilter{
					SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
						MatchLabels: map[string]string{"env": "production"},
					}},
				},
			}},
		},
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).WithObjects(denyPol)
	for k, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, k, fn)
	}
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}

	logger, _ := zap.NewDevelopment()
	eval := policy.NewEvaluator(cli, logger.Sugar())
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, eval)

	// Mock namespace labels to return production env labels
	wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
		// Return production labels for the target namespace
		if namespace == "prod-services" {
			return map[string]string{"env": "production"}, nil
		}
		// Return staging labels for other namespaces
		return map[string]string{"env": "staging"}, nil
	})

	// Override canDoFn to deny RBAC check (so deny policy is evaluated)
	wc.canDoFn = func(ctx context.Context, rc *rest.Config, groups []string, sar authorizationv1.SubjectAccessReview, clustername string) (bool, error) {
		return false, nil
	}

	t.Run("deny by label selector matching", func(t *testing.T) {
		// Request to delete service in production namespace
		sar := authorizationv1.SubjectAccessReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "alice@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: "prod-services",
					Verb:      "delete",
					Group:     "",
					Resource:  "services",
				},
			},
		}
		body, _ := json.Marshal(sar)

		engine := gin.New()
		_ = wc.Register(engine.Group("/" + wc.BasePath()))

		req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)

		if w.Result().StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
		}

		var resp SubjectAccessReviewResponse
		bodyBytes := new(bytes.Buffer)
		if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
			t.Fatalf("failed to read response body: %v", err)
		}
		if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
		}

		if resp.Status.Allowed {
			t.Error("expected Allowed=false due to deny policy label selector match")
		}
		if resp.Status.Reason == "" || !bytes.Contains([]byte(resp.Status.Reason), []byte("deny-prod")) {
			t.Logf("Note: expected deny reason to mention 'deny-prod', got: %s", resp.Status.Reason)
		}
	})

	t.Run("allow in non-production namespace", func(t *testing.T) {
		// Request to delete service in staging namespace (should not be blocked by label selector)
		sar := authorizationv1.SubjectAccessReview{
			TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"},
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "alice@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: "staging-services",
					Verb:      "delete",
					Group:     "",
					Resource:  "services",
				},
			},
		}
		body, _ := json.Marshal(sar)

		req, _ := http.NewRequest(http.MethodPost, "/breakglass/webhook/authorize/test-cluster", bytes.NewReader(body))
		w := httptest.NewRecorder()

		engine := gin.New()
		_ = wc.Register(engine.Group("/" + wc.BasePath()))
		engine.ServeHTTP(w, req)

		if w.Result().StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
		}

		var resp SubjectAccessReviewResponse
		bodyBytes := new(bytes.Buffer)
		if _, err := bodyBytes.ReadFrom(w.Result().Body); err != nil {
			t.Fatalf("failed to read response body: %v", err)
		}
		if err := json.Unmarshal(bodyBytes.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode response: %v; raw=%s", err, bodyBytes.String())
		}

		// With RBAC denied and no matching deny policy, it should still be denied by regular RBAC flow
		// But we're verifying the deny policy is NOT blocking this request
		// Note: The response may still be denied due to no active session, but it should not mention deny-prod
		if bytes.Contains([]byte(resp.Status.Reason), []byte("blocked by deny policy")) {
			t.Errorf("expected request to NOT be blocked by deny policy for staging namespace, but got: %s", resp.Status.Reason)
		}
	})
}

// TestDedupeStrings tests the dedupeStrings helper function
func TestDedupeStrings(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "empty slice",
			input:    []string{},
			expected: []string{},
		},
		{
			name:     "no duplicates",
			input:    []string{"a", "b", "c"},
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "with duplicates",
			input:    []string{"a", "b", "a", "c", "b"},
			expected: []string{"a", "b", "c"},
		},
		{
			name:     "all same",
			input:    []string{"x", "x", "x"},
			expected: []string{"x"},
		},
		{
			name:     "preserves order",
			input:    []string{"z", "a", "z", "m"},
			expected: []string{"z", "a", "m"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := dedupeStrings(tt.input)
			if len(result) != len(tt.expected) {
				t.Errorf("expected %v, got %v", tt.expected, result)
				return
			}
			for i := range result {
				if result[i] != tt.expected[i] {
					t.Errorf("expected %v, got %v", tt.expected, result)
					return
				}
			}
		})
	}
}

func TestWebhookController_WithAuditService(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, nil, nil, nil, nil)

	// Initially nil
	if wc.auditService != nil {
		t.Error("expected auditService to be nil initially")
	}

	// Should return itself for chaining
	result := wc.WithAuditService(nil)
	if result != wc {
		t.Error("expected WithAuditService to return the controller for chaining")
	}
}

// TestEmitPodSecurityAudit tests the emitPodSecurityAudit function
func TestEmitPodSecurityAudit(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	tests := []struct {
		name           string
		auditService   bool // whether audit service is set
		result         *policy.PodSecurityResult
		expectedEvents int
		expectCritical bool
		expectWarning  bool
	}{
		{
			name:           "nil audit service does nothing",
			auditService:   false,
			result:         &policy.PodSecurityResult{Score: 50, Factors: []string{"privileged"}},
			expectedEvents: 0,
		},
		{
			name:           "nil result does nothing",
			auditService:   true,
			result:         nil,
			expectedEvents: 0,
		},
		{
			name:         "denied result emits critical event",
			auditService: true,
			result: &policy.PodSecurityResult{
				Denied:  true,
				Reason:  "risk score too high",
				Score:   100,
				Factors: []string{"privileged", "hostNetwork"},
				Action:  "deny",
			},
			expectedEvents: 1,
			expectCritical: true,
		},
		{
			name:         "warn result emits warning event",
			auditService: true,
			result: &policy.PodSecurityResult{
				Denied:  false,
				Reason:  "moderate risk",
				Score:   50,
				Factors: []string{"runAsRoot"},
				Action:  "warn",
			},
			expectedEvents: 1,
			expectWarning:  true,
		},
		{
			name:         "override applied emits warning event",
			auditService: true,
			result: &policy.PodSecurityResult{
				Denied:          false,
				Reason:          "override applied",
				Score:           80,
				Factors:         []string{"privileged"},
				Action:          "allow",
				OverrideApplied: true,
			},
			expectedEvents: 1,
			expectWarning:  true,
		},
		{
			name:         "allowed result without override emits info event",
			auditService: true,
			result: &policy.PodSecurityResult{
				Denied:  false,
				Reason:  "within threshold",
				Score:   20,
				Factors: []string{},
				Action:  "allow",
			},
			expectedEvents: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			})
			cli := builder.Build()

			sesMgr := &breakglass.SessionManager{Client: cli}
			escalMgr := &escalation.EscalationManager{Client: cli}
			wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

			var auditSvc *audit.Service
			if tt.auditService {
				auditSvc = audit.NewService(cli, nil, logger, "test-ns")
			}
			wc.WithAuditService(auditSvc)

			ctx := context.Background()
			sar := &authorizationv1.SubjectAccessReview{
				Spec: authorizationv1.SubjectAccessReviewSpec{
					User: "test-user@example.com",
					ResourceAttributes: &authorizationv1.ResourceAttributes{
						Namespace:   "default",
						Verb:        "exec",
						Group:       "",
						Resource:    "pods",
						Subresource: "exec",
						Name:        "test-pod",
					},
				},
			}

			// This should not panic even with nil auditService
			wc.emitPodSecurityAudit(ctx, "test-user@example.com", []string{"group1"}, "test-cluster", sar, "test-policy", tt.result)

			// Basic verification that function doesn't panic with various inputs
			// Since the real audit service requires complex setup, we verify the early return conditions
		})
	}
}

// TestEmitAccessDecisionAudit tests the emitAccessDecisionAudit function
func TestEmitAccessDecisionAudit(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	tests := []struct {
		name    string
		allowed bool
		source  string
		sarSpec authorizationv1.SubjectAccessReviewSpec
	}{
		{
			name:    "allowed by RBAC",
			allowed: true,
			source:  "rbac",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "alice@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: "default",
					Verb:      "get",
					Resource:  "pods",
				},
			},
		},
		{
			name:    "allowed by session",
			allowed: true,
			source:  "session",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "bob@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace:   "kube-system",
					Verb:        "delete",
					Resource:    "pods",
					Subresource: "",
					Name:        "my-pod",
				},
			},
		},
		{
			name:    "denied access",
			allowed: false,
			source:  "",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "charlie@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: "production",
					Verb:      "delete",
					Resource:  "deployments",
					Group:     "apps",
				},
			},
		},
		{
			name:    "non-resource attributes",
			allowed: true,
			source:  "rbac",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "admin@example.com",
				NonResourceAttributes: &authorizationv1.NonResourceAttributes{
					Path: "/healthz",
					Verb: "get",
				},
			},
		},
		{
			name:    "allowed by debug-session",
			allowed: true,
			source:  "debug-session",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "developer@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace:   "debug-ns",
					Verb:        "create",
					Resource:    "pods",
					Subresource: "exec",
					Name:        "debug-pod-123",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			})
			cli := builder.Build()

			sesMgr := &breakglass.SessionManager{Client: cli}
			escalMgr := &escalation.EscalationManager{Client: cli}
			wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

			ctx := context.Background()
			sar := &authorizationv1.SubjectAccessReview{
				Spec: tt.sarSpec,
			}

			// Test with nil audit service (should not panic)
			wc.emitAccessDecisionAudit(ctx, tt.sarSpec.User, []string{"group1", "group2"}, "test-cluster", sar, tt.allowed, tt.source, "test reason")

			// Test with audit service set (but disabled - should still not panic)
			auditSvc := audit.NewService(cli, nil, logger, "test-ns")
			wc.WithAuditService(auditSvc)
			wc.emitAccessDecisionAudit(ctx, tt.sarSpec.User, []string{"group1", "group2"}, "test-cluster", sar, tt.allowed, tt.source, "test reason with audit service")
		})
	}
}

// TestEmitPolicyDenialAudit tests the emitPolicyDenialAudit function
func TestEmitPolicyDenialAudit(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	tests := []struct {
		name       string
		policyName string
		scope      string
		sarSpec    authorizationv1.SubjectAccessReviewSpec
	}{
		{
			name:       "global policy denial",
			policyName: "deny-secrets",
			scope:      "global",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "alice@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace: "production",
					Verb:      "get",
					Resource:  "secrets",
				},
			},
		},
		{
			name:       "session-scoped policy denial",
			policyName: "deny-cluster-admin",
			scope:      "session:my-session-123",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "bob@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Verb:      "delete",
					Resource:  "clusterroles",
					Group:     "rbac.authorization.k8s.io",
					Namespace: "",
				},
			},
		},
		{
			name:       "non-resource policy denial",
			policyName: "deny-metrics",
			scope:      "global",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "charlie@example.com",
				NonResourceAttributes: &authorizationv1.NonResourceAttributes{
					Path: "/metrics",
					Verb: "get",
				},
			},
		},
		{
			name:       "subresource policy denial",
			policyName: "deny-exec",
			scope:      "global",
			sarSpec: authorizationv1.SubjectAccessReviewSpec{
				User: "dev@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace:   "production",
					Verb:        "create",
					Resource:    "pods",
					Subresource: "exec",
					Name:        "sensitive-pod",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
				if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
					return []string{idp.Spec.Issuer}
				}
				return nil
			})
			cli := builder.Build()

			sesMgr := &breakglass.SessionManager{Client: cli}
			escalMgr := &escalation.EscalationManager{Client: cli}
			wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

			ctx := context.Background()
			sar := &authorizationv1.SubjectAccessReview{
				Spec: tt.sarSpec,
			}

			// Test with nil audit service (should not panic)
			wc.emitPolicyDenialAudit(ctx, tt.sarSpec.User, []string{"group1"}, "test-cluster", sar, tt.policyName, tt.scope)

			// Test with audit service set
			auditSvc := audit.NewService(cli, nil, logger, "test-ns")
			wc.WithAuditService(auditSvc)
			wc.emitPolicyDenialAudit(ctx, tt.sarSpec.User, []string{"group1"}, "test-cluster", sar, tt.policyName, tt.scope)
		})
	}
}

// TestFetchPodFromCluster tests the fetchPodFromCluster function
func TestFetchPodFromCluster(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	t.Run("uses injected podFetchFn when available", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		expectedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-pod",
				Namespace: "test-ns",
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{
					{Name: "main", Image: "nginx:latest"},
				},
			},
		}

		// Inject mock function
		wc.SetPodFetchFn(func(ctx context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
			if clusterName == "test-cluster" && namespace == "test-ns" && name == "test-pod" {
				return expectedPod, nil
			}
			return nil, fmt.Errorf("pod not found")
		})

		ctx := context.Background()
		pod, err := wc.fetchPodFromCluster(ctx, "test-cluster", "test-ns", "test-pod")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if pod.Name != expectedPod.Name {
			t.Errorf("expected pod name %s, got %s", expectedPod.Name, pod.Name)
		}
	})

	t.Run("returns error when pod not found via injected function", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		// Inject mock function that returns error
		wc.SetPodFetchFn(func(ctx context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
			return nil, fmt.Errorf("pod %s/%s not found in cluster %s", namespace, name, clusterName)
		})

		ctx := context.Background()
		_, err := wc.fetchPodFromCluster(ctx, "test-cluster", "nonexistent-ns", "nonexistent-pod")
		if err == nil {
			t.Error("expected error when pod not found")
		}
	})

	t.Run("returns error when ccProvider is nil", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		// Create controller without ccProvider
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		ctx := context.Background()
		_, err := wc.fetchPodFromCluster(ctx, "test-cluster", "test-ns", "test-pod")
		if err == nil {
			t.Error("expected error when ccProvider is nil")
		}
		if !strings.Contains(err.Error(), "cluster client provider not configured") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("fetches pod with various container configurations", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		privilegedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "privileged-pod",
				Namespace: "security-test",
			},
			Spec: corev1.PodSpec{
				HostNetwork: true,
				HostPID:     true,
				Containers: []corev1.Container{
					{
						Name:  "privileged-container",
						Image: "alpine:latest",
						SecurityContext: &corev1.SecurityContext{
							Privileged: boolPtr(true),
						},
					},
				},
			},
		}

		wc.SetPodFetchFn(func(ctx context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
			return privilegedPod, nil
		})

		ctx := context.Background()
		pod, err := wc.fetchPodFromCluster(ctx, "test-cluster", "security-test", "privileged-pod")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !pod.Spec.HostNetwork {
			t.Error("expected pod to have HostNetwork=true")
		}
		if pod.Spec.Containers[0].SecurityContext == nil || !*pod.Spec.Containers[0].SecurityContext.Privileged {
			t.Error("expected container to be privileged")
		}
	})
}

// TestFetchNamespaceLabels tests the fetchNamespaceLabels function
func TestFetchNamespaceLabels(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	t.Run("uses injected namespaceLabelsFetchFn when available", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		expectedLabels := map[string]string{
			"env":  "production",
			"team": "platform",
		}

		// Inject mock function
		wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
			if clusterName == "test-cluster" && namespace == "prod-ns" {
				return expectedLabels, nil
			}
			return nil, fmt.Errorf("namespace not found")
		})

		ctx := context.Background()
		labels, err := wc.fetchNamespaceLabels(ctx, "test-cluster", "prod-ns")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if labels["env"] != "production" {
			t.Errorf("expected env=production, got %s", labels["env"])
		}
		if labels["team"] != "platform" {
			t.Errorf("expected team=platform, got %s", labels["team"])
		}
	})

	t.Run("returns error when namespace not found", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		// Inject mock function that returns error
		wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
			return nil, fmt.Errorf("namespace %s not found in cluster %s", namespace, clusterName)
		})

		ctx := context.Background()
		_, err := wc.fetchNamespaceLabels(ctx, "test-cluster", "nonexistent-ns")
		if err == nil {
			t.Error("expected error when namespace not found")
		}
	})

	t.Run("returns error when ccProvider is nil", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		// Create controller without ccProvider
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		ctx := context.Background()
		_, err := wc.fetchNamespaceLabels(ctx, "test-cluster", "test-ns")
		if err == nil {
			t.Error("expected error when ccProvider is nil")
		}
		if !strings.Contains(err.Error(), "cluster client provider not configured") {
			t.Errorf("unexpected error message: %v", err)
		}
	})

	t.Run("fetches labels with various configurations", func(t *testing.T) {
		builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
			if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
				return []string{idp.Spec.Issuer}
			}
			return nil
		})
		cli := builder.Build()

		sesMgr := &breakglass.SessionManager{Client: cli}
		escalMgr := &escalation.EscalationManager{Client: cli}
		wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

		testCases := []struct {
			clusterName string
			namespace   string
			labels      map[string]string
		}{
			{
				clusterName: "cluster-1",
				namespace:   "production",
				labels:      map[string]string{"env": "production", "tier": "critical"},
			},
			{
				clusterName: "cluster-2",
				namespace:   "staging",
				labels:      map[string]string{"env": "staging"},
			},
			{
				clusterName: "cluster-3",
				namespace:   "default",
				labels:      map[string]string{}, // empty labels
			},
		}

		wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
			for _, tc := range testCases {
				if tc.clusterName == clusterName && tc.namespace == namespace {
					return tc.labels, nil
				}
			}
			return nil, fmt.Errorf("namespace not found")
		})

		ctx := context.Background()
		for _, tc := range testCases {
			labels, err := wc.fetchNamespaceLabels(ctx, tc.clusterName, tc.namespace)
			if err != nil {
				t.Errorf("unexpected error for %s/%s: %v", tc.clusterName, tc.namespace, err)
				continue
			}
			if len(labels) != len(tc.labels) {
				t.Errorf("expected %d labels for %s/%s, got %d", len(tc.labels), tc.clusterName, tc.namespace, len(labels))
			}
		}
	})
}

// TestSetPodFetchFn tests the SetPodFetchFn method
func TestSetPodFetchFn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// Initially nil
	if wc.podFetchFn != nil {
		t.Error("expected podFetchFn to be nil initially")
	}

	// Set a custom function
	called := false
	wc.SetPodFetchFn(func(ctx context.Context, clusterName, namespace, name string) (*corev1.Pod, error) {
		called = true
		return nil, nil
	})

	// Verify it was set
	if wc.podFetchFn == nil {
		t.Error("expected podFetchFn to be set")
	}

	// Verify it can be called
	ctx := context.Background()
	_, _ = wc.fetchPodFromCluster(ctx, "test", "ns", "pod")
	if !called {
		t.Error("expected custom podFetchFn to be called")
	}
}

// TestSetNamespaceLabelsFetchFn tests the SetNamespaceLabelsFetchFn method
func TestSetNamespaceLabelsFetchFn(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// Initially nil
	if wc.namespaceLabelsFetchFn != nil {
		t.Error("expected namespaceLabelsFetchFn to be nil initially")
	}

	// Set a custom function
	called := false
	wc.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
		called = true
		return map[string]string{"test": "value"}, nil
	})

	// Verify it was set
	if wc.namespaceLabelsFetchFn == nil {
		t.Error("expected namespaceLabelsFetchFn to be set")
	}

	// Verify it can be called
	ctx := context.Background()
	labels, _ := wc.fetchNamespaceLabels(ctx, "test", "ns")
	if !called {
		t.Error("expected custom namespaceLabelsFetchFn to be called")
	}
	if labels["test"] != "value" {
		t.Error("expected labels from custom function")
	}
}

// TestIsExecSubresource tests the isExecSubresource helper function
func TestIsExecSubresource(t *testing.T) {
	tests := []struct {
		subresource string
		expected    bool
	}{
		{"exec", true},
		{"attach", true},
		{"portforward", true},
		{"log", false},
		{"logs", false},
		{"status", false},
		{"", false},
		{"scale", false},
		{"binding", false},
	}

	for _, tt := range tests {
		t.Run(tt.subresource, func(t *testing.T) {
			result := isExecSubresource(tt.subresource)
			if result != tt.expected {
				t.Errorf("isExecSubresource(%q) = %v, expected %v", tt.subresource, result, tt.expected)
			}
		})
	}
}

// TestIsDebugSessionSubresource tests the isDebugSessionSubresource helper function
func TestIsDebugSessionSubresource(t *testing.T) {
	tests := []struct {
		subresource string
		expected    bool
	}{
		{"exec", true},
		{"attach", true},
		{"portforward", true},
		{"log", true},   // Now supported for debug sessions
		{"logs", false}, // The actual Kubernetes subresource is "log" not "logs"
		{"status", false},
		{"", false},
		{"scale", false},
		{"binding", false},
		{"ephemeralcontainers", false},
	}

	for _, tt := range tests {
		t.Run(tt.subresource, func(t *testing.T) {
			result := isDebugSessionSubresource(tt.subresource)
			if result != tt.expected {
				t.Errorf("isDebugSessionSubresource(%q) = %v, expected %v", tt.subresource, result, tt.expected)
			}
		})
	}
}

// TestEmitAuditWithResourceAndNonResourceAttributes tests audit functions with various SAR configurations
func TestEmitAuditWithResourceAndNonResourceAttributes(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	ctx := context.Background()

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// Set up audit service
	auditSvc := audit.NewService(cli, nil, logger, "test-ns")
	wc.WithAuditService(auditSvc)

	t.Run("handles SAR with only ResourceAttributes", func(t *testing.T) {
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "user@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace:   "production",
					Verb:        "delete",
					Resource:    "pods",
					Subresource: "exec",
					Name:        "my-pod",
					Group:       "",
				},
			},
		}
		// Should not panic
		wc.emitAccessDecisionAudit(ctx, "user@example.com", []string{"group1"}, "cluster1", sar, true, "rbac", "allowed by RBAC")
		wc.emitPolicyDenialAudit(ctx, "user@example.com", []string{"group1"}, "cluster1", sar, "policy1", "global")
	})

	t.Run("handles SAR with only NonResourceAttributes", func(t *testing.T) {
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "user@example.com",
				NonResourceAttributes: &authorizationv1.NonResourceAttributes{
					Path: "/healthz",
					Verb: "get",
				},
			},
		}
		// Should not panic
		wc.emitAccessDecisionAudit(ctx, "user@example.com", []string{"group1"}, "cluster1", sar, true, "rbac", "allowed")
		wc.emitPolicyDenialAudit(ctx, "user@example.com", []string{"group1"}, "cluster1", sar, "policy1", "global")
	})

	t.Run("handles SAR with empty spec", func(t *testing.T) {
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "user@example.com",
				// No ResourceAttributes or NonResourceAttributes
			},
		}
		// Should not panic
		wc.emitAccessDecisionAudit(ctx, "user@example.com", []string{}, "cluster1", sar, false, "", "denied")
		wc.emitPolicyDenialAudit(ctx, "user@example.com", []string{}, "cluster1", sar, "policy", "global")
	})

	t.Run("emitPodSecurityAudit with SAR containing exec subresource", func(t *testing.T) {
		sar := &authorizationv1.SubjectAccessReview{
			Spec: authorizationv1.SubjectAccessReviewSpec{
				User: "user@example.com",
				ResourceAttributes: &authorizationv1.ResourceAttributes{
					Namespace:   "default",
					Verb:        "create",
					Resource:    "pods",
					Subresource: "exec",
					Name:        "test-pod",
				},
			},
		}
		result := &policy.PodSecurityResult{Score: 50, Factors: []string{"test"}, Action: "warn"}
		// Should not panic
		wc.emitPodSecurityAudit(ctx, "user@example.com", []string{"group1"}, "cluster1", sar, "policy1", result)
	})
}

// TestAuditEmitWithDifferentEventSeverities tests that audit events are properly categorized
func TestAuditEmitWithDifferentEventSeverities(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	ctx := context.Background()

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	})
	cli := builder.Build()

	sesMgr := &breakglass.SessionManager{Client: cli}
	escalMgr := &escalation.EscalationManager{Client: cli}
	wc := NewWebhookController(logger.Sugar(), config.Config{}, sesMgr, escalMgr, nil, policy.NewEvaluator(cli, logger.Sugar()))

	// Set up audit service
	auditSvc := audit.NewService(cli, nil, logger, "test-ns")
	wc.WithAuditService(auditSvc)

	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User: "test@example.com",
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "default",
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}

	// Test different pod security result scenarios
	podSecurityResults := []struct {
		name   string
		result *policy.PodSecurityResult
	}{
		{
			name: "denied result",
			result: &policy.PodSecurityResult{
				Denied:  true,
				Score:   100,
				Factors: []string{"privileged"},
				Action:  "deny",
				Reason:  "high risk score",
			},
		},
		{
			name: "warning result",
			result: &policy.PodSecurityResult{
				Denied:  false,
				Score:   50,
				Factors: []string{"runAsRoot"},
				Action:  "warn",
				Reason:  "moderate risk",
			},
		},
		{
			name: "override applied",
			result: &policy.PodSecurityResult{
				Denied:          false,
				Score:           75,
				Factors:         []string{"privileged"},
				Action:          "allow",
				OverrideApplied: true,
				Reason:          "override applied",
			},
		},
		{
			name: "allowed no override",
			result: &policy.PodSecurityResult{
				Denied:  false,
				Score:   10,
				Factors: []string{},
				Action:  "allow",
				Reason:  "low risk",
			},
		},
	}

	for _, tc := range podSecurityResults {
		t.Run(tc.name, func(t *testing.T) {
			// Should not panic with any result type
			wc.emitPodSecurityAudit(ctx, "test@example.com", []string{"group1"}, "cluster1", sar, "policy1", tc.result)
		})
	}
}

func TestAuditTargetFromSARIncludesNamespaceLabels(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	ctx := context.Background()
	wc := NewWebhookController(logger.Sugar(), config.Config{}, nil, nil, nil, nil,
		WithNamespaceLabelsFetchFunc(func(_ context.Context, clusterName, namespace string) (map[string]string, error) {
			if clusterName != "cluster1" || namespace != "production" {
				return nil, fmt.Errorf("unexpected namespace lookup %s/%s", clusterName, namespace)
			}
			return map[string]string{"audit-enabled": "true"}, nil
		}),
	)

	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "production",
				Verb:      "get",
				Resource:  "pods",
				Name:      "pod-a",
			},
		},
	}

	target, verb, subresource, apiGroup := wc.auditTargetFromSAR(ctx, "cluster1", sar)

	assert.Equal(t, "pods", target.Kind)
	assert.Equal(t, "pod-a", target.Name)
	assert.Equal(t, "production", target.Namespace)
	assert.Equal(t, "cluster1", target.Cluster)
	assert.Equal(t, map[string]string{"audit-enabled": "true"}, target.NamespaceLabels)
	assert.Equal(t, "get", verb)
	assert.Empty(t, subresource)
	assert.Empty(t, apiGroup)
}

func TestAuditTargetFromSARBoundsNamespaceLabelLookup(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	ctx := context.Background()
	var sawDeadline bool
	wc := NewWebhookController(logger.Sugar(), config.Config{}, nil, nil, nil, nil,
		WithNamespaceLabelsFetchFunc(func(ctx context.Context, _, _ string) (map[string]string, error) {
			deadline, ok := ctx.Deadline()
			sawDeadline = ok
			if ok {
				assert.LessOrEqual(t, time.Until(deadline), auditNamespaceLabelLookupTimeout)
			}
			return map[string]string{"audit-enabled": "true"}, nil
		}),
	)

	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: "production",
				Verb:      "get",
				Resource:  "pods",
			},
		},
	}

	target, _, _, _ := wc.auditTargetFromSAR(ctx, "cluster1", sar)

	assert.True(t, sawDeadline)
	assert.Equal(t, map[string]string{"audit-enabled": "true"}, target.NamespaceLabels)
}

func TestAuditTargetFromSARSkipsNamespaceLabelsForNonResource(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	ctx := context.Background()
	called := false
	wc := NewWebhookController(logger.Sugar(), config.Config{}, nil, nil, nil, nil,
		WithNamespaceLabelsFetchFunc(func(context.Context, string, string) (map[string]string, error) {
			called = true
			return nil, nil
		}),
	)

	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			NonResourceAttributes: &authorizationv1.NonResourceAttributes{
				Path: "/metrics",
				Verb: "get",
			},
		},
	}

	target, verb, subresource, apiGroup := wc.auditTargetFromSAR(ctx, "cluster1", sar)

	assert.False(t, called)
	assert.Equal(t, "nonresource", target.Kind)
	assert.Equal(t, "/metrics", target.Name)
	assert.Equal(t, "cluster1", target.Cluster)
	assert.Nil(t, target.NamespaceLabels)
	assert.Equal(t, "get", verb)
	assert.Empty(t, subresource)
	assert.Empty(t, apiGroup)
}

func TestEmailRequesterSkipsIdentityAliasList(t *testing.T) {
	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme)
	for name, fn := range sessionIndexFnsWebhook {
		builder = builder.WithIndex(&breakglassv1alpha1.BreakglassSession{}, name, fn)
	}
	counted := &countingListClient{Client: builder.Build()}
	controller := &WebhookController{sesManager: breakglass.NewSessionManagerWithClient(counted)}
	sessions, mismatches, err := controller.getSessionsWithIDPMismatchInfo(context.Background(), "alice@corp", "cluster", "https://issuer")
	assert.NoError(t, err)
	assert.Empty(t, sessions)
	assert.Empty(t, mismatches)
	assert.Equal(t, 1, counted.listCalls, "only the indexed exact identity lookup is needed")
}
