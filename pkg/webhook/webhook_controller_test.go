package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/impersonation"
	"github.com/telekom/k8s-breakglass/pkg/metrics"
	"github.com/telekom/k8s-breakglass/pkg/policy"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	authorization "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/transport"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var testGroupData = breakglass.ClusterUserGroup{
	Clustername: "telekom.tenant1",
	Username:    "anon@example.com",
	GroupName:   "breakglass-create-all",
}

var sar = authorization.SubjectAccessReview{
	TypeMeta: metav1.TypeMeta{
		Kind:       "SubjectAccessReview",
		APIVersion: "authorization.k8s.io/v1",
	},
	Spec: authorization.SubjectAccessReviewSpec{
		User:   testGroupData.Username,
		Groups: []string{"system:authenticated"},
		ResourceAttributes: &authorization.ResourceAttributes{
			Namespace: "test",
			Verb:      "get",
			Version:   "v1",
			Resource:  "pods",
		},
	},
}

var (
	alwaysCanDo breakglass.CanGroupsDoFunction = breakglass.CanGroupsDoFunction(func(ctx context.Context, rc *rest.Config, groups []string,
		s authorization.SubjectAccessReview, cluster string,
	) (bool, error) {
		return true, nil
	})

	alwaysCanNotDo breakglass.CanGroupsDoFunction = breakglass.CanGroupsDoFunction(func(ctx context.Context, rc *rest.Config, groups []string,
		s authorization.SubjectAccessReview, cluster string,
	) (bool, error) {
		return false, nil
	})
)

const (
	testFrontURL              string = "https://test.breakglass.front.com"
	errGotRejected            string = "Wrong review response got rejected even though should be allowed"
	errGotAllowed             string = "Wrong review response got allowed even though should be rejected"
	clusterNameWithEscalation        = "testEscalation"
)

var sessionIndexFunctions = map[string]client.IndexerFunc{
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

func NewBreakglassSession(user, cluster, group string) breakglassv1alpha1.BreakglassSession {
	return breakglassv1alpha1.BreakglassSession{
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User:         user,
			Cluster:      cluster,
			GrantedGroup: group,
		},
	}
}

func SetupController(interceptFuncs *interceptor.Funcs) *WebhookController {
	ses := NewBreakglassSession("test", "test", "test")
	ses.Name = fmt.Sprintf("%s-%s-a1", testGroupData.Clustername, testGroupData.GroupName)
	ses.Status = breakglassv1alpha1.BreakglassSessionStatus{
		Conditions: []metav1.Condition{},
	}

	ses2 := NewBreakglassSession("test2", "test2", "test2")
	ses2.Name = fmt.Sprintf("%s-%s-a2", testGroupData.Clustername, testGroupData.GroupName)
	ses2.Status = breakglassv1alpha1.BreakglassSessionStatus{
		Conditions:    []metav1.Condition{},
		RetainedUntil: metav1.NewTime(time.Now().Add(breakglass.MonthDuration)),
	}

	ses3 := NewBreakglassSession("testError", "testError", "testError")
	ses3.Name = fmt.Sprintf("%s-%s-a3", testGroupData.Clustername, testGroupData.GroupName)
	ses3.Status = breakglassv1alpha1.BreakglassSessionStatus{
		Conditions:    []metav1.Condition{},
		RetainedUntil: metav1.NewTime(time.Now().Add(breakglass.MonthDuration)),
	}

	objects := []client.Object{
		&ses,
		&ses2,
		&ses3,
		&breakglassv1alpha1.BreakglassEscalation{
			ObjectMeta: metav1.ObjectMeta{
				Name: "tester-allow-create-all",
			},
			Spec: breakglassv1alpha1.BreakglassEscalationSpec{
				Allowed: breakglassv1alpha1.BreakglassEscalationAllowed{
					Clusters: []string{clusterNameWithEscalation},
					Groups:   []string{"system:authenticated"},
				},
				EscalatedGroup: "breakglass-create-all",
				Approvers: breakglassv1alpha1.BreakglassEscalationApprovers{
					Users: []string{"approver@example.com"},
				},
			},
		},
	}

	// Kubeconfig secret placeholder built via typed clientcmd API
	kc := clientcmdapi.Config{
		APIVersion:     "v1",
		Kind:           "Config",
		Clusters:       map[string]*clientcmdapi.Cluster{},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{},
		Contexts:       map[string]*clientcmdapi.Context{},
		CurrentContext: "",
	}
	kcBytes, err := clientcmd.Write(kc)
	if err != nil {
		panic(err)
	}
	for _, clusterName := range []string{
		testGroupData.Clustername,
		clusterNameWithEscalation,
		"testError",
	} {
		secretName := fmt.Sprintf("ccfg-secret-%s", clusterName)
		objects = append(objects,
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: secretName, Namespace: "default"}, Data: map[string][]byte{"value": kcBytes}},
			&breakglassv1alpha1.ClusterConfig{
				ObjectMeta: metav1.ObjectMeta{Name: clusterName, Namespace: "default"},
				Spec: breakglassv1alpha1.ClusterConfigSpec{
					Tenant:              fmt.Sprintf("tenant-%s", clusterName),
					KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: secretName, Namespace: "default"},
				},
			},
		)
	}

	builder := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithIndex(&breakglassv1alpha1.IdentityProvider{}, "spec.issuer", func(rawObj client.Object) []string {
		if idp, ok := rawObj.(*breakglassv1alpha1.IdentityProvider); ok {
			return []string{idp.Spec.Issuer}
		}
		return nil
	}).
		WithObjects(objects...)
	if interceptFuncs != nil {
		builder.WithInterceptorFuncs(*interceptFuncs)
	}

	for index, fn := range sessionIndexFunctions {
		builder.WithIndex(&ses, index, fn)
	}

	cli := builder.Build()
	sesmanager := breakglass.SessionManager{
		Client: cli,
	}
	escmanager := escalation.EscalationManager{
		Client: cli,
	}

	logger, _ := zap.NewDevelopment()
	controller := NewWebhookController(logger.Sugar(),
		config.Config{Frontend: config.Frontend{BaseURL: testFrontURL}},
		&sesmanager,
		&escmanager,
		cluster.NewClientProvider(escmanager.Client, logger.Sugar()),
		policy.NewEvaluator(escmanager.Client, logger.Sugar()),
	)
	controller.canDoFn = alwaysCanDo

	return controller
}

func TestGetSessionsWithIDPMismatchInfoRequiresActiveExpiry(t *testing.T) {
	const (
		user    = "expiry-user"
		cluster = "expiry-cluster"
	)

	now := time.Now()
	sessions := []client.Object{
		&breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: "missing-expiry"},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: user, Cluster: cluster},
			Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved},
		},
		&breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: "boundary-expiry"},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: user, Cluster: cluster},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(now),
			},
		},
		&breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: "future-expiry"},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: user, Cluster: cluster},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateApproved,
				ExpiresAt: metav1.NewTime(now.Add(time.Hour)),
			},
		},
		&breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: "terminal-future-expiry"},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: user, Cluster: cluster},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     breakglassv1alpha1.SessionStateExpired,
				ExpiresAt: metav1.NewTime(now.Add(time.Hour)),
			},
		},
	}
	for _, state := range []breakglassv1alpha1.BreakglassSessionState{
		breakglassv1alpha1.SessionStatePending,
		breakglassv1alpha1.SessionStateWaitingForScheduledTime,
		breakglassv1alpha1.SessionStateRejected,
		breakglassv1alpha1.SessionStateWithdrawn,
		breakglassv1alpha1.SessionStateIdleExpired,
		breakglassv1alpha1.SessionStateTimeout,
	} {
		sessions = append(sessions, &breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: "non-active-" + string(state)},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: user, Cluster: cluster},
			Status: breakglassv1alpha1.BreakglassSessionStatus{
				State:     state,
				ExpiresAt: metav1.NewTime(now.Add(time.Hour)),
			},
		})
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(sessions...).Build()
	wc := &WebhookController{sesManager: breakglass.NewSessionManagerWithClient(cli)}

	active, mismatches, err := wc.getSessionsWithIDPMismatchInfo(context.Background(), user, cluster, "")
	if !assert.NoError(t, err) {
		return
	}
	if !assert.Empty(t, mismatches) {
		return
	}
	if assert.Len(t, active, 1) {
		assert.Equal(t, "future-expiry", active[0].Name)
	}
}

type revokingSessionReader struct {
	client.Reader
	onGet func(context.Context)
	once  sync.Once
}

type revokeOnGetReader struct {
	client.Reader
	n     int
	gets  int
	onGet func(context.Context)
}

func (r *revokeOnGetReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	r.gets++
	if r.gets == r.n {
		r.onGet(ctx)
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func (r *revokingSessionReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	r.once.Do(func() { r.onGet(ctx) })
	return r.Reader.Get(ctx, key, obj, opts...)
}

func TestSendAuthorizationResponseRechecksLiveSession(t *testing.T) {
	logger := zap.NewNop()
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "live-fence", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State:     breakglassv1alpha1.SessionStateApproved,
			ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).
		WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{}).Build()
	reader := &revokingSessionReader{
		Reader: base,
		onGet: func(ctx context.Context) {
			var current breakglassv1alpha1.BreakglassSession
			require.NoError(t, base.Get(ctx, client.ObjectKeyFromObject(session), &current))
			current.Status.State = breakglassv1alpha1.SessionStateExpired
			require.NoError(t, base.Status().Update(ctx, &current))
		},
	}
	wc := &WebhookController{
		log:        logger.Sugar(),
		sesManager: breakglass.NewSessionManagerWithClientAndReader(base, reader),
	}
	s := &authorizeState{
		ctx:         context.Background(),
		clusterName: "cluster",
		allowed:     true,
		allowSource: "rbac",
		// The positive RBAC probe was attributable to session-derived groups;
		// with no single SAR winner, every candidate must remain live.
		sessionDerivedRBAC: true,
		sessions:           []breakglassv1alpha1.BreakglassSession{*session},
		reqLog:             logger.Sugar(),
		sar: authorization.SubjectAccessReview{TypeMeta: metav1.TypeMeta{
			APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview",
		}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed)
	assert.False(t, s.allowed)
}

func TestSendAuthorizationResponseFinalFenceSuppressesAllowSideEffects(t *testing.T) {
	logger := zap.NewNop()
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-before-side-effects", Namespace: "breakglass", UID: "expired-side-effects-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(-time.Minute)),
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).Build()
	tracker := NewActivityTracker(base, WithFlushInterval(time.Hour))
	defer tracker.Stop(context.Background())
	wc := &WebhookController{
		log:             logger.Sugar(),
		sesManager:      breakglass.NewSessionManagerWithClient(base),
		activityTracker: tracker,
	}

	metrics.WebhookSARAllowed.Reset()
	metrics.WebhookSessionSARsAllowed.Reset()
	metrics.ImpersonationSARDecisions.Reset()
	defer metrics.WebhookSARAllowed.Reset()
	defer metrics.WebhookSessionSARsAllowed.Reset()
	defer metrics.ImpersonationSARDecisions.Reset()

	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "session",
		sessions: []breakglassv1alpha1.BreakglassSession{*session},
		allowedSessions: []sessionAuthorizationCandidate{{
			namespace: session.Namespace, name: session.Name, uid: string(session.UID),
			user: session.Spec.User, cluster: session.Spec.Cluster, grantedGroup: session.Spec.GrantedGroup,
		}},
		sessionActivityName: session.Name, sessionActivityGroup: session.Spec.GrantedGroup,
		impersonation: &impersonation.Request{
			Verb: impersonation.ParsedVerb{Kind: impersonation.VerbKindIdentity, Mode: impersonation.ModeUserInfo},
		},
		reqLog: logger.Sugar(), sar: authorization.SubjectAccessReview{TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed)
	assert.Equal(t, float64(0), testutil.ToFloat64(metrics.WebhookSARAllowed.WithLabelValues("")), "final-fenced request must not emit an allow metric")
	assert.Equal(t, float64(0), testutil.ToFloat64(metrics.WebhookSessionSARsAllowed.WithLabelValues("cluster")), "revoked session SAR must not emit an allow-labelled probe metric")
	assert.Equal(t, float64(0), testutil.ToFloat64(metrics.ImpersonationSARDecisions.WithLabelValues("cluster", "user-info", "allowed", "session")), "revoked session must not emit an allowed impersonation metric")
	tracker.mu.Lock()
	assert.Empty(t, tracker.entries, "revoked session must not record activity")
	tracker.mu.Unlock()
}

func TestSessionFinalFenceRejectsDeletingSession(t *testing.T) {
	now := metav1.Now()
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "deleting-session", Namespace: "breakglass", UID: "session-uid", DeletionTimestamp: &now, Finalizers: []string{"test"}},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(base)}
	candidate := sessionAuthorizationCandidate{
		namespace: session.Namespace, name: session.Name, uid: string(session.UID), user: session.Spec.User,
		cluster: session.Spec.Cluster, grantedGroup: session.Spec.GrantedGroup,
	}

	assert.Empty(t, wc.liveSessionAuthorizationCandidates(context.Background(), []breakglassv1alpha1.BreakglassSession{*session}, []sessionAuthorizationCandidate{candidate}),
		"DeletionTimestamp must revoke regular-session access immediately")
}

func TestSendAuthorizationResponseEnrichesAuditBeforeLastLiveFence(t *testing.T) {
	logger := zap.NewNop()
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "audit-delay", Namespace: "breakglass", UID: "audit-delay-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: expiresAt},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).
		WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{}).Build()
	auditService := audit.NewService(base, nil, logger, "breakglass")
	require.NoError(t, auditService.Reload(context.Background(), &breakglassv1alpha1.AuditConfig{
		Spec: breakglassv1alpha1.AuditConfigSpec{
			Enabled: true,
			Sinks: []breakglassv1alpha1.AuditSinkConfig{{
				Name: "test", Type: breakglassv1alpha1.AuditSinkTypeLog,
			}},
		},
	}))
	defer func() { require.NoError(t, auditService.Close()) }()
	wc := &WebhookController{
		log:          logger.Sugar(),
		sesManager:   breakglass.NewSessionManagerWithClient(base),
		auditService: auditService,
		namespaceLabelsFetchFn: func(ctx context.Context, _, _ string) (map[string]string, error) {
			var live breakglassv1alpha1.BreakglassSession
			require.NoError(t, base.Get(ctx, client.ObjectKeyFromObject(session), &live))
			live.Status.State = breakglassv1alpha1.SessionStateExpired
			require.NoError(t, base.Status().Update(ctx, &live))
			return map[string]string{"environment": "production"}, nil
		},
	}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "session",
		sessions: []breakglassv1alpha1.BreakglassSession{*session},
		allowedSessions: []sessionAuthorizationCandidate{{
			namespace: session.Namespace, name: session.Name, uid: string(session.UID),
			user: session.Spec.User, cluster: session.Spec.Cluster, grantedGroup: session.Spec.GrantedGroup,
		}},
		reqLog: logger.Sugar(),
		sar: authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{
			User: "user", ResourceAttributes: &authorization.ResourceAttributes{Verb: "get", Resource: "pods", Namespace: "production"},
		}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed,
		"a lease revoked during blocking audit enrichment must be denied by the last live fence")
	assert.Equal(t, map[string]string{"environment": "production"}, s.auditTarget.NamespaceLabels)
}

func TestSendAuthorizationResponseSkipsAuditEnrichmentWhenDisabled(t *testing.T) {
	logger := zap.NewNop()
	called := false
	wc := &WebhookController{
		log:          logger.Sugar(),
		auditService: audit.NewService(nil, nil, logger, "breakglass"),
		namespaceLabelsFetchFn: func(context.Context, string, string) (map[string]string, error) {
			called = true
			return nil, nil
		},
	}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", reqLog: logger.Sugar(),
		sar: authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{
			ResourceAttributes: &authorization.ResourceAttributes{Verb: "get", Resource: "pods", Namespace: "production"},
		}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	wc.sendAuthorizationResponse(c, s)

	assert.False(t, called, "disabled auditing must not perform spoke enrichment work")
}

func TestPolicyAuditEnrichmentFollowsReload(t *testing.T) {
	ctx := t.Context()
	svc := audit.NewService(nil, nil, zap.NewNop(), "breakglass")
	t.Cleanup(func() { require.NoError(t, svc.Close()) })
	reads := 0
	wc := &WebhookController{auditService: svc, namespaceLabelsFetchFn: func(context.Context, string, string) (map[string]string, error) {
		reads++
		return map[string]string{"environment": "production"}, nil
	}}
	emit := func() {
		wc.emitPolicyDenialAudit(ctx, sar.Spec.User, sar.Spec.Groups, "cluster", &sar, "protected", "global")
		wc.emitPodSecurityAudit(ctx, sar.Spec.User, sar.Spec.Groups, "cluster", &sar, "protected", &policy.PodSecurityResult{Denied: true, Action: "deny"})
		wc.emitAccessDecisionAudit(ctx, sar.Spec.User, sar.Spec.Groups, "cluster", &sar, false, "rbac", "denied")
	}
	// Startup is unavailable, not an instruction to skip auditing.
	emit()
	require.Equal(t, 3, reads)
	require.NoError(t, svc.ReloadMultiple(ctx, nil))
	reads = 0
	emit()
	require.Zero(t, reads)

	require.NoError(t, svc.ReloadMultiple(ctx, []*breakglassv1alpha1.AuditConfig{{
		Spec: breakglassv1alpha1.AuditConfigSpec{Enabled: true, Sinks: []breakglassv1alpha1.AuditSinkConfig{{
			Name: "log", Type: breakglassv1alpha1.AuditSinkTypeLog,
		}}},
	}}))
	emit()
	require.Equal(t, 3, reads)
	require.EqualValues(t, 3, svc.GetStats().QueuedEvents)
}

func TestClusterConfigFinalFenceIncludesMutableSecurityIdentity(t *testing.T) {
	logger := zap.NewNop()
	configured := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "cluster", Namespace: "breakglass", UID: "cluster-uid"},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef:  &breakglassv1alpha1.SecretKeyReference{Name: "old-credentials", Namespace: "breakglass"},
			IdentityProviderRefs: []string{"trusted-idp"},
		},
	}
	live := configured.DeepCopy()
	live.Spec.KubeconfigSecretRef.Name = "replacement-credentials"
	client := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(live).Build()
	wc := &WebhookController{log: logger.Sugar(), ccProvider: cluster.NewClientProvider(client, logger.Sugar()).WithLiveReader(client)}

	assert.False(t, wc.isClusterConfigStillActive(context.Background(), configured),
		"same-UID ClusterConfig authentication changes must invalidate an in-flight session allow")
}

func TestSendAuthorizationResponseWritesBeforeAllowAccounting(t *testing.T) {
	logger := zap.NewNop()
	expiresAt := metav1.NewTime(time.Now().Add(time.Hour))
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "response-first", Namespace: "breakglass", UID: "response-first-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: expiresAt},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).Build()
	tracker := NewActivityTracker(base, WithFlushInterval(time.Hour))
	defer tracker.Stop(context.Background())
	wc := &WebhookController{log: logger.Sugar(), sesManager: breakglass.NewSessionManagerWithClient(base), activityTracker: tracker}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "session",
		sessions: []breakglassv1alpha1.BreakglassSession{*session},
		allowedSessions: []sessionAuthorizationCandidate{{
			namespace: session.Namespace, name: session.Name, uid: string(session.UID),
			user: session.Spec.User, cluster: session.Spec.Cluster, grantedGroup: session.Spec.GrantedGroup,
		}},
		sessionActivityName: session.Name, sessionActivityGroup: session.Spec.GrantedGroup,
		reqLog: logger.Sugar(), sar: authorization.SubjectAccessReview{},
	}
	w := &observingResponseWriter{ResponseRecorder: httptest.NewRecorder(), onWrite: func() {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		assert.Empty(t, tracker.entries, "allow accounting must not run before the final response write")
	}}
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)
	assert.True(t, w.wrote)
}

type observingResponseWriter struct {
	*httptest.ResponseRecorder
	onWrite func()
	wrote   bool
}

func (w *observingResponseWriter) Write(data []byte) (int, error) {
	if !w.wrote {
		w.wrote = true
		w.onWrite()
	}
	return w.ResponseRecorder.Write(data)
}

func TestSendAuthorizationResponseKeepsSecondLiveSessionWinner(t *testing.T) {
	logger := zap.NewNop()
	now := time.Now()
	first := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "first-winner", Namespace: "breakglass", UID: "first-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "first-group"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(time.Hour))},
	}
	second := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "second-winner", Namespace: "breakglass", UID: "second-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "second-group"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(time.Hour))},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).
		WithObjects(first, second).
		WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{}).Build()
	reader := &revokingSessionReader{
		Reader: base,
		onGet: func(ctx context.Context) {
			var current breakglassv1alpha1.BreakglassSession
			require.NoError(t, base.Get(ctx, client.ObjectKeyFromObject(first), &current))
			current.Status.State = breakglassv1alpha1.SessionStateExpired
			require.NoError(t, base.Status().Update(ctx, &current))
		},
	}
	wc := &WebhookController{
		log:        logger.Sugar(),
		sesManager: breakglass.NewSessionManagerWithClientAndReader(base, reader),
	}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "session",
		sessions: []breakglassv1alpha1.BreakglassSession{*first, *second},
		allowedSessions: []sessionAuthorizationCandidate{
			{namespace: "breakglass", name: first.Name, uid: string(first.UID), user: "user", cluster: "cluster", grantedGroup: "first-group"},
			{namespace: "breakglass", name: second.Name, uid: string(second.UID), user: "user", cluster: "cluster", grantedGroup: "second-group"},
		},
		reqLog: logger.Sugar(), sar: authorization.SubjectAccessReview{TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.True(t, response.Status.Allowed, "the still-live independent winner must preserve access")
	require.Len(t, s.allowedSessions, 1)
	assert.Equal(t, second.Name, s.allowedSessions[0].name)
}

func TestSendAuthorizationResponseDoesNotFenceIndependentRBAC(t *testing.T) {
	logger := zap.NewNop()
	now := time.Now()
	session := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "unrelated-session", Namespace: "breakglass"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "admin"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(-time.Minute)),
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).Build()
	wc := &WebhookController{
		log:        logger.Sugar(),
		sesManager: breakglass.NewSessionManagerWithClient(base),
	}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", allowed: true, allowSource: "rbac",
		// This result was attributed to the checker identity rather than the
		// session-derived groups, so an unrelated expired session cannot revoke it.
		sessionDerivedRBAC: false,
		sessions:           []breakglassv1alpha1.BreakglassSession{*session}, reqLog: logger.Sugar(),
		sar: authorization.SubjectAccessReview{TypeMeta: metav1.TypeMeta{APIVersion: "authorization.k8s.io/v1", Kind: "SubjectAccessReview"}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, s)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.True(t, response.Status.Allowed)
}

func newChangingSpoke(t *testing.T, name, server string) (*cluster.ClientProvider, client.Client, *breakglassv1alpha1.ClusterConfig) {
	t.Helper()
	raw, err := clientcmd.Write(clientcmdapi.Config{
		Clusters:       map[string]*clientcmdapi.Cluster{"spoke": {Server: server}},
		AuthInfos:      map[string]*clientcmdapi.AuthInfo{"test": {}},
		Contexts:       map[string]*clientcmdapi.Context{"test": {Cluster: "spoke", AuthInfo: "test"}},
		CurrentContext: "test",
	})
	require.NoError(t, err)
	cc := &breakglassv1alpha1.ClusterConfig{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "hub", UID: "original", Generation: 1},
		Spec: breakglassv1alpha1.ClusterConfigSpec{
			KubeconfigSecretRef: &breakglassv1alpha1.SecretKeyReference{Name: name, Namespace: "hub"},
		},
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "hub"}, Data: map[string][]byte{"value": raw}}
	hub := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(cc, secret).Build()
	return cluster.NewClientProvider(hub, zap.NewNop().Sugar()).WithLiveReader(hub), hub, cc
}

func TestSessionSARAfterClientRefresh(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	ctx := t.Context()
	var requests atomic.Int32
	spoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authorization.k8s.io/v1/subjectaccessreviews" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
	}))
	defer spoke.Close()
	p, hub, cc := newChangingSpoke(t, "session-refresh", spoke.URL)
	wc := &WebhookController{ccProvider: p}
	sess := NewBreakglassSession(sar.Spec.User, cc.Name, "approved-group")
	sess.Name = "approved"
	sess.Status.State = breakglassv1alpha1.SessionStateApproved
	sess.Status.ExpiresAt = metav1.NewTime(time.Now().Add(time.Hour))
	check := func(clients *cluster.WebhookClients, wantAllowed bool) {
		t.Helper()
		ok, _, _, _, candidates := wc.authorizeViaSessionsWithCandidates(ctx, clients, cc, []breakglassv1alpha1.BreakglassSession{sess}, sar, cc.Name)
		require.Equal(t, wantAllowed, ok)
		if wantAllowed {
			require.Len(t, candidates, 1)
			require.Equal(t, sess.Spec.GrantedGroup, candidates[0].grantedGroup)
		} else {
			require.Empty(t, candidates)
		}
		require.Equal(t, int32(1), requests.Load())
	}
	before, err := p.GetWebhookClients(ctx, cc.Name)
	require.NoError(t, err)
	_, snapshot, err := p.GetRESTConfigForPrivilegedOperation(ctx, cc.Name)
	require.NoError(t, err)
	defer p.ReleasePrivilegedOperationClusterConfig(snapshot)
	check(before, true)

	current, err := p.GetWebhookClients(ctx, cc.Name)
	require.NoError(t, err)
	next := cc.DeepCopy()
	next.Generation++
	next.Spec.Tenant = "replacement"
	require.NoError(t, hub.Update(ctx, next))
	p.Invalidate(cc.Namespace, cc.Name)
	check(current, false)
	replaced, err := p.GetWebhookClients(ctx, cc.Name)
	require.NoError(t, err)
	check(replaced, false)
}

func capabilitySpoke(t *testing.T, onProbe func()) string {
	t.Helper()
	spoke := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"major":"1","minor":"36","gitVersion":"v1.36.0"}`)
		case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
			if r.Header.Get(transport.ImpersonateUIDHeader) == breakglass.AuthCheckerProbeUID {
				onProbe()
			}
			fmt.Fprint(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","status":{"allowed":true}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(spoke.Close)
	return spoke.URL
}

func TestPerformRBACCheckBeforeCapabilityEviction(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	for _, key := range []string{"spoke", "hub/spoke"} {
		t.Run(key, func(t *testing.T) {
			ctx := t.Context()
			var probes atomic.Int32
			server := capabilitySpoke(t, func() { probes.Add(1) })
			p, hub, cc := newChangingSpoke(t, "spoke", server)
			wc := &WebhookController{ccProvider: p}
			t.Cleanup(func() { breakglass.ForgetProbeCapability(key) })
			check := func(want int32) {
				t.Helper()
				s := newTestState(t)
				s.ctx, s.clusterName, s.clusterCfg = ctx, key, cc
				c, _ := gin.CreateTestContext(httptest.NewRecorder())
				require.True(t, wc.performRBACCheck(c, s))
				require.True(t, s.allowed)
				require.Equal(t, want, probes.Load())
			}

			cc.Spec.ConstrainedImpersonation = &breakglassv1alpha1.ConstrainedImpersonationConfig{
				Support: breakglassv1alpha1.ConstrainedImpersonationDisabled,
			}
			require.NoError(t, hub.Update(ctx, cc))
			check(0)

			// The provider has retired the client but the name-based callback has not run.
			cc.Generation++
			cc.Spec.ConstrainedImpersonation.Support = breakglassv1alpha1.ConstrainedImpersonationAuto
			require.NoError(t, hub.Update(ctx, cc))
			p.Invalidate(cc.Namespace, cc.Name)
			check(1)
			check(1)

			cc.Generation++
			cc.Spec.Tenant = "next"
			require.NoError(t, hub.Update(ctx, cc))
			p.Invalidate(cc.Namespace, cc.Name)
			check(2)

			require.NoError(t, hub.Delete(ctx, cc))
			cc.ResourceVersion, cc.UID = "", "replacement"
			require.NoError(t, hub.Create(ctx, cc))
			p.Invalidate(cc.Namespace, cc.Name)
			check(3)
			check(3)
		})
	}
}

func TestPerformRBACCheckDuringCapabilityDetection(t *testing.T) {
	t.Setenv("BREAKGLASS_DISABLE_LOOPBACK_REWRITE", "true")
	for _, change := range []string{"privileged refresh", "new generation"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			started, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			blockFirst := sync.OnceFunc(func() { close(started); <-release })
			server := capabilitySpoke(t, blockFirst)
			defer resume()
			const name = "changing-spoke"
			t.Cleanup(func() { breakglass.ForgetProbeCapability(name) })
			p, hub, cc := newChangingSpoke(t, name, server)
			wc := &WebhookController{ccProvider: p}
			s := newTestState(t)
			s.ctx, s.clusterName, s.clusterCfg = ctx, name, cc
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			done := make(chan bool, 1)
			go func() { done <- wc.performRBACCheck(c, s) }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("capability probe did not start")
			}
			if change == "privileged refresh" {
				_, snapshot, err := p.GetRESTConfigForPrivilegedOperation(ctx, name)
				require.NoError(t, err)
				defer p.ReleasePrivilegedOperationClusterConfig(snapshot)
			} else {
				next := cc.DeepCopy()
				next.Generation++
				next.Spec.ConstrainedImpersonation = &breakglassv1alpha1.ConstrainedImpersonationConfig{
					Support: breakglassv1alpha1.ConstrainedImpersonationDisabled,
				}
				require.NoError(t, hub.Update(ctx, next))
				p.Invalidate(next.Namespace, name)
				breakglass.ForgetProbeCapability(name)
				fresh := newTestState(t)
				fresh.ctx, fresh.clusterName, fresh.clusterCfg = ctx, name, next
				require.True(t, wc.performRBACCheck(c, fresh))
				require.True(t, fresh.allowed)
			}
			resume()
			require.Equal(t, change == "privileged refresh", <-done)
			require.Equal(t, change == "privileged refresh", s.allowed)
			if change == "new generation" {
				require.Equal(t, impersonation.SupportNo, breakglass.ProbeCapabilityCache().Get(name).Support)
			}
		})
	}
}

func TestPerformRBACCheckAttributesSessionGroups(t *testing.T) {
	session := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "attribution-session"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{GrantedGroup: "session-group"},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}
	var probedGroups [][]string
	wc := &WebhookController{canDoFn: func(_ context.Context, _ *rest.Config, groups []string, _ authorization.SubjectAccessReview, _ string) (bool, error) {
		probedGroups = append(probedGroups, groups)
		return true, nil
	}}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", groups: []string{"session-group"},
		sessions: []breakglassv1alpha1.BreakglassSession{session}, sar: sar,
		reqLog: zap.NewNop().Sugar(), phases: NewSARPhaseTracker("cluster", zap.NewNop().Sugar()),
	}
	require.True(t, wc.performRBACCheck(nil, s))
	assert.True(t, s.sessionDerivedRBAC)
	assert.Equal(t, [][]string{{"session-group"}}, probedGroups)
	require.NotNil(t, s.allowedSession)
	assert.Equal(t, session.Name, s.allowedSession.name)
}

func TestPerformRBACCheckAttributesWinningSessionForAggregateGroups(t *testing.T) {
	now := time.Now()
	valid := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "valid-session", Namespace: "breakglass", UID: "valid-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "valid-group"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(time.Hour))},
	}
	expired := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "expired-session", Namespace: "breakglass", UID: "expired-uid"},
		Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "expired-group"},
		Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(now.Add(-time.Minute))},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(&valid, &expired).Build()
	wc := &WebhookController{
		sesManager: breakglass.NewSessionManagerWithClient(base),
		canDoFn: func(_ context.Context, _ *rest.Config, groups []string, _ authorization.SubjectAccessReview, _ string) (bool, error) {
			for _, group := range groups {
				if group == "valid-group" {
					return true, nil
				}
			}
			return false, nil
		},
	}
	s := &authorizeState{
		ctx: context.Background(), clusterName: "cluster", groups: []string{"valid-group", "expired-group"},
		sessions: []breakglassv1alpha1.BreakglassSession{valid},
		sar:      sar, reqLog: zap.NewNop().Sugar(), phases: NewSARPhaseTracker("cluster", zap.NewNop().Sugar()),
	}
	require.True(t, wc.performRBACCheck(nil, s))
	require.True(t, s.allowed)
	require.True(t, s.sessionDerivedRBAC)
	require.NotNil(t, s.allowedSession)
	assert.Equal(t, "valid-session", s.allowedSession.name)
	assert.True(t, wc.isSessionAccessStillActive(context.Background(), []breakglassv1alpha1.BreakglassSession{valid, expired}, s.allowedSession), "unrelated expired session must not revoke the winning grant")
}

func TestHandleAuthorize(t *testing.T) {
	controller := SetupController(nil)
	engine := gin.New()
	_ = controller.Register(engine.Group(""))

	allowRejectCases := []struct {
		TestName           string
		CanDoFunction      breakglass.CanGroupsDoFunction
		ShouldAllow        bool
		ExpectedStatusCode int
		InReview           *authorization.SubjectAccessReview
		Clustername        string
	}{
		{
			TestName:           "Simple always allow",
			CanDoFunction:      alwaysCanDo,
			ShouldAllow:        true,
			ExpectedStatusCode: http.StatusOK,
			InReview:           &sar,
			Clustername:        testGroupData.Clustername,
		},
		{
			TestName:           "Simple always reject",
			CanDoFunction:      alwaysCanNotDo,
			ShouldAllow:        false,
			ExpectedStatusCode: http.StatusOK,
			InReview:           &sar,
			Clustername:        testGroupData.Clustername,
		},
		{
			TestName:           "Empty cluster",
			ExpectedStatusCode: http.StatusNotFound,
			CanDoFunction:      alwaysCanNotDo,
			InReview:           &sar,
			ShouldAllow:        false,
			Clustername:        "",
		},
		{
			TestName:           "Empty body",
			ExpectedStatusCode: http.StatusUnprocessableEntity,
			CanDoFunction:      alwaysCanNotDo,
			ShouldAllow:        false,
			InReview:           nil,
			Clustername:        testGroupData.Clustername,
		},
		{
			TestName:           "Can do function error",
			ExpectedStatusCode: http.StatusInternalServerError,
			CanDoFunction: breakglass.CanGroupsDoFunction(func(ctx context.Context, rc *rest.Config, groups []string,
				s authorization.SubjectAccessReview, cluster string,
			) (bool, error) {
				return false, errors.New("IGNORE test error for can do function")
			}),
			InReview:    &sar,
			ShouldAllow: false,
			Clustername: testGroupData.Clustername,
		},
	}

	for _, testCase := range allowRejectCases {
		t.Run(testCase.TestName, func(t *testing.T) {
			controller.canDoFn = testCase.CanDoFunction
			var inBytes []byte

			if testCase.InReview != nil {
				inBytes, _ = json.Marshal(*testCase.InReview)
			}

			req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testCase.Clustername, bytes.NewReader(inBytes))
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)
			response := w.Result()
			if response.StatusCode != testCase.ExpectedStatusCode {
				t.Fatalf("Expected %d http status code, but got %d (%q) instead", testCase.ExpectedStatusCode, response.StatusCode, response.Status)
			}

			if response.StatusCode != http.StatusOK {
				return
			}

			respReview := SubjectAccessReviewResponse{}
			err := json.NewDecoder(response.Body).Decode(&respReview)
			if err != nil {
				t.Fatalf("Failed to decode response body %v", err)
			}
			if respReview.Status.Allowed != testCase.ShouldAllow {
				t.Fatalf("Expected status allowed to be %t", testCase.ShouldAllow)
			}
		})
	}
}

func TestHandleAuthorize_MetricsSourceForRBACAllow(t *testing.T) {
	controller := SetupController(nil)
	controller.canDoFn = alwaysCanDo

	metrics.WebhookSARDecisions.Reset()
	defer metrics.WebhookSARDecisions.Reset()

	engine := gin.New()
	_ = controller.Register(engine.Group(""))

	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", w.Result().StatusCode)
	}

	out := SubjectAccessReviewResponse{}
	if err := json.NewDecoder(w.Result().Body).Decode(&out); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	if !out.Status.Allowed {
		t.Fatalf("expected allowed response for RBAC path")
	}

	rbacCount := testutil.ToFloat64(metrics.WebhookSARDecisions.WithLabelValues(
		testGroupData.Clustername,
		"allowed",
		"rbac",
	))

	sessionCount := testutil.ToFloat64(metrics.WebhookSARDecisions.WithLabelValues(
		testGroupData.Clustername,
		"allowed",
		"session",
	))

	if rbacCount != 1 {
		t.Fatalf("expected rbac decision metric to be 1, got %v", rbacCount)
	}
	if sessionCount != 0 {
		t.Fatalf("expected session decision metric to be 0 for RBAC allow path, got %v", sessionCount)
	}
}

func TestSendAuthorizationResponse_DebugSessionMetricFollowsFinalFence(t *testing.T) {
	metrics.WebhookSARDecisions.Reset()
	defer metrics.WebhookSARDecisions.Reset()

	future := metav1.NewTime(time.Now().Add(time.Hour))
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "metric-debug", Namespace: "default", UID: "metric-debug-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:       breakglassv1alpha1.DebugSessionStateActive,
			ExpiresAt:   &future,
			AllowedPods: []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants: []breakglassv1alpha1.DebugSessionParticipant{{
				User: "user", IdentityProviderName: "issuer-idp", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant,
			}},
		},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}}
	ra := &authorization.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}

	state := &authorizeState{
		ctx: context.Background(), issuer: "https://issuer.example", idpName: "issuer-idp", idpLookupOK: true, clusterName: "cluster", clusterLabel: "cluster", allowed: true, allowSource: "debug-session",
		debugSessionNamespace: "default", debugSessionName: ds.Name, debugSessionUID: string(ds.UID), reqLog: zap.NewNop().Sugar(),
		sar: authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{User: "user", ResourceAttributes: ra}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)
	require.True(t, state.allowed)
	require.Equal(t, float64(1), testutil.ToFloat64(metrics.WebhookSARDecisions.WithLabelValues("cluster", "allowed", "debug-session")))

	current := &breakglassv1alpha1.DebugSession{}
	require.NoError(t, cli.Get(context.Background(), client.ObjectKeyFromObject(ds), current))
	current.Status.State = breakglassv1alpha1.DebugSessionStateExpired
	require.NoError(t, cli.Update(context.Background(), current))

	state.allowed = true
	state.allowSource = "debug-session"
	w = httptest.NewRecorder()
	c, _ = gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)
	require.False(t, state.allowed)
	assert.Equal(t, float64(1), testutil.ToFloat64(metrics.WebhookSARDecisions.WithLabelValues("cluster", "allowed", "debug-session")),
		"a debug-session allow metric must not be emitted before the final live fence")
}

func TestSendAuthorizationResponsePersistsIdleDebugActivity(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	starts := metav1.NewTime(time.Now())
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "response-idle", Namespace: "default", UID: "response-idle-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, StartsAt: &starts, ExpiresAt: &future,
			AllowedPods:      []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants:     []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "issuer-idp", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "5m"}},
		},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).WithStatusSubresource(ds).Build()
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(cli), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}}
	state := &authorizeState{
		ctx: context.Background(), issuer: "https://issuer.example", idpName: "issuer-idp", idpLookupOK: true, clusterName: "cluster", allowed: true, allowSource: "debug-session",
		debugSessionNamespace: ds.Namespace, debugSessionName: ds.Name, debugSessionUID: string(ds.UID), reqLog: zap.NewNop().Sugar(),
		debugSessionCandidate: ds.DeepCopy(),
		sar:                   authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{User: "user", ResourceAttributes: &authorization.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)
	assert.True(t, state.allowed)

	var updated breakglassv1alpha1.DebugSession
	require.NoError(t, cli.Get(context.Background(), client.ObjectKeyFromObject(ds), &updated))
	assert.Equal(t, int64(1), updated.Status.ActivityCount)
	assert.NotNil(t, updated.Status.LastActivity)
}

func TestSendAuthorizationResponseDoesNotRecordBeforeFinalDebugFence(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	starts := metav1.NewTime(time.Now())
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "response-fence", Namespace: "default", UID: "response-fence-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, StartsAt: &starts, ExpiresAt: &future,
			AllowedPods:      []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants:     []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "5m"}},
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).WithStatusSubresource(ds).Build()
	reader := &revokeOnGetReader{Reader: base, n: 2, onGet: func(ctx context.Context) {
		var current breakglassv1alpha1.DebugSession
		require.NoError(t, base.Get(ctx, client.ObjectKeyFromObject(ds), &current))
		current.Status.State = breakglassv1alpha1.DebugSessionStateExpired
		require.NoError(t, base.Status().Update(ctx, &current))
	}}
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClientAndReader(base, reader), podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
	}}
	state := &authorizeState{
		ctx: context.Background(), issuer: "https://issuer.example", clusterName: "cluster", allowed: true, allowSource: "debug-session",
		debugSessionNamespace: ds.Namespace, debugSessionName: ds.Name, debugSessionUID: string(ds.UID), reqLog: zap.NewNop().Sugar(),
		debugSessionCandidate: ds.DeepCopy(),
		sar:                   authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{User: "user", ResourceAttributes: &authorization.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"}}},
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)
	assert.False(t, state.allowed)

	var updated breakglassv1alpha1.DebugSession
	require.NoError(t, base.Get(context.Background(), client.ObjectKeyFromObject(ds), &updated))
	assert.Equal(t, int64(0), updated.Status.ActivityCount)
	assert.Nil(t, updated.Status.LastActivity)
}

func TestSendAuthorizationResponseRechecksDebugSessionAfterPersistingIdleActivity(t *testing.T) {
	future := metav1.NewTime(time.Now().Add(time.Hour))
	starts := metav1.NewTime(time.Now())
	ds := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "response-activity-revoked", Namespace: "default", UID: "activity-revoked-uid"},
		Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "cluster"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State: breakglassv1alpha1.DebugSessionStateActive, StartsAt: &starts, ExpiresAt: &future,
			AllowedPods:      []breakglassv1alpha1.AllowedPodRef{{Namespace: "default", Name: "pod", UID: "pod-uid"}},
			Participants:     []breakglassv1alpha1.DebugSessionParticipant{{User: "user", IdentityProviderName: "issuer-idp", IdentityProviderIssuer: "https://issuer.example", Role: breakglassv1alpha1.ParticipantRoleParticipant}},
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{IdleTimeout: "5m"}},
		},
	}
	base := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(ds).WithStatusSubresource(ds).Build()
	statusPatches := 0
	podFetches := 0
	podFetchesAtActivityPatch := 0
	cli := interceptor.NewClient(base, interceptor.Funcs{
		SubResourcePatch: func(ctx context.Context, underlying client.Client, subResource string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
			if err := underlying.Status().Patch(ctx, obj, patch, opts...); err != nil {
				return err
			}
			var current breakglassv1alpha1.DebugSession
			if err := underlying.Get(ctx, client.ObjectKeyFromObject(ds), &current); err != nil {
				return err
			}
			left := metav1.Now()
			current.Status.Participants[0].LeftAt = &left
			if err := underlying.Status().Update(ctx, &current); err != nil {
				return err
			}
			statusPatches++
			podFetchesAtActivityPatch = podFetches
			return nil
		},
	})
	wc := &WebhookController{
		log:        zap.NewNop().Sugar(),
		sesManager: breakglass.NewSessionManagerWithClient(cli),
		podFetchFn: func(context.Context, string, string, string) (*corev1.Pod, error) {
			podFetches++
			return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{UID: "pod-uid"}}, nil
		},
	}
	state := &authorizeState{
		ctx: context.Background(), issuer: "https://issuer.example", idpName: "issuer-idp", idpLookupOK: true,
		clusterName: "cluster", allowed: true, allowSource: "debug-session",
		debugSessionNamespace: ds.Namespace, debugSessionName: ds.Name, debugSessionUID: string(ds.UID),
		debugSessionCandidate: ds.DeepCopy(), reqLog: zap.NewNop().Sugar(),
		sar: authorization.SubjectAccessReview{Spec: authorization.SubjectAccessReviewSpec{
			User: "user", ResourceAttributes: &authorization.ResourceAttributes{Resource: "pods", Subresource: "exec", Namespace: "default", Name: "pod"},
		}},
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	wc.sendAuthorizationResponse(c, state)

	var response SubjectAccessReviewResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
	assert.False(t, response.Status.Allowed, "the post-activity live fence must reject a participant revoked by the successful status patch")
	assert.False(t, state.allowed)
	require.Equal(t, 1, statusPatches)
	require.NoError(t, base.Get(context.Background(), client.ObjectKeyFromObject(ds), ds))
	assert.EqualValues(t, 1, ds.Status.ActivityCount, "activity must persist before the session is revoked")
	assert.NotNil(t, ds.Status.LastActivity)
	assert.NotNil(t, ds.Status.Participants[0].LeftAt, "the patch hook must revoke the participant before returning")
	assert.Equal(t, podFetchesAtActivityPatch+1, podFetches, "the post-activity live fence must run after the status patch")
}

func TestRecordDebugSessionActivityPersistsIdleActivity(t *testing.T) {
	expires := metav1.NewTime(time.Now().Add(time.Hour))
	starts := metav1.NewTime(time.Now())
	session := &breakglassv1alpha1.DebugSession{
		ObjectMeta: metav1.ObjectMeta{Name: "durable-debug", Namespace: "default", UID: "durable-uid"},
		Status: breakglassv1alpha1.DebugSessionStatus{
			State:     breakglassv1alpha1.DebugSessionStateActive,
			StartsAt:  &starts,
			ExpiresAt: &expires,
			ResolvedTemplate: &breakglassv1alpha1.DebugSessionTemplateSpec{Constraints: &breakglassv1alpha1.DebugSessionConstraints{
				IdleTimeout: "5m",
			}},
		},
	}
	cli := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithObjects(session).WithStatusSubresource(session).Build()
	wc := &WebhookController{sesManager: breakglass.NewSessionManagerWithClient(cli)}
	require.NoError(t, wc.recordDebugSessionActivity(context.Background(), session.Namespace, session.Name, session.UID))

	var updated breakglassv1alpha1.DebugSession
	require.NoError(t, cli.Get(context.Background(), client.ObjectKeyFromObject(session), &updated))
	assert.Equal(t, int64(1), updated.Status.ActivityCount)
	assert.NotNil(t, updated.Status.LastActivity)
}

// Test that processing a SAR emits an Info log with a structured `action` field
func TestHandleAuthorize_LogsActionStructured(t *testing.T) {
	// Build an observer to capture logs
	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(core).Sugar()

	// Reuse SetupController but replace logger on controller
	controller := SetupController(nil)
	controller.log = logger
	controller.canDoFn = alwaysCanDo

	engine := gin.New()
	_ = controller.Register(engine.Group(""))

	// Prepare SAR payload
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	// Ensure the request succeeded
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 got %d", w.Result().StatusCode)
	}

	// Inspect logs for an Info entry containing the action field
	entries := logs.All()
	found := false
	for _, e := range entries {
		if e.Level == zap.InfoLevel && strings.Contains(e.Message, "SubjectAccessReview requested action") {
			// There should be a field named "action"
			_, ok := e.ContextMap()["action"]
			if ok {
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatalf("expected Info log with structured 'action' field, got logs: %+v", entries)
	}
}

// Checks if reason has link to frontend url in case there exists escalation (the single escalation used is defined in
// setup function.
func TestStatusReasons(t *testing.T) {
	controller := SetupController(nil)
	controller.canDoFn = alwaysCanNotDo
	expReason := fmt.Sprintf(denyReasonMessage, controller.config.Frontend.BaseURL, url.QueryEscape(clusterNameWithEscalation))
	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	var inBytes []byte
	inBytes, _ = json.Marshal(sar)

	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+clusterNameWithEscalation, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	response := w.Result()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("Expected %d http status code, but got %d (%q) instead", http.StatusOK, response.StatusCode, response.Status)
	}
	respReview := SubjectAccessReviewResponse{}
	err := json.NewDecoder(response.Body).Decode(&respReview)
	if err != nil {
		t.Fatalf("Failed to decode response body %v", err)
	}

	if respReview.Status.Allowed {
		t.Fatalf("Expected status allowed to be false")
	}
	if outReason := respReview.Status.Reason; outReason != expReason {
		t.Fatalf("Expected %s reason, but got %s instead", expReason, outReason)
	}
}

// Tests if we get status internal server error if listing sessions or escalations returns error
func TestManagerError(t *testing.T) {
	errorClusterName := "testError"
	// Use a flag to control when errors should be returned.
	// The interceptor errors on ALL BreakglassSessionList/EscalationList queries,
	// which tests that infrastructure errors are properly propagated as 500.
	shouldError := true
	listIntercept := interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if !shouldError {
			return c.List(ctx, list, opts...)
		}
		switch list.(type) {
		case *breakglassv1alpha1.BreakglassSessionList, *breakglassv1alpha1.BreakglassEscalationList:
			return errors.New("IGNORE manager unit test error - simulated infrastructure failure")
		}
		return c.List(ctx, list, opts...)
	}}
	controller := SetupController(&listIntercept)
	controller.canDoFn = alwaysCanDo
	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	var inBytes []byte
	inBytes, _ = json.Marshal(sar)

	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+errorClusterName, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	response := w.Result()

	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("Expected %d http status code, but got %d (%q) instead", http.StatusInternalServerError, response.StatusCode, response.Status)
	}
}

// Tests that a global (cluster-scoped) deny policy short-circuits authorization.
func TestDenyPolicyGlobal(t *testing.T) {
	controller := SetupController(nil)
	controller.canDoFn = alwaysCanDo // would normally allow
	// Create a global/cluster deny policy that matches the SAR verb/group/resource/namespace
	pol := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-pods-get"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			AppliesTo: &breakglassv1alpha1.DenyPolicyScope{Clusters: []string{testGroupData.Clustername}},
			Rules: []breakglassv1alpha1.DenyRule{{
				Verbs:      []string{"get"},
				APIGroups:  []string{""},
				Resources:  []string{"pods"},
				Namespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"test"}},
			}},
		},
	}
	if err := controller.escalManager.Create(context.Background(), pol); err != nil {
		t.Fatalf("failed creating deny policy: %v", err)
	}

	// Additional wildcard policy (any resource delete in any ns) to ensure non-matching when verb differs
	pol2 := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-any-delete"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			AppliesTo: &breakglassv1alpha1.DenyPolicyScope{
				Clusters: []string{testGroupData.Clustername},
			},
			Rules: []breakglassv1alpha1.DenyRule{{
				Verbs:      []string{"delete"},
				APIGroups:  []string{"*"},
				Resources:  []string{"*"},
				Namespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"*"}},
			}},
		},
	}
	if err := controller.escalManager.Create(context.Background(), pol2); err != nil {
		t.Fatalf("failed creating wildcard deny policy: %v", err)
	}

	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	out := SubjectAccessReviewResponse{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Status.Allowed {
		t.Fatalf("expected denied due to policy")
	}
	expReason := controller.finalizeReason("Denied by policy deny-pods-get; No breakglass flow available for your user", false, testGroupData.Clustername)
	if out.Status.Reason != expReason {
		t.Fatalf("expected reason %q got %q", expReason, out.Status.Reason)
	}
}

func TestDenyPolicyEvaluationErrorFailsClosed(t *testing.T) {
	listIntercept := interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if _, ok := list.(*breakglassv1alpha1.DenyPolicyList); ok {
			return errors.New("simulated DenyPolicy list failure")
		}
		return c.List(ctx, list, opts...)
	}}
	controller := SetupController(&listIntercept)
	controller.canDoFn = alwaysCanDo

	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	out := SubjectAccessReviewResponse{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Status.Allowed {
		t.Fatalf("expected denied when DenyPolicy evaluation fails")
	}
	if !strings.Contains(out.Status.Reason, "DenyPolicy evaluation failed") {
		t.Fatalf("expected fail-closed reason, got %q", out.Status.Reason)
	}
}

func TestDenyPolicyNamespaceLabelFetchFailureFailsClosedForSelectors(t *testing.T) {
	controller := SetupController(nil)
	controller.canDoFn = alwaysCanDo
	pol := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-prod-services"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			Rules: []breakglassv1alpha1.DenyRule{{
				Verbs:     []string{"get"},
				APIGroups: []string{""},
				Resources: []string{"pods"},
				Namespaces: &breakglassv1alpha1.NamespaceFilter{
					SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{
						MatchLabels: map[string]string{"env": "production"},
					}},
				},
			}},
		},
	}
	if err := controller.escalManager.Create(context.Background(), pol); err != nil {
		t.Fatalf("failed creating deny policy: %v", err)
	}
	controller.SetNamespaceLabelsFetchFn(func(ctx context.Context, clusterName, namespace string) (map[string]string, error) {
		return nil, errors.New("simulated namespace label lookup failure")
	})

	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	out := SubjectAccessReviewResponse{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.Status.Allowed {
		t.Fatalf("expected denied when selector-based DenyPolicy cannot load namespace labels")
	}
	if !strings.Contains(out.Status.Reason, "DenyPolicy evaluation failed") {
		t.Fatalf("expected fail-closed reason, got %q", out.Status.Reason)
	}
}

func TestImpersonationNamespaceSelectorsBeforeRBAC(t *testing.T) {
	for _, tc := range []struct {
		name, verb, identity, namespace, env string
		wantReads                            int
		denyReason                           string
	}{
		{"required labels unavailable", "impersonate:serviceaccount", "worker", "team", "", 1, "Impersonation DenyPolicy evaluation failed"},
		{"legacy selector unavailable", "impersonate", "worker", "team", "", 1, "Impersonation DenyPolicy evaluation failed"},
		{"missing identity namespace", "impersonate:serviceaccount", "worker", "", "", 0, "Impersonation DenyPolicy evaluation failed"},
		{"name already matches", "impersonate:serviceaccount", "worker", "kube-system", "", 0, "protected identity"},
		{"different identity", "impersonate:serviceaccount", "other", "team", "", 0, ""},
		{"selector matches", "impersonate:serviceaccount", "worker", "team", "prod", 1, "protected identity"},
		{"resource rule reuses labels", "impersonate:serviceaccount", "worker", "team", "staging", 1, "Denied by policy protected"},
		{"both selectors miss", "impersonate:serviceaccount", "worker", "team", "dev", 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wc := SetupController(nil) // RBAC would allow.
			pol := &breakglassv1alpha1.DenyPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "protected"},
				Spec: breakglassv1alpha1.DenyPolicySpec{
					ImpersonationRules: []breakglassv1alpha1.ImpersonationDenyRule{{
						IdentityResources: []string{"serviceaccounts"}, Identities: []string{"worker"}, Reason: "protected identity",
						Namespaces: &breakglassv1alpha1.NamespaceFilter{
							Patterns: []string{"kube-*"}, SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"env": "prod"}}},
						},
					}},
					Rules: []breakglassv1alpha1.DenyRule{{
						Verbs: []string{tc.verb}, APIGroups: []string{"*"}, Resources: []string{"serviceaccounts"}, ResourceNames: []string{"worker"},
						Namespaces: &breakglassv1alpha1.NamespaceFilter{SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"env": "staging"}}}},
					}},
				},
			}
			if tc.verb == "impersonate" {
				pol.Spec.ImpersonationRules[0].Namespaces.Patterns = nil
			}
			require.NoError(t, wc.escalManager.Create(t.Context(), pol))
			reads := 0
			wc.SetNamespaceLabelsFetchFn(func(_ context.Context, clusterName, namespace string) (map[string]string, error) {
				reads++
				require.Equal(t, testGroupData.Clustername, clusterName)
				require.Equal(t, tc.namespace, namespace)
				if tc.env == "" {
					return nil, errors.New("namespace unavailable")
				}
				return map[string]string{"env": tc.env}, nil
			})
			review := sar.DeepCopy()
			ra := review.Spec.ResourceAttributes
			ra.Verb, ra.Resource, ra.Name, ra.Namespace = tc.verb, "serviceaccounts", tc.identity, tc.namespace
			if tc.verb != "impersonate" {
				ra.Group = "authentication.k8s.io"
			}
			body, err := json.Marshal(review)
			require.NoError(t, err)
			engine := gin.New()
			require.NoError(t, wc.Register(engine.Group("")))
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(body)))
			require.Equal(t, http.StatusOK, w.Code)
			var out SubjectAccessReviewResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
			require.Equal(t, tc.denyReason == "", out.Status.Allowed, "reason: %s", out.Status.Reason)
			if tc.denyReason != "" {
				require.Contains(t, out.Status.Reason, tc.denyReason)
			}
			require.Equal(t, tc.wantReads, reads)
		})
	}
}

// Tests that a session-scoped deny policy (AppliesTo.Sessions) triggers only during session evaluation phase.
func TestDenyPolicySessionScope(t *testing.T) {
	controller := SetupController(nil)
	controller.canDoFn = alwaysCanDo // would normally allow
	controller.SetNamespaceLabelsFetchFn(func(context.Context, string, string) (map[string]string, error) {
		t.Fatal("pattern-only policy should not contact the spoke for labels")
		return nil, nil
	})
	// Create an active session for the target user/cluster so session-scoped policy can match
	sessionName := "sess-deny-1"
	now := time.Now()
	activeSes := &breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: sessionName},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			User:         testGroupData.Username,
			Cluster:      testGroupData.Clustername,
			GrantedGroup: "breakglass-create-all",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State:         breakglassv1alpha1.SessionStateApproved,
			ApprovedAt:    metav1.NewTime(now.Add(-1 * time.Minute)),
			ExpiresAt:     metav1.NewTime(now.Add(30 * time.Minute)),
			RetainedUntil: metav1.NewTime(now.Add(24 * time.Hour)),
		},
	}
	if err := controller.escalManager.Create(context.Background(), activeSes); err != nil {
		t.Fatalf("failed creating active session: %v", err)
	}
	pol := &breakglassv1alpha1.DenyPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-pods-get-session"},
		Spec: breakglassv1alpha1.DenyPolicySpec{
			AppliesTo: &breakglassv1alpha1.DenyPolicyScope{Sessions: []string{sessionName}},
			Rules: []breakglassv1alpha1.DenyRule{{
				Verbs:      []string{"get"},
				APIGroups:  []string{""},
				Resources:  []string{"pods"},                                                 // explicit resource
				Namespaces: &breakglassv1alpha1.NamespaceFilter{Patterns: []string{"test*"}}, // wildcard namespace pattern
			}},
		},
	}
	if err := controller.escalManager.Create(context.Background(), pol); err != nil {
		t.Fatalf("failed creating session deny policy: %v", err)
	}

	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	out := SubjectAccessReviewResponse{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out.Status.Allowed {
		t.Fatalf("expected denied due to session policy")
	}
	expReason := controller.finalizeReason("Denied by policy deny-pods-get-session; No breakglass flow available for your user", false, testGroupData.Clustername)
	if out.Status.Reason != expReason {
		t.Fatalf("expected reason %q got %q", expReason, out.Status.Reason)
	}

	// A global non-match and a session selector share a read, not a decision.
	global := pol.DeepCopy()
	global.Name = "global-selector"
	global.ResourceVersion, global.UID = "", ""
	global.Spec.AppliesTo = nil
	global.Spec.Rules[0].Namespaces = &breakglassv1alpha1.NamespaceFilter{
		SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"env": "other"}}},
	}
	require.NoError(t, controller.escalManager.Create(t.Context(), global))
	pol.Spec.Rules[0].Namespaces = &breakglassv1alpha1.NamespaceFilter{
		SelectorTerms: []breakglassv1alpha1.NamespaceSelectorTerm{{MatchLabels: map[string]string{"env": "prod"}}},
	}
	require.NoError(t, controller.escalManager.Update(t.Context(), pol))
	reads := 0
	controller.SetNamespaceLabelsFetchFn(func(context.Context, string, string) (map[string]string, error) {
		reads++
		if reads > 1 {
			return nil, errors.New("labels unavailable")
		}
		return map[string]string{"env": "prod"}, nil
	})
	for i, reason := range []string{expReason, "DenyPolicy evaluation failed"} {
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes)))
		require.Equal(t, http.StatusOK, w.Code)
		var result SubjectAccessReviewResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		require.False(t, result.Status.Allowed)
		require.Contains(t, result.Status.Reason, reason)
		require.Equal(t, i+1, reads)
	}
}

// Tests that when the ClusterConfig cannot be fetched (REST config missing) the controller
// falls back to legacy path and returns a 200 with allowed=false (no 500 internal error).
func TestMissingRestConfigFallback(t *testing.T) {
	controller := SetupController(nil)
	// Force canDoFn to attempt to use provided rest.Config (which will fail retrieval when we clear provider)
	controller.canDoFn = alwaysCanNotDo
	// Replace client provider with one that always errors for GetRESTConfig / Get
	controller.ccProvider = cluster.NewClientProvider(controller.escalManager.Client, controller.log)
	// Delete existing ClusterConfig so provider.GetRESTConfig will fail authorization/lookup.
	cfg := &breakglassv1alpha1.ClusterConfig{ObjectMeta: metav1.ObjectMeta{Name: testGroupData.Clustername, Namespace: "default"}}
	_ = controller.escalManager.Delete(context.Background(), cfg)

	engine := gin.New()
	_ = controller.Register(engine.Group(""))
	inBytes, _ := json.Marshal(sar)
	req, _ := http.NewRequest(http.MethodPost, "/authorize/"+testGroupData.Clustername, bytes.NewReader(inBytes))
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	resp := w.Result()
	if resp.StatusCode != http.StatusOK { // expect graceful denial, not 500
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	out := SubjectAccessReviewResponse{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Status.Allowed { // should be denied since no RBAC & no escalation logic triggered
		t.Fatalf("expected denied when rest config missing")
	}
}

// Tests authorizeViaSessions by standing up a fake kube-apiserver endpoint that
// accepts SubjectAccessReview create and responds allowed=true for the given
// granted group.
func TestAuthorizeViaSessions_AllowsWhenSessionSARAllowed(t *testing.T) {
	controller := SetupController(nil)

	// Build a single active session that would be used for session SAR
	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-sar-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "breakglass-create-all",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	// Start HTTP test server that simulates kube-apiserver SubjectAccessReview endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews" || r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews/") {
			w.Header().Set("Content-Type", "application/json")
			// respond with allowed true
			_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	allowed, grp, name, impersonated := controller.authorizeViaSessions(context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, sar, "test-cluster")
	if !allowed {
		t.Fatalf("expected session SAR to allow but it did not")
	}
	if grp != ses.Spec.GrantedGroup {
		t.Fatalf("expected granted group %s got %s", ses.Spec.GrantedGroup, grp)
	}
	if name != ses.Name {
		t.Fatalf("expected session name %s got %s", ses.Name, name)
	}
	if impersonated != grp {
		t.Fatalf("expected impersonated group to equal granted group %s got %s", grp, impersonated)
	}
}

// Session SAR probes must not emit an allow-labelled metric until the final
// live fence accepts the candidate.
func TestAuthorizeViaSessions_DefersAllowMetricUntilFinalFence(t *testing.T) {
	controller := SetupController(nil)
	metrics.EscalationIDPAuthorizationChecks.Reset()
	defer metrics.EscalationIDPAuthorizationChecks.Reset()

	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-idp-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup:         "breakglass-create-all",
			IdentityProviderName: "keycloak-prod",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews" || r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews/") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	allowed, _, _, _ := controller.authorizeViaSessions(context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, sar, "test-cluster")
	if !allowed {
		t.Fatalf("expected IDP session SAR to allow but it did not")
	}

	metricValue := testutil.ToFloat64(metrics.EscalationIDPAuthorizationChecks.WithLabelValues(
		ses.Spec.GrantedGroup,
		ses.Spec.IdentityProviderName,
		"allowed",
	))
	if metricValue != 0 {
		t.Fatalf("session SAR probe must not record an allow event before final fence, got %v", metricValue)
	}

	// Persist the same candidate and run the final response path. Only now may
	// the allow-labelled IDP metric be emitted.
	ses.Namespace = "default"
	require.NoError(t, controller.sesManager.Client.Create(context.Background(), &ses))
	authClient, err := cluster.NewAuthorizationClient(rc)
	require.NoError(t, err)
	_, _, _, _, candidates := controller.authorizeViaSessionsWithCandidates(context.Background(), &cluster.WebhookClients{Authorization: authClient}, nil, []breakglassv1alpha1.BreakglassSession{ses}, sar, "test-cluster")
	state := &authorizeState{
		ctx: context.Background(), clusterName: "test-cluster", allowed: true, allowSource: "session",
		allowedSessions: candidates, sessions: []breakglassv1alpha1.BreakglassSession{ses}, reqLog: zap.NewNop().Sugar(),
		sar: sar,
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	controller.sendAuthorizationResponse(c, state)
	metricValue = testutil.ToFloat64(metrics.EscalationIDPAuthorizationChecks.WithLabelValues(
		ses.Spec.GrantedGroup,
		ses.Spec.IdentityProviderName,
		"allowed",
	))
	if metricValue != 1 {
		t.Fatalf("expected final fenced IDP authorization to record 1 allowed event, got %v", metricValue)
	}
}

// Test that authorizeViaSessions also allows when a prefixed group variant matches the SAR
func TestAuthorizeViaSessions_PrefixedAllowed(t *testing.T) {
	controller := SetupController(nil)

	// Build a single active session
	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-pref-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "breakglass-create-all",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	// configure controller to have an OIDC prefix that the cluster expects
	controller.config.Kubernetes.OIDCPrefixes = []string{"oidc:"}

	// Start HTTP test server that simulates kube-apiserver SubjectAccessReview endpoint
	// but responds allowed=true only for the prefixed group
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews" || r.URL.Path == "/apis/authorization.k8s.io/v1/subjectaccessreviews/") {
			// inspect raw body and allow if it contains the prefixed group string
			bodyBytes, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				http.Error(w, "failed to read body", http.StatusInternalServerError)
				return
			}
			bodyStr := string(bodyBytes)
			allow := false
			if strings.Contains(bodyStr, "oidc:breakglass-create-all") || strings.Contains(bodyStr, "\"groups\":\"breakglass-create-all\"") || strings.Contains(bodyStr, "\"groups\":[\"breakglass-create-all\"") {
				allow = true
			}
			w.Header().Set("Content-Type", "application/json")
			if allow {
				_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
			} else {
				_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":false}}`)
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	// craft an incoming SAR that includes the prefixed incoming group to trigger detection
	prefSAR := sar
	prefSAR.Spec.Groups = []string{"oidc:breakglass-create-all"}

	allowed, grp, name, impersonated := controller.authorizeViaSessions(context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, prefSAR, "test-cluster")
	if !allowed {
		t.Fatalf("expected prefixed session SAR to allow but it did not")
	}
	if grp != ses.Spec.GrantedGroup {
		t.Fatalf("expected granted group %s got %s", ses.Spec.GrantedGroup, grp)
	}
	if name != ses.Name {
		t.Fatalf("expected session name %s got %s", ses.Name, name)
	}
	if impersonated != "oidc:breakglass-create-all" {
		t.Fatalf("expected impersonated group to be oidc:breakglass-create-all but got %s", impersonated)
	}
}

// TestAuthorizeViaSessions_SuffixOnlyNoLongerSetsPrefix verifies that the old
// HasPrefix+HasSuffix matching no longer detects a primary prefix for ordering.
// Previously, an incoming group like "oidc:cluster-admins" would match allowed
// group "admins" via suffix, setting primaryPrefix. The exact prefix+group lookup
// now correctly skips it, so the plain group is tried first (no primaryPrefix).
// Authorization still succeeds via the raw group fallback — the change is about
// prefix detection ordering, not about blocking access.
func TestAuthorizeViaSessions_SuffixOnlyNoLongerSetsPrefix(t *testing.T) {
	controller := SetupController(nil)

	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-suffix-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "admins",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	controller.config.Kubernetes.OIDCPrefixes = []string{"oidc:"}

	// Mock SAR server that records the first impersonated group and always allows
	var firstGroupSeen string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || (r.URL.Path != "/apis/authorization.k8s.io/v1/subjectaccessreviews" && r.URL.Path != "/apis/authorization.k8s.io/v1/subjectaccessreviews/") {
			http.NotFound(w, r)
			return
		}
		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)
		mu.Lock()
		if firstGroupSeen == "" {
			// Detect which group was tried first by checking body content
			if strings.Contains(bodyStr, "oidc:admins") {
				firstGroupSeen = "oidc:admins"
			} else if strings.Contains(bodyStr, "admins") {
				firstGroupSeen = "admins"
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	// Incoming group "oidc:cluster-admins" has prefix "oidc:" and suffix "admins"
	// but is NOT exactly "oidc:" + "admins" = "oidc:admins"
	suffixSAR := sar
	suffixSAR.Spec.Groups = []string{"oidc:cluster-admins"}

	allowed, _, _, _ := controller.authorizeViaSessions(context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, suffixSAR, "test-cluster")
	if !allowed {
		t.Fatal("expected authorization to succeed via raw group fallback")
	}

	mu.Lock()
	defer mu.Unlock()
	// Without prefix detection, the plain group "admins" should be tried first
	// (not "oidc:admins" which would be first if primaryPrefix were detected)
	if firstGroupSeen != "admins" {
		t.Fatalf("expected first SAR group to be 'admins' (no prefix priority) but got %q", firstGroupSeen)
	}
}

// Test that authorizeViaSessions properly reports errors when SAR creation fails
func TestAuthorizeViaSessions_ErrorPath(t *testing.T) {
	controller := SetupController(nil)

	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-err-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "breakglass-create-all",
		},
	}

	// Start HTTP test server that simulates kube-apiserver and returns an error status code
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	allowed, _, _, _ := controller.authorizeViaSessions(context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, sar, "test-cluster")
	if allowed {
		t.Fatalf("expected session SAR to not allow when server errors")
	}
}

// TestGetSessionsWithIDPMismatchInfo_Matching verifies IDP matching in session filtering
func TestGetSessionsWithIDPMismatchInfo_Matching(t *testing.T) {
	// Create sessions directly as slices to bypass field selector issues
	keycloakSession := NewBreakglassSession("testuser", "test-cluster", "admin")
	keycloakSession.Name = "session-keycloak"
	keycloakSession.Namespace = "default"
	keycloakSession.Spec.IdentityProviderName = "keycloak"
	keycloakSession.Spec.IdentityProviderIssuer = "https://keycloak.example.com"
	keycloakSession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)), // Set to future so NOT retained
	}

	// Session with ldap IDP
	ldapSession := NewBreakglassSession("testuser", "test-cluster", "readonly")
	ldapSession.Name = "session-ldap"
	ldapSession.Namespace = "default"
	ldapSession.Spec.IdentityProviderName = "ldap"
	ldapSession.Spec.IdentityProviderIssuer = "https://ldap.example.com"
	ldapSession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)), // Set to future so NOT retained
	}

	// Session with AllowIDPMismatch flag
	flexibleSession := NewBreakglassSession("testuser", "test-cluster", "viewer")
	flexibleSession.Name = "session-flexible"
	flexibleSession.Namespace = "default"
	flexibleSession.Spec.AllowIDPMismatch = true
	flexibleSession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)), // Set to future so NOT retained
	}

	// Create a mock session manager that returns our sessions
	allSessions := []breakglassv1alpha1.BreakglassSession{keycloakSession, ldapSession, flexibleSession}

	// Create a mock SessionManager by wrapping the real one but stubbing the selector query
	// For now, we'll directly test the filtering logic without the client
	tests := []struct {
		name               string
		issuer             string
		expectedMatches    int
		expectedMismatches int
	}{
		{
			name:               "Keycloak issuer - keycloak and flexible sessions match",
			issuer:             "https://keycloak.example.com",
			expectedMatches:    2, // keycloak-session + flexible-session
			expectedMismatches: 1, // ldap-session
		},
		{
			name:               "LDAP issuer - ldap and flexible sessions match",
			issuer:             "https://ldap.example.com",
			expectedMatches:    2, // ldap-session + flexible-session
			expectedMismatches: 1, // keycloak-session
		},
		{
			name:               "No issuer - all sessions match (backward compatibility)",
			issuer:             "",
			expectedMatches:    3,
			expectedMismatches: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Manually replicate the filtering logic from getSessionsWithIDPMismatchInfo
			out := make([]breakglassv1alpha1.BreakglassSession, 0, len(allSessions))
			idpMismatches := make([]breakglassv1alpha1.BreakglassSession, 0)
			now := time.Now()

			for _, s := range allSessions {
				if breakglass.IsSessionRetained(s) {
					continue
				}
				if s.Status.RejectedAt.IsZero() && !s.Status.ExpiresAt.IsZero() && s.Status.ExpiresAt.After(now) {
					// If issuer is provided and session does NOT allow IDP mismatch,
					// only include sessions that match the issuer (multi-IDP mode)
					if tt.issuer != "" && !s.Spec.AllowIDPMismatch && s.Spec.IdentityProviderIssuer != tt.issuer {
						// Track sessions filtered out due to IDP mismatch
						idpMismatches = append(idpMismatches, s)
						continue
					}
					out = append(out, s)
				}
			}

			if len(out) != tt.expectedMatches {
				t.Errorf("Expected %d matched sessions, got %d", tt.expectedMatches, len(out))
			}

			if len(idpMismatches) != tt.expectedMismatches {
				t.Errorf("Expected %d mismatched sessions, got %d", tt.expectedMismatches, len(idpMismatches))
			}
		})
	}
}

// TestAllowIDPMismatch_DisablesIDPFilter verifies that AllowIDPMismatch bypasses issuer checks
func TestAllowIDPMismatch_DisablesIDPFilter(t *testing.T) {
	// Session marked to allow IDP mismatch (legacy session from before IDP tracking)
	legacySession := NewBreakglassSession("testuser", "test-cluster", "admin")
	legacySession.Name = "legacy-session"
	legacySession.Namespace = "default"
	legacySession.Spec.AllowIDPMismatch = true
	// No IdentityProviderName or IdentityProviderIssuer set
	legacySession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)), // Set to future so NOT retained
	}

	// Test the filtering logic directly without relying on client queries
	sessions := []breakglassv1alpha1.BreakglassSession{legacySession}
	out := make([]breakglassv1alpha1.BreakglassSession, 0, len(sessions))
	idpMismatches := make([]breakglassv1alpha1.BreakglassSession, 0)
	now := time.Now()
	issuer := "https://keycloak.example.com" // Different issuer

	for _, s := range sessions {
		if breakglass.IsSessionRetained(s) {
			continue
		}
		if s.Status.RejectedAt.IsZero() && !s.Status.ExpiresAt.IsZero() && s.Status.ExpiresAt.After(now) {
			// If issuer is provided and session does NOT allow IDP mismatch,
			// only include sessions that match the issuer (multi-IDP mode)
			if issuer != "" && !s.Spec.AllowIDPMismatch && s.Spec.IdentityProviderIssuer != issuer {
				// Track sessions filtered out due to IDP mismatch
				idpMismatches = append(idpMismatches, s)
				continue
			}
			out = append(out, s)
		}
	}

	if len(out) != 1 {
		t.Errorf("Expected 1 matched session (AllowIDPMismatch=true), got %d", len(out))
	}

	if len(idpMismatches) != 0 {
		t.Errorf("Expected 0 mismatched sessions, got %d", len(idpMismatches))
	}
}

// TestIDPMismatchErrorInfo verifies mismatched sessions track IDP info correctly
func TestIDPMismatchErrorInfo(t *testing.T) {
	// Create multiple sessions with different IDPs
	keycloakSession := NewBreakglassSession("testuser", "test-cluster", "admin")
	keycloakSession.Name = "session-keycloak"
	keycloakSession.Namespace = "default"
	keycloakSession.Spec.IdentityProviderName = "keycloak"
	keycloakSession.Spec.IdentityProviderIssuer = "https://keycloak.example.com"
	keycloakSession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)),
	}

	ldapSession := NewBreakglassSession("testuser", "test-cluster", "viewer")
	ldapSession.Name = "session-ldap"
	ldapSession.Namespace = "default"
	ldapSession.Spec.IdentityProviderName = "ldap"
	ldapSession.Spec.IdentityProviderIssuer = "https://ldap.example.com"
	ldapSession.Status = breakglassv1alpha1.BreakglassSessionStatus{
		State:         breakglassv1alpha1.SessionStateApproved,
		ApprovedAt:    metav1.Now(),
		ExpiresAt:     metav1.NewTime(time.Now().Add(1 * time.Hour)),
		RetainedUntil: metav1.NewTime(time.Now().Add(24 * time.Hour)),
	}

	// Test the filtering logic directly
	sessions := []breakglassv1alpha1.BreakglassSession{keycloakSession, ldapSession}
	out := make([]breakglassv1alpha1.BreakglassSession, 0, len(sessions))
	idpMismatches := make([]breakglassv1alpha1.BreakglassSession, 0)
	now := time.Now()
	issuer := "https://okta.example.com" // Different from both sessions

	for _, s := range sessions {
		if breakglass.IsSessionRetained(s) {
			continue
		}
		if s.Status.RejectedAt.IsZero() && !s.Status.ExpiresAt.IsZero() && s.Status.ExpiresAt.After(now) {
			// If issuer is provided and session does NOT allow IDP mismatch,
			// only include sessions that match the issuer (multi-IDP mode)
			if issuer != "" && !s.Spec.AllowIDPMismatch && s.Spec.IdentityProviderIssuer != issuer {
				// Track sessions filtered out due to IDP mismatch
				idpMismatches = append(idpMismatches, s)
				continue
			}
			out = append(out, s)
		}
	}

	if len(out) != 0 {
		t.Errorf("Expected 0 matched sessions, got %d", len(out))
	}

	if len(idpMismatches) != 2 {
		t.Errorf("Expected 2 mismatched sessions, got %d", len(idpMismatches))
	}

	// Verify we can extract IDP names from mismatched sessions (for error message)
	idpSet := make(map[string]bool)
	for _, s := range idpMismatches {
		if s.Spec.IdentityProviderName != "" {
			idpSet[s.Spec.IdentityProviderName] = true
		}
	}

	if len(idpSet) != 2 {
		t.Errorf("Expected 2 unique IDPs in mismatches, got %d", len(idpSet))
	}

	if !idpSet["keycloak"] || !idpSet["ldap"] {
		t.Errorf("Expected keycloak and ldap in mismatched IDPs, got %v", idpSet)
	}
}

// TestAuthorizeViaSessions_NonResourceAttributes verifies that NonResourceAttributes SARs
// (e.g., /healthz, /api) are correctly proxied through session-based authorization.
// Previously, the function returned false immediately when ResourceAttributes was nil.
func TestAuthorizeViaSessions_NonResourceAttributes(t *testing.T) {
	controller := SetupController(nil)

	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-nonresource-1"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "breakglass-admin",
		},
		Status: breakglassv1alpha1.BreakglassSessionStatus{
			State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)),
		},
	}

	// Track the proxied SAR to verify correct forwarding
	var capturedBody []byte

	// Start HTTP test server that simulates kube-apiserver SubjectAccessReview endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/apis/authorization.k8s.io/v1/subjectaccessreviews") {
			var readErr error
			capturedBody, readErr = io.ReadAll(r.Body)
			if readErr != nil {
				http.Error(w, "failed to read body", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"apiVersion":"authorization.k8s.io/v1","kind":"SubjectAccessReview","status":{"allowed":true}}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	rc := &rest.Config{Host: srv.URL, ContentConfig: rest.ContentConfig{ContentType: "application/json"}, TLSClientConfig: rest.TLSClientConfig{Insecure: true}}

	nonResourceSAR := authorization.SubjectAccessReview{
		Spec: authorization.SubjectAccessReviewSpec{
			User:   "testuser",
			Groups: []string{"system:authenticated"},
			NonResourceAttributes: &authorization.NonResourceAttributes{
				Path: "/healthz",
				Verb: "get",
			},
		},
	}

	allowed, grp, name, _ := controller.authorizeViaSessions(
		context.Background(), rc, []breakglassv1alpha1.BreakglassSession{ses}, nonResourceSAR, "test-cluster")

	if !allowed {
		t.Fatalf("expected NonResourceAttributes SAR to be allowed via session, but it was denied")
	}
	if grp != ses.Spec.GrantedGroup {
		t.Fatalf("expected granted group %s got %s", ses.Spec.GrantedGroup, grp)
	}
	if name != ses.Name {
		t.Fatalf("expected session name %s got %s", ses.Name, name)
	}

	// Verify the proxied SAR forwarded NonResourceAttributes (not ResourceAttributes).
	// The k8s client may use protobuf encoding, so we check for JSON key presence
	// in the serialized body as a best-effort assertion.
	bodyStr := string(capturedBody)
	assert.Contains(t, bodyStr, "nonResourceAttributes",
		"proxied SAR must contain nonResourceAttributes")
	assert.Contains(t, bodyStr, "/healthz",
		"proxied SAR must contain the requested path")
	assert.NotContains(t, bodyStr, "resourceAttributes",
		"proxied SAR must not contain resourceAttributes for a NonResourceAttributes request")
}

// TestAuthorizeViaSessions_NilAttributes verifies that sessions with neither
// ResourceAttributes nor NonResourceAttributes are properly rejected.
func TestAuthorizeViaSessions_NilAttributes(t *testing.T) {
	controller := SetupController(nil)

	ses := breakglassv1alpha1.BreakglassSession{
		ObjectMeta: metav1.ObjectMeta{Name: "sess-nil-attrs"},
		Spec: breakglassv1alpha1.BreakglassSessionSpec{
			GrantedGroup: "breakglass-admin",
		},
	}

	nilSAR := authorization.SubjectAccessReview{
		Spec: authorization.SubjectAccessReviewSpec{
			User: "testuser",
		},
	}

	allowed, _, _, _ := controller.authorizeViaSessions(
		context.Background(), nil, []breakglassv1alpha1.BreakglassSession{ses}, nilSAR, "test-cluster")

	if allowed {
		t.Fatalf("expected SAR with nil attributes to be rejected, but it was allowed")
	}
}

func TestNewWebhookController_FunctionalOptions(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	podFetchCalled := false
	customPodFetch := func(_ context.Context, _, _, _ string) (*corev1.Pod, error) {
		podFetchCalled = true
		return &corev1.Pod{}, nil
	}

	nsLabelsCalled := false
	customNsLabels := func(_ context.Context, _, _ string) (map[string]string, error) {
		nsLabelsCalled = true
		return map[string]string{"env": "test"}, nil
	}

	canDoCalled := false
	customCanDo := func(_ context.Context, _ *rest.Config, _ []string, _ authorization.SubjectAccessReview, _ string) (bool, error) {
		canDoCalled = true
		return true, nil
	}

	wc := NewWebhookController(
		logger.Sugar(),
		config.Config{},
		nil, nil, nil, nil,
		WithPodFetchFunc(customPodFetch),
		WithNamespaceLabelsFetchFunc(customNsLabels),
		WithCanDoFunc(customCanDo),
	)

	// Verify options were applied
	if wc.podFetchFn == nil {
		t.Fatal("expected podFetchFn to be set by option")
	}
	if wc.namespaceLabelsFetchFn == nil {
		t.Fatal("expected namespaceLabelsFetchFn to be set by option")
	}
	if wc.canDoFn == nil {
		t.Fatal("expected canDoFn to be set by option")
	}

	// Call the overridden functions to verify they work
	_, _ = wc.podFetchFn(context.Background(), "", "", "")
	if !podFetchCalled {
		t.Error("expected custom podFetchFn to be called")
	}

	_, _ = wc.namespaceLabelsFetchFn(context.Background(), "", "")
	if !nsLabelsCalled {
		t.Error("expected custom namespaceLabelsFetchFn to be called")
	}

	_, _ = wc.canDoFn(context.Background(), nil, nil, authorization.SubjectAccessReview{}, "")
	if !canDoCalled {
		t.Error("expected custom canDoFn to be called")
	}
}

func TestNewWebhookController_DefaultOptions(t *testing.T) {
	logger, _ := zap.NewDevelopment()

	// Constructor without options should use defaults
	wc := NewWebhookController(
		logger.Sugar(),
		config.Config{},
		nil, nil, nil, nil,
	)

	if wc.rateLimiter == nil {
		t.Fatal("expected rateLimiter to be initialized")
	}
	if wc.podFetchFn != nil {
		t.Error("expected podFetchFn to be nil by default")
	}
	if wc.namespaceLabelsFetchFn != nil {
		t.Error("expected namespaceLabelsFetchFn to be nil by default")
	}
}

func TestWithCanDoFunc_NilPanics(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic for nil fn, got none")
		}
	}()
	WithCanDoFunc(nil)
}
