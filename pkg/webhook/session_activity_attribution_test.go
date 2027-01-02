package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	authorization "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	"github.com/telekom/k8s-breakglass/pkg/config"
)

// TestAuthorizationRecordsActivityForEverySessionThatAllows runs the group check, the final live check and the
// flush together: every session that allowed the request counts as used, a session that did not contribute does not.
func TestAuthorizationRecordsActivityForEverySessionThatAllows(t *testing.T) {
	ses := func(n, g string) breakglassv1alpha1.BreakglassSession {
		return breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: n, Namespace: "breakglass", UID: types.UID(n)},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: g, IdleTimeout: "30m"},
			Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour))},
		}
	}
	for name, tc := range map[string]struct {
		sessions []breakglassv1alpha1.BreakglassSession
		can      func([]string) bool
		want     []int64
	}{
		"one session":        {[]breakglassv1alpha1.BreakglassSession{ses("a", "ga")}, func([]string) bool { return true }, []int64{1}},
		"only second allows": {[]breakglassv1alpha1.BreakglassSession{ses("a", "ga"), ses("b", "gb")}, func(g []string) bool { return slices.Contains(g, "gb") }, []int64{0, 1}},
		"both allow":         {[]breakglassv1alpha1.BreakglassSession{ses("a", "ga"), ses("b", "gb")}, func([]string) bool { return true }, []int64{1, 1}},
		"both needed":        {[]breakglassv1alpha1.BreakglassSession{ses("a", "ga"), ses("b", "gb")}, func(g []string) bool { return len(g) == 2 }, []int64{1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{})
			groups := []string{}
			for i := range tc.sessions {
				b = b.WithObjects(&tc.sessions[i])
				groups = append(groups, tc.sessions[i].Spec.GrantedGroup)
			}
			c := b.Build()
			tr := NewActivityTracker(c, WithFlushInterval(time.Hour))
			defer tr.Stop(context.Background())
			wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(c), activityTracker: tr,
				canDoFn: func(_ context.Context, _ *rest.Config, g []string, _ authorization.SubjectAccessReview, _ string) (bool, error) {
					return tc.can(g), nil
				}}
			s := &authorizeState{ctx: context.Background(), clusterName: "cluster", groups: groups, sessions: tc.sessions, sar: sar,
				reqLog: zap.NewNop().Sugar(), phases: NewSARPhaseTracker("cluster", zap.NewNop().Sugar())}
			require.True(t, wc.performRBACCheck(nil, s))
			g, _ := gin.CreateTestContext(httptest.NewRecorder())
			wc.sendAuthorizationResponse(g, s)
			require.True(t, s.allowed)
			tr.flush(context.Background())
			var got []int64
			for i := range tc.sessions {
				var cur breakglassv1alpha1.BreakglassSession
				require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(&tc.sessions[i]), &cur))
				got = append(got, cur.Status.ActivityCount)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// TestAuthorizationRecordsActivityForEverySessionBoundWithOIDCPrefix covers the second check: the RoleBindings name
// "<prefix><group>", so the combined check denies and each session is checked on its own.
func TestAuthorizationRecordsActivityForEverySessionBoundWithOIDCPrefix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The client sends protobuf or JSON.
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		obj, _, err := clientgoscheme.Codecs.UniversalDeserializer().Decode(body, nil, nil)
		in, ok := obj.(*authorization.SubjectAccessReview)
		if err != nil || !ok {
			http.Error(w, "not a SubjectAccessReview", http.StatusBadRequest)
			return
		}
		in.Status.Allowed = slices.Contains([]string{"oidc:ga", "oidc:gb"}, in.Spec.Groups[0])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(in)
	}))
	defer srv.Close()
	authClient, err := cluster.NewAuthorizationClient(&rest.Config{Host: srv.URL})
	require.NoError(t, err)

	b := fake.NewClientBuilder().WithScheme(breakglass.Scheme).WithStatusSubresource(&breakglassv1alpha1.BreakglassSession{})
	var sessions []breakglassv1alpha1.BreakglassSession
	for _, n := range []string{"a", "b", "c"} {
		session := breakglassv1alpha1.BreakglassSession{
			ObjectMeta: metav1.ObjectMeta{Name: n, Namespace: "breakglass", UID: types.UID(n)},
			Spec:       breakglassv1alpha1.BreakglassSessionSpec{User: "user", Cluster: "cluster", GrantedGroup: "g" + n, IdleTimeout: "30m"},
			Status:     breakglassv1alpha1.BreakglassSessionStatus{State: breakglassv1alpha1.SessionStateApproved, ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour))},
		}
		sessions = append(sessions, session)
		b = b.WithObjects(&session)
	}
	c := b.Build()
	tr := NewActivityTracker(c, WithFlushInterval(time.Hour))
	defer tr.Stop(context.Background())
	wc := &WebhookController{log: zap.NewNop().Sugar(), sesManager: breakglass.NewSessionManagerWithClient(c), activityTracker: tr,
		config: config.Config{Kubernetes: config.Kubernetes{OIDCPrefixes: []string{"oidc:"}}}}

	allowed, _, _, _, candidates := wc.authorizeViaSessionsWithCandidates(context.Background(),
		&cluster.WebhookClients{Authorization: authClient}, nil, sessions, sar, "cluster")
	require.True(t, allowed)
	s := &authorizeState{ctx: context.Background(), clusterName: "cluster", allowed: allowed, allowSource: "session",
		sessions: sessions, allowedSessions: candidates, sar: sar, reqLog: zap.NewNop().Sugar()}
	g, _ := gin.CreateTestContext(httptest.NewRecorder())
	wc.sendAuthorizationResponse(g, s)
	require.True(t, s.allowed)
	tr.flush(context.Background())
	for i, want := range []int64{1, 1, 0} {
		var cur breakglassv1alpha1.BreakglassSession
		require.NoError(t, c.Get(context.Background(), client.ObjectKeyFromObject(&sessions[i]), &cur))
		require.Equal(t, want, cur.Status.ActivityCount, sessions[i].Name)
	}
}
