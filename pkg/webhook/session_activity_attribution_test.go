package webhook

import (
	"context"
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
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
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
