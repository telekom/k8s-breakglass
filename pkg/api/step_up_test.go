package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/telekom/k8s-breakglass/pkg/breakglass"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/debug"
	"github.com/telekom/k8s-breakglass/pkg/breakglass/escalation"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"go.uber.org/zap/zaptest"
)

const (
	stepUpApprovePath = "/api/breakglassSessions/s1/approve"
	stepUpActionPath  = "/api/breakglassSessions/:name/approve"
)

// stepUpController registers an approve route behind a fake authentication
// middleware that sets the claims of the test request.
type stepUpController struct{ claims jwt.MapClaims }

func (stepUpController) BasePath() string { return "breakglassSessions" }

func (stepUpController) Register(rg *gin.RouterGroup) error {
	rg.POST(":name/approve", func(c *gin.Context) { // echoes the body
		body, _ := io.ReadAll(c.Request.Body)
		c.String(http.StatusOK, string(body))
	})
	rg.GET(":name", func(c *gin.Context) { c.Status(http.StatusOK) })
	return nil
}

func (s stepUpController) Handlers() []gin.HandlerFunc {
	return []gin.HandlerFunc{func(c *gin.Context) {
		if s.claims != nil {
			c.Set("raw_claims", s.claims)
			c.Set("authenticated_username", s.claims["preferred_username"])
		}
	}}
}

func newStepUpServer(t *testing.T, stepUp config.StepUp, claims jwt.MapClaims) *Server {
	t.Helper()
	gin.SetMode(gin.TestMode)
	server := NewServer(zaptest.NewLogger(t), config.Config{Server: config.Server{AllowedOrigins: []string{"https://ui.example.com"}}, StepUp: stepUp}, true, &AuthHandler{})
	require.NoError(t, server.RegisterAll([]APIController{stepUpController{claims: claims}}))
	return server
}

func serveStepUp(server *Server, method, path, challenge string) *httptest.ResponseRecorder {
	return serveStepUpBody(server, method, path, challenge, "")
}

func serveStepUpBody(server *Server, method, path, challenge, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if challenge != "" {
		req.Header.Set(StepUpChallengeHeader, challenge)
	}
	w := httptest.NewRecorder()
	server.gin.ServeHTTP(w, req)
	return w
}

// approve performs the challenge round trip and returns the final response.
func approve(t *testing.T, server *Server) *httptest.ResponseRecorder {
	t.Helper()
	w := serveStepUp(server, http.MethodPost, stepUpApprovePath, "")
	if w.Code != http.StatusPreconditionRequired {
		return w
	}
	challenge := w.Header().Get(StepUpChallengeHeader)
	require.NotEmpty(t, challenge)
	return serveStepUp(server, http.MethodPost, stepUpApprovePath, challenge)
}

var maxAgeStepUp = config.StepUp{Enabled: true, MaxAuthAge: "5m"}

func TestStepUp(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name       string
		stepUp     config.StepUp
		claims     jwt.MapClaims
		wantCode   int
		wantHeader string
	}{
		{
			name:     "fresh token passes",
			stepUp:   maxAgeStepUp,
			claims:   jwt.MapClaims{"sub": "alice", "auth_time": float64(now.Add(-time.Minute).Unix())},
			wantCode: http.StatusOK,
		},
		{
			name:       "stale auth_time is rejected",
			stepUp:     maxAgeStepUp,
			claims:     jwt.MapClaims{"sub": "alice", "auth_time": float64(now.Add(-time.Hour).Unix())},
			wantCode:   http.StatusUnauthorized,
			wantHeader: `Bearer error="insufficient_user_authentication", error_description="authentication is not recent enough", max_age="300"`,
		},
		{
			name:       "future auth_time is rejected",
			stepUp:     maxAgeStepUp,
			claims:     jwt.MapClaims{"sub": "alice", "auth_time": float64(now.Add(time.Hour).Unix())},
			wantCode:   http.StatusUnauthorized,
			wantHeader: `Bearer error="insufficient_user_authentication", error_description="authentication is not recent enough", max_age="300"`,
		},
		{
			name:       "missing auth_time is rejected",
			stepUp:     maxAgeStepUp,
			claims:     jwt.MapClaims{"sub": "alice"},
			wantCode:   http.StatusUnauthorized,
			wantHeader: `Bearer error="insufficient_user_authentication", error_description="auth_time claim missing", max_age="300"`,
		},
		{
			name:     "accepted acr passes",
			stepUp:   config.StepUp{Enabled: true, RequiredACR: []string{"gold", "platinum"}},
			claims:   jwt.MapClaims{"sub": "alice", "acr": "gold"},
			wantCode: http.StatusOK,
		},
		{
			name:       "wrong acr is rejected",
			stepUp:     config.StepUp{Enabled: true, RequiredACR: []string{"gold", "platinum"}},
			claims:     jwt.MapClaims{"sub": "alice", "acr": "1"},
			wantCode:   http.StatusUnauthorized,
			wantHeader: `Bearer error="insufficient_user_authentication", error_description="authentication context class not accepted", acr_values="gold platinum"`,
		},
		{
			name:     "missing claims fail closed",
			stepUp:   maxAgeStepUp,
			wantCode: http.StatusUnauthorized,
		},
		{
			name:     "flag off leaves stale token unchanged",
			stepUp:   config.StepUp{MaxAuthAge: "5m"},
			claims:   jwt.MapClaims{"sub": "alice"},
			wantCode: http.StatusOK,
		},
		{
			name:     "action outside the list is not checked",
			stepUp:   config.StepUp{Enabled: true, MaxAuthAge: "5m", Actions: []string{"debugSession.approve"}},
			claims:   jwt.MapClaims{"sub": "alice"},
			wantCode: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := approve(t, newStepUpServer(t, tt.stepUp, tt.claims))
			assert.Equal(t, tt.wantCode, w.Code, w.Body.String())
			assert.Equal(t, tt.wantHeader, w.Header().Get("WWW-Authenticate"))
		})
	}
}

func TestStepUpChallenge(t *testing.T) {
	claims := jwt.MapClaims{"sub": "alice", "sid": "s-1", "auth_time": float64(time.Now().Unix())}

	t.Run("replayed challenge is rejected", func(t *testing.T) {
		server := newStepUpServer(t, maxAgeStepUp, claims)
		first := serveStepUp(server, http.MethodPost, stepUpApprovePath, "")
		require.Equal(t, http.StatusPreconditionRequired, first.Code)
		challenge := first.Header().Get(StepUpChallengeHeader)

		require.Equal(t, http.StatusOK, serveStepUp(server, http.MethodPost, stepUpApprovePath, challenge).Code)
		replay := serveStepUp(server, http.MethodPost, stepUpApprovePath, challenge)
		assert.Equal(t, http.StatusPreconditionRequired, replay.Code)
		assert.NotEqual(t, challenge, replay.Header().Get(StepUpChallengeHeader))
	})

	t.Run("challenge is bound to the target", func(t *testing.T) {
		server := newStepUpServer(t, maxAgeStepUp, claims)
		challenge := serveStepUp(server, http.MethodPost, stepUpApprovePath, "").Header().Get(StepUpChallengeHeader)
		other := serveStepUp(server, http.MethodPost, "/api/breakglassSessions/s2/approve", challenge)
		assert.Equal(t, http.StatusPreconditionRequired, other.Code)
	})

	t.Run("challenge is bound to issuer, user, session, query and body", func(t *testing.T) {
		const path, body = stepUpApprovePath + "?namespace=a", `{"reason":"x"}`
		for name, change := range map[string]struct {
			claim      string
			value      any
			path, body string
		}{
			"issuer":              {claim: "iss", value: "https://other", path: path, body: body},
			"subject":             {claim: "sub", value: "bob", path: path, body: body},
			"user without a sub":  {claim: "preferred_username", value: "bob", path: path, body: body},
			"IdP session":         {claim: "sid", value: "s-2", path: path, body: body},
			"auth_time":           {claim: "auth_time", value: float64(time.Now().Add(-time.Minute).Unix()), path: path, body: body},
			"namespace query":     {path: stepUpApprovePath + "?namespace=b", body: body},
			"request body":        {path: path, body: `{"reason":"y"}`},
			"nothing (unchanged)": {path: path, body: body},
		} {
			t.Run(name, func(t *testing.T) {
				claims := jwt.MapClaims{"iss": "https://idp", "sid": "s-1", "auth_time": float64(time.Now().Unix()), "preferred_username": "alice"}
				if change.claim != "preferred_username" {
					claims["sub"] = "alice"
				}
				server := newStepUpServer(t, maxAgeStepUp, claims)
				challenge := serveStepUpBody(server, http.MethodPost, path, "", body).Header().Get(StepUpChallengeHeader)
				require.NotEmpty(t, challenge)
				if change.claim != "" {
					claims[change.claim] = change.value
				}
				w := serveStepUpBody(server, http.MethodPost, change.path, challenge, change.body)
				if change.claim == "" && change.path == path && change.body == body {
					assert.Equal(t, http.StatusOK, w.Code)
					assert.Equal(t, body, w.Body.String(), "the handler must still see the body")
					return
				}
				assert.Equal(t, http.StatusPreconditionRequired, w.Code)
			})
		}
	})

	t.Run("oversized body is rejected", func(t *testing.T) {
		server := newStepUpServer(t, maxAgeStepUp, claims)
		w := serveStepUpBody(server, http.MethodPost, stepUpApprovePath, "", strings.Repeat("x", 1<<20+1))
		assert.Equal(t, http.StatusRequestEntityTooLarge, w.Code)
		assert.Empty(t, w.Header().Get(StepUpChallengeHeader))
	})

	t.Run("expired challenge is rejected", func(t *testing.T) {
		store := &stepUpChallengeStore{byKey: map[stepUpDigest]stepUpChallenge{}}
		now := time.Now()
		nonce, _, ok := store.issue(digest("u"), digest("k"), now)
		require.True(t, ok)
		assert.False(t, store.consume(digest("k"), nonce, now.Add(stepUpChallengeTTL+time.Second)))
	})

	t.Run("concurrent use is accepted once", func(t *testing.T) {
		server := newStepUpServer(t, maxAgeStepUp, claims)
		challenge := serveStepUp(server, http.MethodPost, stepUpApprovePath, "").Header().Get(StepUpChallengeHeader)
		var accepted atomic.Int32
		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				if serveStepUp(server, http.MethodPost, stepUpApprovePath, challenge).Code == http.StatusOK {
					accepted.Add(1)
				}
			})
		}
		wg.Wait()
		assert.EqualValues(t, 1, accepted.Load())
	})

	t.Run("a flood by one user is bounded and does not block others", func(t *testing.T) {
		store := &stepUpChallengeStore{byKey: map[stepUpDigest]stepUpChallenge{}}
		now := time.Now()
		for i := range 2 * stepUpMaxUserChallenges {
			_, _, ok := store.issue(digest("mallory"), digest("mallory", i), now)
			assert.Equal(t, i < stepUpMaxUserChallenges, ok)
		}
		assert.Len(t, store.byKey, stepUpMaxUserChallenges)
		_, _, ok := store.issue(digest("alice"), digest("alice"), now)
		assert.True(t, ok, "another user still gets a challenge")

		later := now.Add(stepUpChallengeTTL + time.Second)
		_, _, ok = store.issue(digest("mallory"), digest("mallory"), later)
		assert.True(t, ok)
		assert.Len(t, store.byKey, 1, "expired challenges are dropped")
	})

	t.Run("limits answer 429 per user and 503 in total", func(t *testing.T) {
		for name, tt := range map[string]struct {
			sameUser bool
			entries  int
			want     int
		}{
			"per user": {sameUser: true, entries: stepUpMaxUserChallenges, want: http.StatusTooManyRequests},
			"total":    {entries: stepUpMaxChallenges, want: http.StatusServiceUnavailable},
		} {
			t.Run(name, func(t *testing.T) {
				s, err := newStepUp(maxAgeStepUp, zaptest.NewLogger(t))
				require.NoError(t, err)
				now := time.Now()
				s.now = func() time.Time { return now }
				user := digest("https://idp", "alice", "")
				for i := range tt.entries {
					owner := user
					if !tt.sameUser {
						owner = digest(i)
					}
					// The oldest challenge expires in 30s.
					s.challenges.byKey[digest("k", i)] = stepUpChallenge{user: owner, expires: now.Add(30*time.Second + time.Duration(i)*time.Millisecond)}
				}
				w := httptest.NewRecorder()
				_, engine := gin.CreateTestContext(w)
				engine.POST(stepUpActionPath, func(c *gin.Context) {
					c.Set("raw_claims", jwt.MapClaims{"iss": "https://idp", "sub": "alice", "auth_time": float64(now.Unix())})
				}, s.middleware())
				engine.ServeHTTP(w, httptest.NewRequest(http.MethodPost, stepUpApprovePath, nil))
				assert.Equal(t, tt.want, w.Code)
				assert.Empty(t, w.Header().Get(StepUpChallengeHeader))
				if tt.sameUser {
					assert.Equal(t, "31", w.Header().Get("Retry-After"))
				} else {
					assert.Empty(t, w.Header().Get("Retry-After"))
				}
			})
		}
	})

	t.Run("the store has a total limit", func(t *testing.T) {
		store := &stepUpChallengeStore{byKey: map[stepUpDigest]stepUpChallenge{}}
		now := time.Now()
		for i := range stepUpMaxChallenges {
			store.byKey[digest(i)] = stepUpChallenge{user: digest("u", i), expires: now.Add(stepUpChallengeTTL)}
		}
		_, _, ok := store.issue(digest("alice"), digest("alice"), now)
		assert.False(t, ok)
		assert.Len(t, store.byKey, stepUpMaxChallenges)
	})

	t.Run("read routes need no challenge", func(t *testing.T) {
		server := newStepUpServer(t, maxAgeStepUp, jwt.MapClaims{"sub": "alice"})
		assert.Equal(t, http.StatusOK, serveStepUp(server, http.MethodGet, "/api/breakglassSessions/s1", "").Code)
	})
}

func TestNewStepUpValidation(t *testing.T) {
	for name, cfg := range map[string]config.StepUp{
		"no requirement": {Enabled: true},
		"bad duration":   {Enabled: true, MaxAuthAge: "soon"},
		"negative":       {Enabled: true, MaxAuthAge: "-1m"},
		"below 1s":       {Enabled: true, MaxAuthAge: "500ms"},
		"acr newline":    {Enabled: true, RequiredACR: []string{"a\nb"}},
		"acr with quote": {Enabled: true, RequiredACR: []string{`a"b`}},
		"unknown action": {Enabled: true, MaxAuthAge: "5m", Actions: []string{"denyPolicy.update"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newStepUp(cfg, zaptest.NewLogger(t))
			assert.Error(t, err)
		})
	}
	s, err := newStepUp(config.StepUp{}, zaptest.NewLogger(t))
	assert.NoError(t, err)
	assert.Nil(t, s)
}

func TestStepUpStartupLog(t *testing.T) {
	for name, tt := range map[string]struct {
		stepUp    config.StepUp
		wantInfo  int
		wantWarns int
	}{
		"off":         {},
		"max age":     {stepUp: maxAgeStepUp, wantInfo: 1},
		"acr only":    {stepUp: config.StepUp{Enabled: true, RequiredACR: []string{"gold"}}, wantInfo: 1, wantWarns: 1},
		"age and acr": {stepUp: config.StepUp{Enabled: true, MaxAuthAge: "5m", RequiredACR: []string{"gold"}}, wantInfo: 1},
	} {
		t.Run(name, func(t *testing.T) {
			log, logs := observedLoggerForTest()
			server := NewServer(log, config.Config{Server: config.Server{AllowedOrigins: []string{"https://ui.example.com"}}, StepUp: tt.stepUp}, true, &AuthHandler{})
			t.Cleanup(server.Close)
			require.NoError(t, server.RegisterAll(nil))
			info := logs.FilterMessage("Step-up authentication enabled").All()
			require.Len(t, info, tt.wantInfo)
			assert.Equal(t, tt.wantWarns, logs.FilterMessageSnippet("PSM-14.47").Len())
			if name == "max age" {
				assert.Equal(t, "5m0s", info[0].ContextMap()["maxAuthAge"])
				assert.ElementsMatch(t, defaultStepUpActions, info[0].ContextMap()["actions"])
			}
		})
	}
}

func TestStepUpCORSHeaders(t *testing.T) {
	for _, stepUp := range []config.StepUp{maxAgeStepUp, {}} {
		t.Run(fmt.Sprintf("enabled=%t", stepUp.Enabled), func(t *testing.T) {
			server := newStepUpServer(t, stepUp, jwt.MapClaims{"sub": "alice"})
			serve := func(method string) http.Header {
				req := httptest.NewRequest(method, "https://api.example.com"+stepUpApprovePath, nil)
				req.Header.Set("Origin", "https://ui.example.com")
				req.Header.Set("Access-Control-Request-Method", http.MethodPost)
				w := httptest.NewRecorder()
				server.gin.ServeHTTP(w, req)
				return w.Header()
			}
			allowed := strings.Split(serve(http.MethodOptions).Get("Access-Control-Allow-Headers"), ",")
			exposed := strings.Split(serve(http.MethodPost).Get("Access-Control-Expose-Headers"), ",")
			assert.Equal(t, stepUp.Enabled, headerListContains(allowed, StepUpChallengeHeader))
			assert.Equal(t, stepUp.Enabled, headerListContains(exposed, StepUpChallengeHeader))
			assert.Equal(t, stepUp.Enabled, headerListContains(exposed, "WWW-Authenticate"))
		})
	}
}

// stepUpExemptRoutes are mutating user routes deliberately outside the action
// catalogue; the design doc (section 2.1) gives the reasons.
var stepUpExemptRoutes = map[string]bool{
	"POST /api/breakglassSessions/:name/withdraw": true,
	"POST /api/breakglassSessions/:name/drop":     true,
	"POST /api/debugSessions/:name/leave":         true,
	"POST /api/debugSessions/:name/terminal":      true,
}

// TestStepUpActionsMatchRoutes guards against route renames silently disabling
// step-up for an action, and against new mutating routes that nobody
// considered for the catalogue. The artifact route is checked in
// pkg/artifacts/host, which imports this package.
func TestStepUpActionsMatchRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	api := engine.Group("/api")
	for _, c := range []APIController{&breakglass.BreakglassSessionController{}, &debug.DebugSessionAPIController{}, escalation.NewBreakglassEscalationController(zaptest.NewLogger(t).Sugar(), nil, nil, "")} {
		require.NoError(t, c.Register(api.Group(c.BasePath())))
	}
	catalogue := map[string]bool{}
	for _, route := range stepUpActions {
		catalogue[route] = true
	}
	routes := map[string]bool{}
	for _, r := range engine.Routes() {
		route := r.Method + " " + r.Path
		routes[route] = true
		if r.Method != http.MethodGet {
			assert.True(t, catalogue[route] != stepUpExemptRoutes[route], "route %q must be either in stepUpActions or exempt", route)
		}
	}
	for action, route := range stepUpActions {
		if action != "debugSession.collectArtifacts" {
			assert.True(t, routes[route], "action %s: route %q is not registered", action, route)
		}
	}
}

type issuerLoader map[string]*config.IdentityProviderConfig

func (l issuerLoader) LoadIdentityProviderByIssuer(_ context.Context, issuer string) (*config.IdentityProviderConfig, error) {
	if cfg, ok := l[issuer]; ok {
		return cfg, nil
	}
	return nil, errors.New("unknown issuer")
}

// TestStepUpProtectsRealRoutes drives every session and debug-session action
// through the real authentication middleware with signed tokens of two IdPs.
func TestStepUpProtectsRealRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	log := zaptest.NewLogger(t)
	idps := []*signedOIDCServer{newSignedOIDCServer(t), newSignedOIDCServer(t)}
	loader := issuerLoader{}
	for _, idp := range idps {
		loader[idp.server.URL] = &config.IdentityProviderConfig{
			Name: idp.server.URL, Issuer: idp.server.URL, Authority: idp.server.URL,
			ExpectedAudience: "breakglass", CertificateAuthority: idp.caPEM, UserIdentifierClaim: "sub",
		}
	}
	auth := NewAuth(log.Sugar(), config.Config{}).WithIdentityProviderLoader(loader)

	stepUp := config.StepUp{Enabled: true, MaxAuthAge: "5m"}
	for action := range stepUpActions {
		stepUp.Actions = append(stepUp.Actions, action)
	}
	server := NewServer(log, config.Config{Server: config.Server{AllowedOrigins: []string{"https://ui.example.com"}}, StepUp: stepUp}, true, auth)
	t.Cleanup(server.Close)
	require.NoError(t, server.RegisterAll([]APIController{
		breakglass.NewBreakglassSessionController(log.Sugar(), config.Config{}, nil, nil, auth.Middleware(), "", nil, nil),
		debug.NewDebugSessionAPIController(log.Sugar(), nil, nil, auth.Middleware()),
	}))

	token := func(idp *signedOIDCServer, age time.Duration) string {
		return idp.token(t, idp.key, jwt.MapClaims{
			"iss": idp.server.URL, "aud": "breakglass", "sub": "alice",
			"exp": time.Now().Add(time.Minute).Unix(), "auth_time": time.Now().Add(-age).Unix(),
		})
	}
	calls := 0
	call := func(path, bearer, challenge string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		calls++
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:1234", calls) // stay below the per-IP rate limit
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set(StepUpChallengeHeader, challenge)
		w := httptest.NewRecorder()
		server.gin.ServeHTTP(w, req)
		return w
	}
	for action, route := range stepUpActions {
		if action == "debugSession.collectArtifacts" {
			continue // checked in pkg/artifacts/host
		}
		t.Run(action, func(t *testing.T) {
			path := strings.ReplaceAll(strings.TrimPrefix(route, http.MethodPost+" "), ":name", "s1")
			assert.Equal(t, http.StatusUnauthorized, call(path, "", "").Code)
			for _, idp := range idps {
				stale := call(path, token(idp, time.Hour), "")
				assert.Equal(t, http.StatusUnauthorized, stale.Code)
				assert.Contains(t, stale.Header().Get("WWW-Authenticate"), "insufficient_user_authentication")
			}
			first := call(path, token(idps[0], 0), "")
			require.Equal(t, http.StatusPreconditionRequired, first.Code)
			other := call(path, token(idps[1], 0), first.Header().Get(StepUpChallengeHeader))
			assert.Equal(t, http.StatusPreconditionRequired, other.Code, "same sub at another IdP")
		})
	}
}
