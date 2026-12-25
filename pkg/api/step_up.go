package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/telekom/k8s-breakglass/pkg/apiresponses"
	"github.com/telekom/k8s-breakglass/pkg/config"
	"github.com/telekom/k8s-breakglass/pkg/system"
	"go.uber.org/zap"
)

// StepUpChallengeHeader carries the server-issued, single-use step-up
// challenge. The server sets it on a 428 response; the client repeats the
// request with the same header.
const StepUpChallengeHeader = "X-Breakglass-Step-Up-Challenge"

const (
	stepUpChallengeTTL  = 2 * time.Minute
	stepUpMaxChallenges = 10000
	// stepUpMaxUserChallenges keeps one user from filling the store and
	// locking everyone else out of critical actions.
	stepUpMaxUserChallenges = 100
	stepUpClockSkew         = time.Minute
)

// stepUpActions maps the action names accepted in stepUp.actions to the
// "METHOD route" they guard. Routes are the Gin route patterns registered by
// the API controllers under /api.
var stepUpActions = map[string]string{
	"session.request":                       http.MethodPost + " /api/breakglassSessions",
	"session.approve":                       http.MethodPost + " /api/breakglassSessions/:name/approve",
	"session.reject":                        http.MethodPost + " /api/breakglassSessions/:name/reject",
	"session.cancel":                        http.MethodPost + " /api/breakglassSessions/:name/cancel",
	"debugSession.create":                   http.MethodPost + " /api/debugSessions",
	"debugSession.approve":                  http.MethodPost + " /api/debugSessions/:name/approve",
	"debugSession.reject":                   http.MethodPost + " /api/debugSessions/:name/reject",
	"debugSession.join":                     http.MethodPost + " /api/debugSessions/:name/join",
	"debugSession.renew":                    http.MethodPost + " /api/debugSessions/:name/renew",
	"debugSession.terminate":                http.MethodPost + " /api/debugSessions/:name/terminate",
	"debugSession.injectEphemeralContainer": http.MethodPost + " /api/debugSessions/:name/injectEphemeralContainer",
	"debugSession.createPodCopy":            http.MethodPost + " /api/debugSessions/:name/createPodCopy",
	"debugSession.createNodeDebugPod":       http.MethodPost + " /api/debugSessions/:name/createNodeDebugPod",
	"debugSession.collectArtifacts":         http.MethodPost + " /api/debugSessionArtifacts/:namespace/:session",
}

// defaultStepUpActions is the proposed critical-action list, pending
// confirmation by Platform IAM.
var defaultStepUpActions = []string{
	"session.request",
	"session.approve",
	"session.cancel",
	"debugSession.create",
	"debugSession.approve",
}

type stepUp struct {
	maxAuthAge  time.Duration
	requiredACR []string
	routes      map[string]string // "METHOD route" -> action name
	challenges  *stepUpChallengeStore
	log         *zap.Logger
	now         func() time.Time
}

// newStepUp validates cfg and returns nil when step-up is disabled.
func newStepUp(cfg config.StepUp, log *zap.Logger) (*stepUp, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	s := &stepUp{
		requiredACR: cfg.RequiredACR,
		routes:      map[string]string{},
		challenges:  &stepUpChallengeStore{byKey: map[stepUpDigest]stepUpChallenge{}},
		log:         log,
		now:         time.Now,
	}
	if cfg.MaxAuthAge != "" {
		d, err := time.ParseDuration(cfg.MaxAuthAge)
		if err != nil || d < time.Second {
			// auth_time and max_age have one-second resolution.
			return nil, fmt.Errorf("stepUp.maxAuthAge %q: must be a duration of at least 1s", cfg.MaxAuthAge)
		}
		s.maxAuthAge = d
	}
	for _, acr := range cfg.RequiredACR {
		if acr == "" || strings.ContainsFunc(acr, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' }) {
			return nil, fmt.Errorf("stepUp.requiredACR %q: must be non-empty printable ASCII without spaces, quotes or backslashes", acr)
		}
	}
	if s.maxAuthAge == 0 && len(s.requiredACR) == 0 {
		return nil, fmt.Errorf("stepUp.enabled requires stepUp.maxAuthAge or stepUp.requiredACR")
	}
	actions := cfg.Actions
	if len(actions) == 0 {
		actions = defaultStepUpActions
	}
	for _, action := range actions {
		route, ok := stepUpActions[action]
		if !ok {
			return nil, fmt.Errorf("stepUp.actions: unknown action %q", action)
		}
		s.routes[route] = action
	}
	return s, nil
}

// middleware must run after the authentication middleware, which sets the
// verified "raw_claims". Requests to non-critical routes pass through.
func (s *stepUp) middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		action, critical := s.routes[c.Request.Method+" "+c.FullPath()]
		if !critical {
			c.Next()
			return
		}
		rawClaims, _ := c.Get("raw_claims")
		claims, _ := rawClaims.(jwt.MapClaims)
		if claims == nil {
			apiresponses.RespondUnauthorized(c)
			c.Abort()
			return
		}
		if reason := s.insufficient(claims); reason != "" {
			system.GetReqLogger(c, s.log.Sugar()).Infow("step-up authentication required", "action", action, "reason", reason)
			s.requireAuthentication(c, reason)
			return
		}
		body, err := bufferBody(c.Request)
		if err != nil {
			status := http.StatusBadRequest
			if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
				status = http.StatusRequestEntityTooLarge
			}
			apiresponses.RespondError(c, status, "cannot read request body", "")
			c.Abort()
			return
		}
		now := s.now()
		user := digest(claims["iss"], claims["sub"], c.GetString("authenticated_username"))
		authTime, _ := numericClaim(claims["auth_time"])
		key := digest(user, claims["sid"], authTime, action, c.Request.URL.Path, c.Request.URL.RawQuery, sha256.Sum256(body))
		if s.challenges.consume(key, c.GetHeader(StepUpChallengeHeader), now) {
			c.Next()
			return
		}
		nonce, retryAfter, ok := s.challenges.issue(user, key, now)
		if !ok && retryAfter > 0 {
			apiresponses.RespondTooManyRequestsWithRetryAfter(c, strconv.Itoa(int(retryAfter/time.Second)+1), "too many pending step-up challenges for this user, try again later")
			c.Abort()
			return
		}
		if !ok {
			apiresponses.RespondError(c, http.StatusServiceUnavailable, "too many pending step-up challenges, try again later", "")
			c.Abort()
			return
		}
		c.Header(StepUpChallengeHeader, nonce)
		apiresponses.RespondError(c, http.StatusPreconditionRequired, "step-up challenge required",
			"repeat the request with the "+StepUpChallengeHeader+" response header")
		c.Abort()
	}
}

// insufficient returns why the token does not satisfy step-up, or "".
func (s *stepUp) insufficient(claims jwt.MapClaims) string {
	if s.maxAuthAge > 0 {
		authTime, ok := numericClaim(claims["auth_time"])
		if !ok {
			return "auth_time claim missing"
		}
		age := s.now().Sub(time.Unix(authTime, 0))
		if age > s.maxAuthAge || age < -stepUpClockSkew {
			return "authentication is not recent enough"
		}
	}
	if len(s.requiredACR) > 0 {
		acr, _ := claims["acr"].(string)
		if !slices.Contains(s.requiredACR, acr) {
			return "authentication context class not accepted"
		}
	}
	return ""
}

// requireAuthentication sends the RFC 9470 insufficient_user_authentication
// challenge.
func (s *stepUp) requireAuthentication(c *gin.Context, reason string) {
	params := []string{`error="insufficient_user_authentication"`, `error_description="` + reason + `"`}
	if s.maxAuthAge > 0 {
		params = append(params, `max_age="`+strconv.Itoa(int(s.maxAuthAge.Seconds()))+`"`)
	}
	if len(s.requiredACR) > 0 {
		params = append(params, `acr_values="`+strings.Join(s.requiredACR, " ")+`"`)
	}
	c.Header("WWW-Authenticate", "Bearer "+strings.Join(params, ", "))
	apiresponses.RespondUnauthorizedWithMessage(c, "step-up authentication required: "+reason)
	c.Abort()
}

// bufferBody reads the (size-limited) request body and puts it back for the
// handler.
func bufferBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

// stepUpDigest has a fixed size, so client-controlled claims, paths and
// queries cannot grow the challenge store beyond its entry limit.
type stepUpDigest [sha256.Size]byte

// digest hashes parts; %#v quotes strings, so the boundaries are unambiguous.
func digest(parts ...any) stepUpDigest {
	return sha256.Sum256(fmt.Appendf(nil, "%#v", parts))
}

func numericClaim(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

type stepUpChallenge struct {
	user    stepUpDigest
	nonce   string
	expires time.Time
}

// stepUpChallengeStore holds one outstanding challenge per binding key. issue
// scans the whole (bounded) map to drop expired entries and count the user's.
// ponytail: in-memory and per replica; a challenge issued by one replica is
// unknown to the others. Use session affinity or move to a shared store
// before running several API replicas with step-up enabled.
type stepUpChallengeStore struct {
	mu    sync.Mutex
	byKey map[stepUpDigest]stepUpChallenge
}

// At the per-user limit it returns how long until the user's oldest challenge
// expires; at the total limit retryAfter is 0.
func (s *stepUpChallengeStore) issue(user, key stepUpDigest, now time.Time) (nonce string, retryAfter time.Duration, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byKey, key) // a new challenge replaces the outstanding one
	pending, oldest := 0, now.Add(stepUpChallengeTTL)
	for k, ch := range s.byKey {
		if now.After(ch.expires) {
			delete(s.byKey, k)
		} else if ch.user == user {
			pending++
			if ch.expires.Before(oldest) {
				oldest = ch.expires
			}
		}
	}
	if pending >= stepUpMaxUserChallenges {
		return "", max(oldest.Sub(now), 1), false
	}
	if len(s.byKey) >= stepUpMaxChallenges {
		return "", 0, false
	}
	nonce = rand.Text()
	s.byKey[key] = stepUpChallenge{user: user, nonce: nonce, expires: now.Add(stepUpChallengeTTL)}
	return nonce, 0, true
}

// consume reports whether nonce is the outstanding challenge for key and
// removes it, so each challenge is accepted at most once.
func (s *stepUpChallengeStore) consume(key stepUpDigest, nonce string, now time.Time) bool {
	if nonce == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.byKey[key]
	if !ok || subtle.ConstantTimeCompare([]byte(ch.nonce), []byte(nonce)) != 1 {
		return false
	}
	delete(s.byKey, key)
	return !now.After(ch.expires)
}
