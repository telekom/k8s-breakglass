// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	apiresponses "github.com/telekom/k8s-breakglass/pkg/apiresponses"
	"github.com/telekom/k8s-breakglass/pkg/artifacts/backend"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/cluster"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/httpstream" //nolint:staticcheck // client-go spdy.Upgrader still returns this package's Connection
	remotecommandconsts "k8s.io/apimachinery/pkg/util/remotecommand"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/client-go/transport/spdy"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
)

const terminalRecordingDefaultRetention = 90 * 24 * time.Hour

const terminalRecordingFinalizeTimeout = 10 * time.Second

// Each recorder is bounded (see WithTerminalRecordingMaxBytes), including
// framing. Live streams per serving process are limited so authenticated
// clients cannot allocate unbounded buffers; this is the default limit.
const defaultConcurrentTerminalRecordings = 2

// TerminalRecordingConnectionBinding is the immutable authorization tuple
// supplied by the connection-lease service for one target stream.
type TerminalRecordingConnectionBinding struct {
	Namespace            string
	ClusterName          string
	SessionUID           string
	TargetPodUID         string
	TargetClusterUID     string
	LeaseUID             string
	Epoch                string
	Generation           string
	ExpiresAt            time.Time
	RuntimeBindingDigest string
}

// TerminalRecordingConnection fences stream access and final completion classification.
// Evidence publication survives revocation; Close releases only this stream's exclusive claim on the target connection lease.
type TerminalRecordingConnection interface {
	Binding() TerminalRecordingConnectionBinding
	Validate(context.Context) error
	Close(context.Context) error
}

// TerminalRecordingConnectionProvider is implemented by the controller-owned
// connection lease service. A nil provider never enables recording.
type TerminalRecordingConnectionProvider interface {
	AcquireTerminalRecordingConnection(context.Context, TerminalRecordingConnectionBinding) (TerminalRecordingConnection, error)
}

type terminalTargetResolver func(context.Context, *breakglassv1alpha1.DebugSession, string, string, string) (*rest.Config, *corev1.Pod, string, error)

type terminalExecutorFactory func(*rest.Config, string, string, string, string, []string) (remotecommand.Executor, error)

func (c *DebugSessionAPIController) WithTerminalRecordingArtifacts(service *backend.Service) *DebugSessionAPIController {
	c.recordingArtifacts = service
	return c
}

func (c *DebugSessionAPIController) WithTerminalRecordingConnections(provider TerminalRecordingConnectionProvider) *DebugSessionAPIController {
	c.recordingConnections = provider
	// The lease service's grace is the single source of truth for how long a
	// running stream may outlive a credential rotation.
	c.recordingRotationGrace = 0
	if leases, ok := provider.(terminalRecordingLeaseProvider); ok && leases.service != nil {
		c.recordingRotationGrace = leases.service.rotationGrace
	}
	return c
}

// credentialRotationFence ends a running stream on a privileged credential
// input change, as before, unless a blue/green grace is configured: then the
// change is tolerated for grace after it was first observed. Every other error
// still ends the stream at once. Until armed (just before the command starts)
// nothing is tolerated, so a stream never starts on a retired credential.
type credentialRotationFence struct {
	grace   time.Duration
	armed   atomic.Bool
	changed atomic.Int64 // unix nanos of the first observed change
}

func (c *DebugSessionAPIController) newCredentialRotationFence() *credentialRotationFence {
	return &credentialRotationFence{grace: c.recordingRotationGrace}
}

func (f *credentialRotationFence) check(err error, now time.Time) error {
	if err == nil || f.grace <= 0 || !f.armed.Load() || !errors.Is(err, cluster.ErrPrivilegedInputChanged) {
		return err
	}
	f.changed.CompareAndSwap(0, now.UnixNano())
	if now.Sub(time.Unix(0, f.changed.Load())) >= f.grace {
		return err
	}
	return nil
}

func (c *DebugSessionAPIController) handleTerminalRecording(ctx *gin.Context) {
	// Early error responses must not wait for an interactive client to end its
	// request body: without full duplex the HTTP/1.1 server drains the body
	// before it writes any response. Streaming below re-checks support.
	_ = http.NewResponseController(ctx.Writer).EnableFullDuplex()
	if c.recordingArtifacts == nil || c.recordingConnections == nil || (c.ccProvider == nil && c.terminalTargetResolver == nil) {
		apiresponses.RespondServiceUnavailable(ctx, "terminal recording transport is not configured")
		return
	}
	// Recording lifecycle events are the index to retained evidence. Without a
	// running audit pipeline no stream may start.
	if _, ok := c.auditService.(syncAuditEmitter); c.auditService == nil || !ok || !c.auditService.IsEnabled() {
		apiresponses.RespondServiceUnavailable(ctx, "terminal recording requires an enabled audit configuration")
		return
	}
	maxStreams := c.recordingMaxStreams
	if maxStreams < 1 {
		maxStreams = defaultConcurrentTerminalRecordings
	}
	if c.recordingStreams.Add(1) > maxStreams {
		c.recordingStreams.Add(-1)
		apiresponses.RespondTooManyRequests(ctx, "too many concurrent terminal recordings")
		return
	}
	defer c.recordingStreams.Add(-1)
	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		apiresponses.RespondUnauthorized(ctx)
		return
	}
	namespace, podName, operation, err := terminalRecordingRequest(ctx)
	if err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if protocol := ctx.GetHeader(TerminalProtocolHeader); protocol != "" && protocol != TerminalProtocolFramed {
		apiresponses.RespondBadRequest(ctx, "unsupported terminal protocol")
		return
	}
	apiCtx, cancel := context.WithCancel(ctx.Request.Context())
	defer cancel()
	session, err := c.getDebugSessionByName(apiCtx, ctx.Param("name"), ctx.Query("namespace"))
	if err != nil {
		if apierrors.IsNotFound(err) {
			apiresponses.RespondNotFoundSimple(ctx, "debug session not found")
			return
		}
		apiresponses.RespondInternalErrorSimple(ctx, "failed to get debug session")
		return
	}
	if session.Status.ExpiresAt == nil || session.Status.State != breakglassv1alpha1.DebugSessionStateActive || isDebugSessionExpired(session, time.Now().UTC()) {
		apiresponses.RespondForbidden(ctx, "debug session is not active")
		return
	}
	if session.Status.ResolvedTemplate == nil || session.Status.ResolvedTemplate.Audit == nil || !session.Status.ResolvedTemplate.Audit.EnableTerminalRecording {
		apiresponses.RespondForbidden(ctx, "terminal recording is not required by this session")
		return
	}
	if !c.canUserOperateDebugResources(session, identity) {
		apiresponses.RespondForbidden(ctx, "user is not allowed to record this debug session")
		return
	}
	if !session.Status.AllowedPodOperations.IsOperationAllowed(operation) {
		apiresponses.RespondForbidden(ctx, "terminal operation is not allowed for this session")
		return
	}
	targetUID, ok := allowedTargetPodUID(session, namespace, podName)
	if !ok {
		apiresponses.RespondForbidden(ctx, "target Pod is not allowed by this session")
		return
	}

	var restConfig *rest.Config
	var pod *corev1.Pod
	var targetClusterUID string
	var validateTarget func(context.Context) error
	rotation := c.newCredentialRotationFence()
	if c.terminalTargetResolver != nil {
		restConfig, pod, targetClusterUID, err = c.terminalTargetResolver(apiCtx, session, namespace, podName, targetUID)
		validateTarget = func(checkCtx context.Context) error {
			_, current, currentClusterUID, checkErr := c.terminalTargetResolver(checkCtx, session, namespace, podName, targetUID)
			if checkErr != nil {
				return checkErr
			}
			if currentClusterUID != targetClusterUID || current == nil || string(current.UID) != targetUID || !current.DeletionTimestamp.IsZero() {
				return fmt.Errorf("terminal target identity changed")
			}
			return nil
		}
	} else {
		var configured *breakglassv1alpha1.ClusterConfig
		restConfig, configured, err = c.ccProvider.GetRESTConfigForPrivilegedOperation(apiCtx, session.Spec.Cluster)
		if err == nil {
			targetClusterUID = string(configured.UID)
			defer c.ccProvider.ReleasePrivilegedOperationClusterConfig(configured)
			kubeClient, clientErr := kubernetes.NewForConfig(restConfig)
			if clientErr != nil {
				err = clientErr
			} else {
				pod, err = kubeClient.CoreV1().Pods(namespace).Get(apiCtx, podName, metav1.GetOptions{})
				validateTarget = func(checkCtx context.Context) error {
					if checkErr := rotation.check(c.ccProvider.ValidatePrivilegedOperationClusterConfig(checkCtx, configured), time.Now()); checkErr != nil {
						return checkErr
					}
					current, checkErr := kubeClient.CoreV1().Pods(namespace).Get(checkCtx, podName, metav1.GetOptions{})
					if checkErr != nil {
						return checkErr
					}
					if string(current.UID) != targetUID || !current.DeletionTimestamp.IsZero() {
						return fmt.Errorf("terminal target identity changed")
					}
					return nil
				}
			}
		}
	}
	if err != nil {
		apiresponses.RespondInternalErrorSimple(ctx, "failed to resolve target cluster")
		return
	}
	if targetClusterUID == "" || pod == nil || string(pod.UID) != targetUID {
		apiresponses.RespondForbidden(ctx, "target Pod identity changed")
		return
	}

	profileDigest, err := ProfileDigestForSession(session)
	if err != nil {
		apiresponses.RespondInternalErrorSimple(ctx, "failed to resolve terminal recording profile")
		return
	}
	binding := TerminalRecordingConnectionBinding{Namespace: session.Namespace, ClusterName: session.Spec.Cluster, SessionUID: string(session.UID), TargetPodUID: targetUID, TargetClusterUID: targetClusterUID, RuntimeBindingDigest: strings.TrimPrefix(profileDigest, "sha256:"), ExpiresAt: session.Status.ExpiresAt.Time}
	connection, err := c.recordingConnections.AcquireTerminalRecordingConnection(apiCtx, binding)
	if err != nil {
		if errors.Is(err, ErrTerminalRecordingGenerationConflict) {
			// Another replica is publishing the same generation; nothing ran.
			ctx.Header("Retry-After", "1")
			apiresponses.RespondServiceUnavailable(ctx, "terminal recording credential generation is being published; retry")
			return
		}
		apiresponses.RespondForbidden(ctx, "terminal recording connection is not available")
		return
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx.Request.Context()), 5*time.Second)
		defer closeCancel()
		_ = connection.Close(closeCtx)
	}()
	maxAge := terminalAuthorityMaxAge
	if c.recordingStrictAuthz {
		maxAge = 0
	}
	authority := newTerminalAuthority(authorizedTerminalConnection{TerminalRecordingConnection: connection, authorize: c.terminalRecordingAuthority(session, identity, namespace, podName, targetUID, operation, validateTarget)}, maxAge)
	connection = authority
	binding = connection.Binding()
	if !terminalRecordingBindingMatches(binding, session, targetUID) || binding.TargetClusterUID != targetClusterUID || binding.RuntimeBindingDigest != strings.TrimPrefix(profileDigest, "sha256:") {
		apiresponses.RespondForbidden(ctx, "terminal recording connection binding is invalid")
		return
	}
	if err := connection.Validate(apiCtx); err != nil {
		apiresponses.RespondForbidden(ctx, "terminal recording connection is no longer authorized")
		return
	}

	executorFactory := c.terminalExecutorFactory
	if executorFactory == nil {
		executorFactory = newTerminalRecordingExecutor
	}
	executor, err := executorFactory(restConfig, namespace, podName, operation, ctx.Query("container"), ctx.QueryArray("command"))
	if err != nil {
		apiresponses.RespondBadRequest(ctx, err.Error())
		return
	}
	if err := http.NewResponseController(ctx.Writer).EnableFullDuplex(); err != nil {
		apiresponses.RespondServiceUnavailable(ctx, "full-duplex terminal transport is unavailable")
		return
	}
	epoch, err := strconv.ParseUint(binding.Epoch, 10, 64)
	if err != nil || epoch == 0 {
		apiresponses.RespondForbidden(ctx, "invalid recording lease epoch")
		return
	}
	retention := terminalRecordingDefaultRetention
	if configured := session.Status.ResolvedTemplate.Audit.RecordingRetention; configured != "" {
		retention, err = breakglassv1alpha1.ParseDuration(configured)
		if err != nil || retention <= 0 {
			apiresponses.RespondForbidden(ctx, "invalid recording retention")
			return
		}
	}
	plan, err := json.Marshal(struct {
		Operation, Container string
		Command              []string
	}{operation, ctx.Query("container"), ctx.QueryArray("command")})
	if err != nil {
		apiresponses.RespondInternalErrorSimple(ctx, "failed to bind recording operation")
		return
	}
	metadata := backend.RecordingMetadata{FormatVersion: TerminalRecordingFormatVersion, StartedAt: time.Now().UTC(), StreamExpiresAt: binding.ExpiresAt, PodNamespace: namespace, PodName: podName, PodUID: targetUID, ContainerName: ctx.Query("container"), Operation: operation, LeaseUID: binding.LeaseUID, LeaseEpoch: binding.Epoch, Generation: binding.Generation}
	maxBytes := c.recordingMaxBytes
	if maxBytes < 1 {
		maxBytes = defaultTerminalRecordingMaxBytes
	}
	reservation, err := c.recordingArtifacts.ReserveRecording(apiCtx, backend.Record{
		Namespace: session.Namespace, SessionName: session.Name, SessionUID: string(session.UID), TargetClusterUID: targetClusterUID,
		TargetPodNamespace: namespace, TargetPodName: podName, TargetPodUID: targetUID,
		ConnectionLeaseUID:   binding.LeaseUID,
		TargetIdentityDigest: sha256Hex(namespace + "\x00" + podName + "\x00" + targetUID), RuntimeBindingDigest: binding.RuntimeBindingDigest,
		PlanDigest: sha256Hex(string(plan)), OperationEpoch: epoch, MaxBytes: maxBytes,
		ExpiresAt: binding.ExpiresAt.Add(retention), Recording: &metadata,
	}, connection.Validate)
	if err != nil {
		_ = c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingFailed, session, identity, map[string]interface{}{"stage": "reserve", "podNamespace": namespace, "podName": podName, "operation": operation})
		apiresponses.RespondServiceUnavailable(ctx, "failed to reserve terminal evidence")
		return
	}
	metadata = *reservation.Recording
	recordingDetails := map[string]interface{}{
		"recordingId": reservation.ArtifactID, "podNamespace": namespace, "podName": podName, "podUID": targetUID,
		"container": ctx.Query("container"), "operation": operation, "formatVersion": metadata.FormatVersion,
		"leaseUID": binding.LeaseUID, "generation": binding.Generation, "retentionExpiresAt": reservation.ExpiresAt.UTC().Format(time.RFC3339),
	}
	releaseReservation := func() {
		// Nothing executed: release the slot instead of retaining an empty reservation.
		if cancelErr := c.recordingArtifacts.CancelRecording(context.WithoutCancel(ctx.Request.Context()), reservation); cancelErr != nil {
			c.log.Warnw("Failed to release unused terminal recording reservation", "session", session.Name, "recordingId", reservation.ArtifactID, "error", cancelErr)
		}
	}
	if err := c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingStarted, session, identity, recordingDetails); err != nil {
		releaseReservation()
		apiresponses.RespondServiceUnavailable(ctx, "terminal recording audit event could not be delivered")
		return
	}
	// Audit delivery may take seconds; authority must still hold before the
	// target runs, not only at the first periodic check.
	if err := connection.Validate(apiCtx); err != nil {
		releaseReservation()
		apiresponses.RespondForbidden(ctx, "terminal recording connection is no longer authorized")
		return
	}
	recorder := NewTerminalRecorder(reservation.MaxBytes)
	// Opt-in incremental flush: bounded memory and crash-durable evidence.
	var segments *backend.SegmentWriter
	if c.recordingSegmentBytes > 0 {
		segments = c.recordingArtifacts.NewSegmentWriter(reservation)
		recorder = NewSegmentedTerminalRecorder(reservation.MaxBytes, c.recordingSegmentBytes, func(data []byte, head [sha256.Size]byte) error {
			// Detached: a disconnecting client must not abort evidence persistence.
			// Output waits for the flush (up to this timeout): backpressure.
			flushCtx, flushCancel := context.WithTimeout(context.WithoutCancel(ctx.Request.Context()), terminalRecordingFinalizeTimeout)
			defer flushCancel()
			err := segments.Append(flushCtx, data, head)
			if err != nil {
				c.log.Warnw("Terminal recording segment flush failed; stopping the stream", "session", session.Name, "recordingId", reservation.ArtifactID, "error", err)
			}
			return err
		})
	}
	ctx.Header("Content-Type", "application/octet-stream")
	ctx.Header("X-Content-Type-Options", "nosniff")
	ctx.Header("Trailer", "X-Breakglass-Recording-ID, X-Breakglass-Recording-SHA256, X-Breakglass-Recording-Status")
	// Response headers survive proxies that drop trailers (nginx): a client
	// that sees no trailers looks this recording up by ID after the stream.
	ctx.Header(TerminalRecordingPendingIDHeader, reservation.ArtifactID)
	streamWriter := &terminalRecordingFlushWriter{writer: ctx.Writer}
	var input io.Reader = ctx.Request.Body
	var sizes remotecommand.TerminalSizeQueue
	if ctx.GetHeader(TerminalProtocolHeader) == TerminalProtocolFramed {
		// Cancelling the request context stops the executor and marks the
		// recording incomplete.
		decoded, queue := decodeFramedTerminalInput(apiCtx, ctx.Request.Body, func(error) { cancel() })
		defer func() { _ = decoded.Close() }()
		input, sizes = decoded, queue
	}
	if operation == "exec" {
		// An attach is different: its input belongs to the container's main
		// process, and the end of the client's input detaches from it.
		limit := c.recordingInputEndLimit
		if limit <= 0 {
			limit = terminalInputEndLimit
		}
		inputEnd := newTerminalInputEnd(input, limit, recorder.MarkInputEnd)
		input, executor = inputEnd, inputEnd.watch(executor)
	}
	// Transport I/O is admitted on a live check at most maxAge old (#1761);
	// a failed check ends the stream (#1760).
	guardedInput := authorizedRecordingReader{ctx: apiCtx, reader: input, authorize: authority.Admit}
	guardedOutput := authorizedRecordingWriter{ctx: apiCtx, writer: streamWriter, authorize: e2eTerminalOutputFault(authority.Admit)}
	responseControl := http.NewResponseController(ctx.Writer)
	_ = responseControl.SetReadDeadline(binding.ExpiresAt)
	_ = responseControl.SetWriteDeadline(binding.ExpiresAt)
	requestBody := ctx.Request.Body
	abortTransport := func() {
		// A canceled SPDY executor must also unblock an HTTP client that stopped
		// reading output or left its request body open.
		_ = responseControl.SetWriteDeadline(time.Now())
		_ = responseControl.SetReadDeadline(time.Now())
		_ = requestBody.Close()
	}
	rotation.armed.Store(true)
	recording, streamErr := streamTerminalWithLease(apiCtx, connection, binding.ExpiresAt, executor, guardedInput, guardedOutput, guardedOutput, sizes, recorder, abortTransport)
	metadata.FinishedAt = time.Now().UTC()
	metadata.Complete = streamErr == nil && apiCtx.Err() == nil && metadata.FinishedAt.Before(binding.ExpiresAt)
	if metadata.Complete {
		// Own budget: retries must not eat into publication's finalize timeout.
		probeCtx, probeCancel := context.WithTimeout(context.WithoutCancel(ctx.Request.Context()), terminalFinalValidateBudget)
		metadata.Complete = validateAfterCleanStream(probeCtx, connection)
		probeCancel()
	}
	finalizeCtx, finalizeCancel := context.WithTimeout(context.WithoutCancel(ctx.Request.Context()), terminalRecordingFinalizeTimeout)
	defer finalizeCancel()
	metadata.Frames = recording.Frames
	// Publication preserves already-admitted evidence after disconnection or expiry.
	// The durable reservation, not a now-revoked stream lease, fences this write.
	var published backend.PublicRecord
	for attempt := 0; attempt < 3; attempt++ {
		if segments != nil {
			published, err = segments.Finalize(finalizeCtx, metadata)
		} else {
			published, err = c.recordingArtifacts.FinalizeRecording(finalizeCtx, reservation, bytes.NewReader(recording.Bytes), metadata)
		}
		if err == nil || finalizeCtx.Err() != nil {
			break
		}
	}
	ctx.Header("X-Breakglass-Recording-ID", reservation.ArtifactID)
	recordingDetails["frames"] = metadata.Frames
	recordingDetails["bytes"] = recording.Size
	if err == nil && published.Recording != nil {
		// What was published, which after a failed flush is the committed prefix.
		recordingDetails["frames"], recordingDetails["bytes"] = published.Recording.Frames, published.Size
	}
	// After a failed flush the published prefix can lack the frames that these
	// fields count.
	if end, ended := recorder.InputEnd(); ended && recordingDetails["frames"] == metadata.Frames {
		recordingDetails["inputEndFrame"], recordingDetails["controllerInputFrames"] = end.Frame, end.ControllerFrames
	}
	recordingDetails["complete"] = metadata.Complete
	if streamErr != nil {
		recordingDetails["streamError"] = "stream aborted"
		// Name the fence that ended the stream without leaking credential or
		// Secret names: the bounded reason code identifies what changed.
		recordingDetails["abortReason"] = terminalRecordingAbortReason(streamErr)
	}
	if err != nil && finalizeCtx.Err() == nil {
		c.log.Warnw("Terminal recording publication failed", "session", session.Name, "recordingId", reservation.ArtifactID, "error", err)
	}
	if recorder.FlushError() != nil {
		// The stream was stopped fail-closed; flushed segments stay committed.
		flushDetails := maps.Clone(recordingDetails)
		flushDetails["stage"] = "flush"
		_ = c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingFailed, session, identity, flushDetails)
	}
	if err != nil {
		recordingDetails["stage"] = "finalize"
		_ = c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingFailed, session, identity, recordingDetails)
		ctx.Header("X-Breakglass-Recording-Status", "finalization-pending")
		return
	}
	recordingDetails["sha256"] = published.SHA256
	// The stream already ran; a delivery failure is logged and cannot be undone.
	_ = c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingFinalized, session, identity, recordingDetails)
	ctx.Header("X-Breakglass-Recording-SHA256", published.SHA256)
	if !metadata.Complete {
		ctx.Header("X-Breakglass-Recording-Status", "incomplete")
		return
	}
	ctx.Header("X-Breakglass-Recording-Status", "completed")
}

// The completeness probe after a stream that ended without error: at most
// terminalFinalValidateAttempts live checks, terminalFinalValidateBackoff
// apart, within terminalFinalValidateBudget.
const (
	terminalFinalValidateAttempts = 3
	terminalFinalValidateBackoff  = 250 * time.Millisecond
	terminalFinalValidateBudget   = 5 * time.Second
)

// validateAfterCleanStream reports whether the connection authority still holds
// after a stream that ended without error. The probe is a handful of live API
// reads with a short timeout, so one slow or failed read on a loaded cluster
// must not turn a cleanly closed stream into "incomplete". An attempt succeeds
// only if the authority holds at that moment, and nothing executes after the
// stream ended, so retrying admits nothing new.
func validateAfterCleanStream(ctx context.Context, connection TerminalRecordingConnection) bool {
	for attempt := 0; attempt < terminalFinalValidateAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(terminalFinalValidateBackoff):
			}
		}
		if ctx.Err() != nil {
			return false
		}
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := connection.Validate(checkCtx)
		cancel()
		if err == nil {
			return true
		}
	}
	return false
}

// errTerminalStreamExpired reports that the stream reached its binding expiry.
var errTerminalStreamExpired = fmt.Errorf("terminal stream reached its expiry: %w", context.DeadlineExceeded)

// terminalRecordingAbortReason classifies why a recorded stream ended early.
func terminalRecordingAbortReason(err error) string {
	message := err.Error()
	switch {
	case strings.Contains(message, "privileged input"):
		return "credential_changed"
	case strings.Contains(message, "ClusterConfig") && (strings.Contains(message, "replaced") || strings.Contains(message, "spec changed")):
		return "cluster_config_changed"
	case terminalAuthorityReadFailed(err, message):
		return "authority_check_failed"
	case strings.Contains(message, "terminal target"):
		return "target_changed"
	case strings.Contains(message, "terminal session authority") || strings.Contains(message, "terminal profile authority"):
		return "session_authority_changed"
	case strings.Contains(message, "connection lease") || strings.Contains(message, "terminal stream claim"):
		return "lease_changed"
	case strings.Contains(message, "terminal recording connection validation failed") || strings.Contains(message, "terminal authority check failed"):
		// A live check that failed without naming a fence, for example a
		// target lookup that timed out: not an expiry.
		return "authority_check_failed"
	case errors.Is(err, errTerminalRecordingLimit):
		return "recording_limit"
	case errors.Is(err, errTerminalInputEnded):
		return "input_ended"
	case errors.Is(err, errTerminalOutputTruncated):
		return "output_truncated"
	case strings.Contains(message, "deliver terminal output") || strings.Contains(message, "read terminal input"):
		return "transport_failed"
	case errors.Is(err, context.DeadlineExceeded):
		return "expired"
	case errors.Is(err, context.Canceled):
		return "client_disconnected"
	default:
		return "stream_failed"
	}
}

// terminalAuthorityReadFailed reports a live check that could not read the
// session or the stream claim (for example a timeout), which says nothing
// about whether the authority changed. A deleted object is a revocation.
func terminalAuthorityReadFailed(err error, message string) bool {
	return !apierrors.IsNotFound(err) && (strings.Contains(message, "read terminal session authority") ||
		strings.Contains(message, "recheck terminal session authority") || strings.Contains(message, "read terminal stream claim"))
}

// terminalRecordingAuditTimeout bounds the synchronous delivery of one
// recording audit event.
const terminalRecordingAuditTimeout = 10 * time.Second

// syncAuditEmitter is implemented by audit.Service: delivery to every sink is
// confirmed, or an error is returned (disabled, filtered out, sink failure).
type syncAuditEmitter interface {
	EmitSync(context.Context, *audit.Event) error
}

// emitTerminalRecordingAudit synchronously records recording lifecycle and
// access metadata with the request correlation ID. Terminal bytes are never
// included. Recording events ignore the template's audit.enabled switch
// because they are the index to the retained evidence. Callers refuse to
// execute or to serve recordings when a required event cannot be delivered.
func (c *DebugSessionAPIController) emitTerminalRecordingAudit(ctx *gin.Context, eventType audit.EventType, session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity, details map[string]interface{}) error {
	emitter, ok := c.auditService.(syncAuditEmitter)
	if c.auditService == nil || !ok || !c.auditService.IsEnabled() {
		return fmt.Errorf("terminal recording audit is not available")
	}
	// Detach from the request so a disconnected client cannot suppress the event.
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx.Request.Context()), terminalRecordingAuditTimeout)
	defer cancel()
	user := identity.email
	if user == "" {
		user = identity.username
	}
	event := &audit.Event{
		Type:      eventType,
		Timestamp: time.Now(),
		Actor:     audit.Actor{User: user, Groups: identity.groups, IdentityProvider: identity.provider, SourceIP: ctx.ClientIP()},
		Target: audit.Target{
			UID: string(session.UID), Kind: "DebugSession", Name: session.Name, Namespace: session.Namespace, Cluster: session.Spec.Cluster,
		},
		RequestContext: audit.SessionRequestContext(session),
		Details:        maps.Clone(details),
	}
	cid := ctx.GetString(apiresponses.CIDKey)
	if cid == "" {
		// Keep all events of one stream correlated even without the API middleware.
		cid = uuid.NewString()
		ctx.Set(apiresponses.CIDKey, cid)
	}
	event.RequestContext.CorrelationID = cid
	if err := emitter.EmitSync(emitCtx, event); err != nil {
		c.log.Errorw("Terminal recording audit event was not delivered", "event", eventType, "session", session.Name, "correlationID", cid, "error", err)
		return fmt.Errorf("deliver %s audit event: %w", eventType, err)
	}
	return nil
}

// AuditRecoveredTerminalRecording emits the finalized event for a recording
// that the artifact controller published from incremental-flush segments after
// the stream's controller died, or, when recoverErr is set, a failed event
// with stage "recover" (no error text). No request exists, so the actor is the
// system.
func (c *DebugSessionAPIController) AuditRecoveredTerminalRecording(ctx context.Context, record backend.Record, published backend.PublicRecord, recoverErr error) {
	emitter, ok := c.auditService.(syncAuditEmitter)
	if c.auditService == nil || !ok || !c.auditService.IsEnabled() {
		c.log.Warnw("Terminal recording recovery was not audited: audit is not available", "session", record.SessionName, "recordingId", record.ArtifactID)
		return
	}
	details := map[string]interface{}{"recordingId": record.ArtifactID, "recovered": true, "complete": false, "leaseUID": record.ConnectionLeaseUID}
	if !record.ExpiresAt.IsZero() {
		details["retentionExpiresAt"] = record.ExpiresAt.UTC().Format(time.RFC3339)
	}
	metadata := record.Recording
	eventType := audit.EventDebugSessionTerminalRecordingFailed
	if recoverErr == nil {
		eventType = audit.EventDebugSessionTerminalRecordingFinalized
		details["sha256"], details["bytes"] = published.SHA256, published.Size
		if published.Recording != nil {
			metadata = published.Recording
			details["frames"] = published.Recording.Frames
		}
	} else {
		details["stage"] = "recover"
	}
	if metadata != nil {
		details["podNamespace"], details["podName"], details["podUID"] = metadata.PodNamespace, metadata.PodName, metadata.PodUID
		details["container"], details["operation"], details["generation"] = metadata.ContainerName, metadata.Operation, metadata.Generation
		if metadata.FormatVersion > 0 {
			details["formatVersion"] = metadata.FormatVersion
		}
	}
	event := &audit.Event{
		Type:           eventType,
		Timestamp:      time.Now(),
		Actor:          audit.Actor{User: "system"},
		Target:         audit.Target{UID: record.SessionUID, Kind: "DebugSession", Name: record.SessionName, Namespace: record.Namespace},
		RequestContext: &audit.RequestContext{SessionName: record.SessionName, SessionUID: record.SessionUID, DebugSessionName: record.SessionName, DebugSessionUID: record.SessionUID, CorrelationID: uuid.NewString()},
		Details:        details,
	}
	emitCtx, cancel := context.WithTimeout(ctx, terminalRecordingAuditTimeout)
	defer cancel()
	if err := emitter.EmitSync(emitCtx, event); err != nil {
		c.log.Errorw("Recovered terminal recording audit event was not delivered", "session", record.SessionName, "recordingId", record.ArtifactID, "error", err)
	}
}

// terminalRecordingFlushWriter keeps interactive exec/attach output flowing
// through the HTTP response while retaining compatibility with buffered test
// writers and proxies that do not implement http.Flusher.
type terminalRecordingFlushWriter struct {
	writer http.ResponseWriter
}

func (w *terminalRecordingFlushWriter) Header() http.Header { return w.writer.Header() }

func (w *terminalRecordingFlushWriter) Write(payload []byte) (int, error) {
	w.writer.Header().Set("Content-Type", "application/octet-stream")
	w.writer.Header().Set("X-Content-Type-Options", "nosniff")
	n, err := w.writer.Write(payload)
	if flusher, ok := w.writer.(http.Flusher); ok {
		flusher.Flush()
	}
	return n, err
}

func (w *terminalRecordingFlushWriter) WriteHeader(statusCode int) {
	w.writer.Header().Set("Content-Type", "application/octet-stream")
	w.writer.Header().Set("X-Content-Type-Options", "nosniff")
	w.writer.WriteHeader(statusCode)
}

// terminalWatchInterval is how often a running stream re-checks its authority
// live; a failed check ends the stream.
const terminalWatchInterval = 500 * time.Millisecond

func streamTerminalWithLease(ctx context.Context, connection TerminalRecordingConnection, expiresAt time.Time, executor remotecommand.Executor, stdin io.Reader, stdout, stderr io.Writer, sizes remotecommand.TerminalSizeQueue, recorder *TerminalRecorder, abortTransport func()) (TerminalRecording, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopAbort := func() {}
	if abortTransport != nil {
		abortDone := make(chan struct{})
		stop := context.AfterFunc(streamCtx, func() { defer close(abortDone); abortTransport() })
		stopped := false
		stopAbort = func() {
			if stopped {
				return
			}
			stopped = true
			if !stop() {
				<-abortDone
				return
			}
			// Cancellation closes Done() before starting AfterFunc callbacks, so a
			// stream that returned on cancellation can unregister the callback first.
			if streamCtx.Err() != nil {
				abortTransport()
			}
		}
	}
	defer stopAbort()
	if closer, ok := stdin.(io.Closer); ok {
		stopClose := context.AfterFunc(streamCtx, func() { _ = closer.Close() })
		defer stopClose()
	}
	validationErr := make(chan error, 1)
	if !expiresAt.IsZero() {
		// The session's hard expiry ends the stream; report it as such rather
		// than as a plain cancellation.
		timer := time.AfterFunc(time.Until(expiresAt), func() {
			select {
			case validationErr <- errTerminalStreamExpired:
			default:
			}
			cancel()
		})
		defer timer.Stop()
	}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		ticker := time.NewTicker(terminalWatchInterval)
		defer ticker.Stop()
		for {
			select {
			case <-streamCtx.Done():
				return
			case <-ticker.C:
				// Room for one concurrent check (which the watcher may wait for)
				// and its own, each bounded by terminalAuthorityCheckTimeout.
				validateCtx, validateCancel := context.WithTimeout(streamCtx, 2*terminalAuthorityCheckTimeout)
				err := connection.Validate(validateCtx)
				validateCancel()
				if err != nil {
					if streamCtx.Err() != nil {
						// The stream already ended (for example the command exited
						// cleanly) and interrupted this check: not a revocation.
						// The post-stream probe decides completeness.
						return
					}
					select {
					case validationErr <- fmt.Errorf("terminal recording connection validation failed: %w", err):
					default:
					}
					cancel()
					return
				}
			}
		}
	}()
	recording, streamErr := StreamTerminalWithResize(streamCtx, executor, stdin, stdout, stderr, sizes, recorder)
	stopAbort()
	cancel()
	<-watchDone
	select {
	case err := <-validationErr:
		return recording, err
	default:
		return recording, streamErr
	}
}

func terminalRecordingBindingMatches(binding TerminalRecordingConnectionBinding, session *breakglassv1alpha1.DebugSession, targetUID string) bool {
	return session != nil && session.Status.ExpiresAt != nil && binding.Namespace == session.Namespace && binding.SessionUID == string(session.UID) && binding.TargetPodUID == targetUID && binding.LeaseUID != "" && binding.Epoch != "" && binding.Generation != "" && binding.RuntimeBindingDigest != "" && !binding.ExpiresAt.IsZero() && !binding.ExpiresAt.After(session.Status.ExpiresAt.Time) && time.Now().Before(binding.ExpiresAt)
}

func (c *DebugSessionAPIController) recordingReplayAuthority(session *breakglassv1alpha1.DebugSession, identity debugSessionReadIdentity) func(context.Context) error {
	return func(ctx context.Context) error {
		checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		var live breakglassv1alpha1.DebugSession
		if err := c.reader().Get(checkCtx, ctrlclient.ObjectKeyFromObject(session), &live); err != nil {
			return fmt.Errorf("read recording session: %w", err)
		}
		if live.UID != session.UID || !live.DeletionTimestamp.IsZero() {
			return backend.ErrForbidden
		}
		allowed, err := c.canReadDebugSession(checkCtx, &live, identity)
		if err != nil {
			return fmt.Errorf("authorize recording replay: %w", err)
		}
		if !allowed {
			return backend.ErrForbidden
		}
		return nil
	}
}

func (c *DebugSessionAPIController) handleListTerminalRecordings(ctx *gin.Context) {
	if c.recordingArtifacts == nil {
		apiresponses.RespondServiceUnavailable(ctx, "terminal recording storage is not configured")
		return
	}
	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		apiresponses.RespondUnauthorized(ctx)
		return
	}
	session, err := c.getDebugSessionByName(ctx.Request.Context(), ctx.Param("name"), ctx.Query("namespace"))
	if err != nil {
		apiresponses.RespondNotFoundSimple(ctx, "debug session not found")
		return
	}
	records, err := c.recordingArtifacts.Recordings(ctx.Request.Context(), session.Namespace, session.Name, string(session.UID), c.recordingReplayAuthority(session, identity))
	if err != nil {
		apiresponses.RespondForbidden(ctx, "recordings are not available to this user")
		return
	}
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.ArtifactID)
	}
	if err := c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingAccessed, session, identity, map[string]interface{}{"access": "list", "recordingIds": ids}); err != nil {
		apiresponses.RespondServiceUnavailable(ctx, "recording access could not be audited")
		return
	}
	// Audit delivery may take seconds; recheck the reader before returning data.
	if err := c.recordingReplayAuthority(session, identity)(ctx.Request.Context()); err != nil {
		apiresponses.RespondForbidden(ctx, "recordings are not available to this user")
		return
	}
	ctx.JSON(http.StatusOK, records)
}

func (c *DebugSessionAPIController) handleReplayTerminalRecording(ctx *gin.Context) {
	if c.recordingArtifacts == nil {
		apiresponses.RespondServiceUnavailable(ctx, "terminal recording storage is not configured")
		return
	}
	identity, ok := debugSessionRequestIdentity(ctx)
	if !ok {
		apiresponses.RespondUnauthorized(ctx)
		return
	}
	session, err := c.getDebugSessionByName(ctx.Request.Context(), ctx.Param("name"), ctx.Query("namespace"))
	if err != nil {
		apiresponses.RespondNotFoundSimple(ctx, "debug session not found")
		return
	}
	authorize := c.recordingReplayAuthority(session, identity)
	if err := authorize(ctx.Request.Context()); err != nil {
		apiresponses.RespondForbidden(ctx, "recording access denied")
		return
	}
	reservation, err := c.recordingArtifacts.Recording(ctx.Request.Context(), session.Namespace, session.Name, ctx.Param("id"))
	if err != nil || reservation.SessionUID != string(session.UID) {
		apiresponses.RespondNotFoundSimple(ctx, "terminal recording not found")
		return
	}
	replayCtx, cancel := context.WithDeadline(ctx.Request.Context(), reservation.ExpiresAt)
	defer cancel()
	reader, record, err := c.recordingArtifacts.DownloadRecording(replayCtx, reservation, authorize)
	if err != nil {
		if errors.Is(err, backend.ErrExpired) {
			apiresponses.RespondError(ctx, http.StatusGone, "terminal recording expired", "")
		} else {
			apiresponses.RespondForbidden(ctx, "terminal recording unavailable")
		}
		return
	}
	defer func() { _ = reader.Close() }()
	if err := c.emitTerminalRecordingAudit(ctx, audit.EventDebugSessionTerminalRecordingAccessed, session, identity, map[string]interface{}{
		"access": "replay", "recordingId": reservation.ArtifactID, "sha256": record.SHA256, "bytes": record.Size,
	}); err != nil {
		apiresponses.RespondServiceUnavailable(ctx, "recording access could not be audited")
		return
	}
	if err := authorize(ctx.Request.Context()); err != nil {
		apiresponses.RespondForbidden(ctx, "recording access denied")
		return
	}
	stopClose := context.AfterFunc(replayCtx, func() { _ = reader.Close() })
	defer stopClose()
	ctx.Header("Content-Type", "application/octet-stream")
	ctx.Header("X-Content-Type-Options", "nosniff")
	ctx.Header("X-Breakglass-Recording-SHA256", record.SHA256)
	if _, err := io.CopyN(authorizedRecordingWriter{ctx: replayCtx, writer: ctx.Writer, authorize: authorize}, reader, record.Size); err != nil && !ctx.Writer.Written() {
		for _, header := range []string{"Content-Type", "Content-Length", "X-Content-Type-Options", "X-Breakglass-Recording-SHA256"} {
			ctx.Writer.Header().Del(header)
		}
		if errors.Is(err, backend.ErrExpired) {
			apiresponses.RespondError(ctx, http.StatusGone, "terminal recording expired", "")
		} else if errors.Is(err, backend.ErrForbidden) {
			apiresponses.RespondForbidden(ctx, "terminal recording access denied")
		} else {
			apiresponses.RespondServiceUnavailable(ctx, "terminal recording stream failed")
		}
	}
}

func terminalRecordingRequest(ctx *gin.Context) (string, string, string, error) {
	namespace, podName := strings.TrimSpace(ctx.Query("podNamespace")), strings.TrimSpace(ctx.Query("podName"))
	if namespace == "" || podName == "" {
		return "", "", "", fmt.Errorf("podNamespace and podName are required")
	}
	operation := strings.ToLower(strings.TrimSpace(ctx.Query("operation")))
	if operation != "exec" && operation != "attach" {
		return "", "", "", fmt.Errorf("operation must be exec or attach")
	}
	if operation == "exec" && len(ctx.QueryArray("command")) == 0 {
		return "", "", "", fmt.Errorf("exec requires at least one command")
	}
	return namespace, podName, operation, nil
}

func allowedTargetPodUID(session *breakglassv1alpha1.DebugSession, namespace, podName string) (string, bool) {
	for _, pod := range session.Status.AllowedPods {
		if pod.Namespace == namespace && pod.Name == podName && pod.UID != "" {
			return pod.UID, true
		}
	}
	return "", false
}

func newTerminalRecordingExecutor(restConfig *rest.Config, namespace, podName, operation, container string, command []string) (remotecommand.Executor, error) {
	client, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create target client: %w", err)
	}
	request := client.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(podName).SubResource(operation)
	if operation == "exec" {
		request.VersionedParams(&corev1.PodExecOptions{Container: container, Command: command, Stdin: true, Stdout: true, Stderr: true, TTY: true}, scheme.ParameterCodec)
	} else {
		request.VersionedParams(&corev1.PodAttachOptions{Container: container, Stdin: true, Stdout: true, Stderr: true, TTY: true}, scheme.ParameterCodec)
	}
	transport, upgrader, err := spdy.RoundTripperFor(restConfig)
	if err != nil {
		return nil, fmt.Errorf("create target terminal transport: %w", err)
	}
	status := &statusTrackingUpgrader{Upgrader: upgrader}
	// v4 and later always end a stream with a status on the error stream; see
	// statusCheckedExecutor.
	executor, err := remotecommand.NewSPDYExecutorForProtocols(transport, status, http.MethodPost, request.URL(), remotecommandconsts.StreamProtocolV5Name, remotecommandconsts.StreamProtocolV4Name)
	if err != nil {
		return nil, fmt.Errorf("create target terminal executor: %w", err)
	}
	return statusCheckedExecutor{Executor: executor, status: &status.seen}, nil
}

// errTerminalOutputTruncated reports a stream that ended without the final
// status the target's streaming server writes after the command and all of
// its output: the transport was torn down, and output still in flight when
// the command exited may be lost.
var errTerminalOutputTruncated = errors.New("terminal stream ended without its final status; output may be truncated")

// statusCheckedExecutor fails a stream that ends cleanly without a status: the
// SPDY executor reports a connection torn down after the command exited as a
// clean end, because every stream then reads EOF (#1761).
type statusCheckedExecutor struct {
	remotecommand.Executor
	status *atomic.Bool
}

func (e statusCheckedExecutor) Stream(options remotecommand.StreamOptions) error {
	return e.StreamWithContext(context.Background(), options)
}

func (e statusCheckedExecutor) StreamWithContext(ctx context.Context, options remotecommand.StreamOptions) error {
	err := e.Executor.StreamWithContext(ctx, options)
	if err == nil && !e.status.Load() {
		return errTerminalOutputTruncated
	}
	return err
}

// statusTrackingUpgrader records whether the error stream, which carries the
// final status, delivered any bytes.
type statusTrackingUpgrader struct {
	spdy.Upgrader
	seen atomic.Bool
}

func (u *statusTrackingUpgrader) NewConnection(resp *http.Response) (httpstream.Connection, error) {
	connection, err := u.Upgrader.NewConnection(resp)
	if err != nil {
		return nil, err
	}
	return statusTrackingConnection{Connection: connection, seen: &u.seen}, nil
}

type statusTrackingConnection struct {
	httpstream.Connection
	seen *atomic.Bool
}

func (c statusTrackingConnection) CreateStream(headers http.Header) (httpstream.Stream, error) {
	stream, err := c.Connection.CreateStream(headers)
	if err != nil || headers.Get(corev1.StreamType) != corev1.StreamTypeError {
		return stream, err
	}
	return statusTrackingStream{Stream: stream, seen: c.seen}, nil
}

type statusTrackingStream struct {
	httpstream.Stream
	seen *atomic.Bool
}

func (s statusTrackingStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if n > 0 {
		s.seen.Store(true)
	}
	return n, err
}

func sha256Hex(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}
