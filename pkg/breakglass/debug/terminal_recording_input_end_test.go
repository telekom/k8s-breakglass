// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"

	breakglassv1alpha1 "github.com/telekom/k8s-breakglass/api/v1alpha1"
	"github.com/telekom/k8s-breakglass/pkg/audit"
	"github.com/telekom/k8s-breakglass/pkg/bgctl/recording"
)

// A terminal takes one end-of-file character as "hand over the open line" and
// as the end of input only on an empty line.
func TestTerminalInputEndClosesTheOpenLine(t *testing.T) {
	for name, tt := range map[string]struct{ input, want string }{
		"no input":                     {"", "\x04"},
		"finished line":                {"abc\n", "abc\n\x04"},
		"finished line, Enter key":     {"abc\r", "abc\r\x04"},
		"open line":                    {"abc\ndef", "abc\ndef\x04\x04"},
		"client sent the end itself":   {"abc\n\x04", "abc\n\x04\x04"},
		"client only flushed the line": {"abc\x04", "abc\x04\x04"},
	} {
		for source, reader := range map[string]io.Reader{
			"end after the data": strings.NewReader(tt.input),
			"end with the data":  iotest.DataErrReader(strings.NewReader(tt.input)),
		} {
			t.Run(name+"/"+source, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					inputEnd := newTerminalInputEnd(reader, time.Hour, nil)
					got := make([]byte, len(tt.want))
					started := time.Now()
					_, err := io.ReadFull(inputEnd, got)
					require.NoError(t, err)
					require.Equal(t, tt.want, string(got))
					require.Equal(t, terminalEOFDelay, time.Since(started), "a command that is about to exit gets no more input")
				})
			})
		}
	}
}

// Every reader of a terminal needs its own end-of-file character, so it is
// repeated while the command runs, at a falling rate.
func TestTerminalInputEndRepeatsUntilClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inputEnd := newTerminalInputEnd(strings.NewReader(""), time.Hour, nil)
		started := time.Now()
		buf := make([]byte, 16)
		for _, at := range []time.Duration{0, time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second} {
			n, err := inputEnd.Read(buf)
			require.NoError(t, err)
			require.Equal(t, "\x04", string(buf[:n]))
			require.Equal(t, terminalEOFDelay+at, time.Since(started))
		}
		time.AfterFunc(time.Second, func() { _ = inputEnd.Close() })
		_, err := inputEnd.Read(buf)
		require.ErrorIs(t, err, io.EOF, "the stream stopped")
		require.Equal(t, terminalEOFDelay+16*time.Second, time.Since(started))
		require.NoError(t, inputEnd.Close(), "closing twice is fine")
	})
}

func TestTerminalInputEndLimitCountsFromTheLastOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inputEnd := newTerminalInputEnd(strings.NewReader(""), 10*time.Minute, nil)
		started := time.Now()
		time.AfterFunc(6*time.Minute, func() { _, _ = inputEnd.watch(io.Discard).Write([]byte("still working")) })
		_, err := io.Copy(io.Discard, inputEnd)
		require.ErrorIs(t, err, errTerminalInputEnded)
		require.Equal(t, 16*time.Minute, time.Since(started))
	})
}

// A client that stops reading blocks the command's output; the command is not
// silent, so the limit must not blame it.
func TestTerminalInputEndLimitIgnoresBlockedOutput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inputEnd := newTerminalInputEnd(strings.NewReader(""), 10*time.Minute, nil)
		started := time.Now()
		go func() {
			_, _ = inputEnd.watch(writerFunc(func(p []byte) (int, error) {
				time.Sleep(35 * time.Minute)
				return len(p), nil
			})).Write([]byte("paused pager"))
		}()
		_, err := io.Copy(io.Discard, inputEnd)
		require.ErrorIs(t, err, errTerminalInputEnded)
		require.Equal(t, 45*time.Minute, time.Since(started))
	})
}

// A disconnect or a malformed frame is not the end of input.
func TestTerminalInputEndPassesErrorsOn(t *testing.T) {
	broken := errors.New("unexpected end of body")
	inputEnd := newTerminalInputEnd(io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(broken)), time.Hour, nil)
	got, err := io.ReadAll(inputEnd)
	require.ErrorIs(t, err, broken)
	require.Equal(t, "abc", string(got))
}

// ttyRuntimeExecutor behaves like containerd with a TTY exec: when the client
// side ends stdin, the output ends too, and the command still exits normally.
type ttyRuntimeExecutor struct {
	run func(ctx context.Context, output io.Writer) error
}

func (e ttyRuntimeExecutor) Stream(opts remotecommand.StreamOptions) error {
	return e.StreamWithContext(context.Background(), opts)
}

func (e ttyRuntimeExecutor) StreamWithContext(ctx context.Context, opts remotecommand.StreamOptions) error {
	stdinEnded := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, opts.Stdin)
		stdinEnded <- err
	}()
	output := writerFunc(func(p []byte) (int, error) {
		select {
		case err := <-stdinEnded:
			stdinEnded <- err
			return len(p), nil // dropped
		default:
			return opts.Stdout.Write(p)
		}
	})
	return e.run(ctx, output)
}

// readTerminal reads like a program on a terminal: up to the end-of-file character.
func readTerminal(stdin io.Reader) ([]byte, error) {
	input, err := bufio.NewReader(stdin).ReadBytes(terminalEOF)
	return bytes.TrimSuffix(input, []byte{terminalEOF}), err
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestTerminalRouteInputEnd(t *testing.T) {
	late := func(_ context.Context, output io.Writer) error {
		time.Sleep(300 * time.Millisecond)
		_, err := output.Write([]byte("late"))
		return err
	}
	for _, tt := range []struct {
		name, operation string
		run             func(context.Context, io.Writer) error
		output, status  string
		abortReason     any
	}{
		{"exec keeps output printed after the input ended", "exec", late, "late", "completed", nil},
		{"exec that keeps printing outlives the limit", "exec", func(_ context.Context, output io.Writer) error {
			for range 30 {
				time.Sleep(100 * time.Millisecond)
				if _, err := output.Write([]byte(".")); err != nil {
					return err
				}
			}
			return nil
		}, strings.Repeat(".", 30), "completed", nil},
		{"exec that never ends is stopped and says why", "exec", func(ctx context.Context, _ io.Writer) error {
			<-ctx.Done()
			return ctx.Err()
		}, "", "incomplete", "input_ended"},
		// The end-of-file character would reach the container's main process.
		{"attach detaches when the input ends", "attach", late, "", "completed", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			gin.SetMode(gin.TestMode)
			now := metav1.Now()
			expiresAt := metav1.NewTime(now.Add(time.Hour))
			allowed := true
			session := &breakglassv1alpha1.DebugSession{
				ObjectMeta: metav1.ObjectMeta{Name: "session", Namespace: "hub", UID: types.UID("session-uid")},
				Spec:       breakglassv1alpha1.DebugSessionSpec{Cluster: "spoke", RequestedBy: "owner"},
				Status: breakglassv1alpha1.DebugSessionStatus{
					State: breakglassv1alpha1.DebugSessionStateActive, ExpiresAt: &expiresAt,
					ResolvedTemplate:     &breakglassv1alpha1.DebugSessionTemplateSpec{Audit: &breakglassv1alpha1.DebugSessionAuditConfig{EnableTerminalRecording: true}},
					Participants:         []breakglassv1alpha1.DebugSessionParticipant{{User: "alice", Role: breakglassv1alpha1.ParticipantRoleParticipant, JoinedAt: now}},
					AllowedPods:          []breakglassv1alpha1.AllowedPodRef{{Namespace: "target", Name: "pod", UID: "pod-uid"}},
					AllowedPodOperations: &breakglassv1alpha1.AllowedPodOperations{Exec: &allowed, Attach: &allowed},
				},
			}
			service, cli := terminalArtifactFixture(t, session)
			auditEvents := NewMockAuditEmitter(true)
			controller := NewDebugSessionAPIController(zap.NewNop().Sugar(), cli, nil, nil).
				WithAPIReader(cli).
				WithTerminalRecordingArtifacts(service).
				WithTerminalRecordingConnections(flakyRouteProvider{failNext: &atomic.Bool{}}).
				WithAuditService(auditEvents)
			controller.recordingInputEndLimit = 2 * time.Second
			controller.terminalTargetResolver = func(context.Context, *breakglassv1alpha1.DebugSession, string, string, string) (*rest.Config, *corev1.Pod, string, error) {
				return &rest.Config{}, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "target", Name: "pod", UID: types.UID("pod-uid")}}, "cluster-uid", nil
			}
			controller.terminalExecutorFactory = func(*rest.Config, string, string, string, string, []string) (remotecommand.Executor, error) {
				return ttyRuntimeExecutor{run: tt.run}, nil
			}
			server := httptest.NewServer(debugSessionAPITestRouter(t, controller, "alice", "", nil))
			defer server.Close()
			client := &http.Client{Timeout: 20 * time.Second}
			url := fmt.Sprintf("%s/api/v1/debugSessions/session/terminal?namespace=hub&podNamespace=target&podName=pod&operation=%s", server.URL, tt.operation)
			if tt.operation == "exec" {
				url += "&command=sh"
			}
			response, err := client.Post(url, "application/octet-stream", strings.NewReader("input\n"))
			require.NoError(t, err)
			defer func() { _ = response.Body.Close() }()
			output, err := io.ReadAll(response.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, response.StatusCode, string(output))
			require.Equal(t, tt.output, string(output))
			require.Equal(t, tt.status, response.Trailer.Get("X-Breakglass-Recording-Status"))
			var finalized *audit.Event
			require.Eventually(t, func() bool {
				for _, event := range auditEvents.GetEvents() {
					if event.Type == audit.EventDebugSessionTerminalRecordingFinalized {
						finalized = event
					}
				}
				return finalized != nil
			}, 5*time.Second, 20*time.Millisecond)
			require.Equal(t, tt.status == "completed", finalized.Details["complete"])
			require.Equal(t, tt.abortReason, finalized.Details["abortReason"])
			if tt.operation == "attach" {
				require.NotContains(t, finalized.Details, "inputEndFrame")
				return
			}

			// The event tells the client's input from the controller's.
			replay, err := client.Get(fmt.Sprintf("%s/api/v1/debugSessions/session/terminal/%s?namespace=hub", server.URL, finalized.Details["recordingId"]))
			require.NoError(t, err)
			defer func() { _ = replay.Body.Close() }()
			rec, err := recording.Parse(replay.Body)
			require.NoError(t, err)
			typed, sent := "", int64(0)
			for i, frame := range rec.Frames {
				switch {
				case frame.Direction != recording.Input:
				case int64(i) < finalized.Details["inputEndFrame"].(int64):
					typed += string(frame.Payload)
				default:
					require.Equal(t, "\x04", string(frame.Payload))
					sent++
				}
			}
			require.Equal(t, "input\n", typed)
			require.Equal(t, sent, finalized.Details["controllerInputFrames"])
			if tt.abortReason != nil {
				require.Positive(t, sent)
			}
		})
	}
}
