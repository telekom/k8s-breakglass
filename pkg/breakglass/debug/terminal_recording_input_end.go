// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/client-go/tools/remotecommand"
)

const (
	// terminalEOF is the default end-of-file character of a terminal (Ctrl-D).
	terminalEOF = 0x04
	// terminalEOFDelay is the time between the end of the input and the first
	// end-of-file character. Clients often end their input when they see the
	// last output. Input that reaches a command while it exits can make the
	// proxies on the way (API server, kubelet) close the connection before all
	// output has passed, so give the command time to exit first.
	terminalEOFDelay = 500 * time.Millisecond
	// terminalEOFRepeat is the delay before the first repeat; it doubles up to
	// half of the limit, so that a command that falls silent still gets one
	// before the limit ends the stream.
	terminalEOFRepeat = time.Second
	// terminalInputEndLimit ends an exec stream whose input has ended and that
	// has printed nothing for this long.
	terminalInputEndLimit = 10 * time.Minute
)

// errTerminalInputEnded reports a stream stopped by terminalInputEndLimit.
var errTerminalInputEnded = errors.New("terminal input ended and the command neither exited nor printed output")

// terminalInputEnd keeps the exec stdin stream open after the client's input
// ended. Runtimes end the output of a TTY exec together with its stdin
// (containerd: ExecIO.Attach), so forwarding the end would drop what the
// command still prints. A terminal signals the end of input with a character
// instead, which this reader sends in place of the end.
//
// One character ends one read: unlike on a pipe, the next reader (for example
// the shell after a command that read its input) waits again, and a program
// that flushes its input at start loses it. So it is repeated, with a doubling
// delay, until the stream closes. A program in raw mode sees it as a byte and
// may ignore it; then the limit ends the stream.
type terminalInputEnd struct {
	reader io.Reader
	repeat time.Duration
	limit  time.Duration
	onEnd  func()      // called once, after the last input was passed on
	stop   func(error) // ends the stream when the limit is reached; set by watch

	// Used only by Read.
	lineOpen bool
	ended    bool // the reader has reported the end
	waiting  bool // the last input was passed on
	next     time.Time

	// active is when the input ended or the command last printed, as the time
	// since start: the monotonic clock, which a clock correction does not move.
	start  time.Time
	active atomic.Int64
	// writing counts output writes in progress. A client that does not read
	// blocks them, and with them the command: that is not a silent command.
	writing   atomic.Int64
	closeOnce sync.Once
	closed    chan struct{}
}

func newTerminalInputEnd(reader io.Reader, limit time.Duration, onEnd func()) *terminalInputEnd {
	return &terminalInputEnd{reader: reader, repeat: terminalEOFRepeat, limit: limit, onEnd: onEnd, start: time.Now(), closed: make(chan struct{})}
}

func (r *terminalInputEnd) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if !r.ended {
		n, err := r.reader.Read(p)
		if n > 0 {
			last := p[n-1]
			r.lineOpen = last != '\n' && last != '\r' && last != terminalEOF
		}
		if !errors.Is(err, io.EOF) {
			return n, err
		}
		r.ended = true
		if n > 0 {
			return n, nil
		}
	}
	if !r.waiting {
		// The caller reads again only after it has passed on the last input,
		// so the delay and the limit start here.
		r.waiting = true
		r.onEnd()
		r.touch()
		r.next = time.Now().Add(terminalEOFDelay)
		go r.stopWhenSilent()
	}
	timer := time.NewTimer(time.Until(r.next))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-r.closed:
		return 0, io.EOF
	}
	r.next = time.Now().Add(r.repeat)
	r.repeat = min(2*r.repeat, r.limit/2)
	p[0] = terminalEOF
	if r.lineOpen && len(p) > 1 {
		// The first one only hands over the unfinished line.
		r.lineOpen = false
		p[1] = terminalEOF
		return 2, nil
	}
	return 1, nil
}

// stopWhenSilent ends the stream when the command has printed nothing for the
// limit. It does not depend on Read: a command that does not read its input can
// block the goroutine that reads here and writes to the command.
func (r *terminalInputEnd) stopWhenSilent() {
	for {
		if r.writing.Load() > 0 {
			r.touch()
		}
		wait := r.limit - (time.Since(r.start) - time.Duration(r.active.Load()))
		if wait <= 0 {
			r.stop(errTerminalInputEnded)
			return
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-r.closed:
			timer.Stop()
			return
		}
	}
}

func (r *terminalInputEnd) touch() { r.active.Store(int64(time.Since(r.start))) }

// Close ends a waiting Read; the stream calls it when it stops.
func (r *terminalInputEnd) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	if closer, ok := r.reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// watch returns an executor whose output counts as activity of the command from
// the moment it arrives, also while recording or delivering it blocks. The limit
// ends its stream with errTerminalInputEnded.
func (r *terminalInputEnd) watch(executor remotecommand.Executor) remotecommand.Executor {
	return terminalOutputWatcher{Executor: executor, end: r}
}

type terminalOutputWatcher struct {
	remotecommand.Executor
	end *terminalInputEnd
}

func (w terminalOutputWatcher) StreamWithContext(ctx context.Context, options remotecommand.StreamOptions) error {
	ctx, w.end.stop = context.WithCancelCause(ctx)
	defer w.end.stop(nil)
	// A terminal has one output stream.
	options.Stdout = terminalWatchedWriter{Writer: options.Stdout, end: w.end}
	err := w.Executor.StreamWithContext(ctx, options)
	if errors.Is(context.Cause(ctx), errTerminalInputEnded) {
		return errTerminalInputEnded
	}
	return err
}

type terminalWatchedWriter struct {
	io.Writer
	end *terminalInputEnd
}

func (w terminalWatchedWriter) Write(p []byte) (int, error) {
	w.end.writing.Add(1)
	defer func() {
		w.end.touch()
		w.end.writing.Add(-1)
	}()
	return w.Writer.Write(p)
}
