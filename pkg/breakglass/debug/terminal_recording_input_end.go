// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package debug

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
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
	// terminalEOFRepeat is the delay before the first repeat; it doubles.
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

	// Used only by Read.
	onEnd    func() // called once, after the last input was passed on
	lineOpen bool
	ended    bool
	next     time.Time

	// active is when the input ended or the command last printed (unix nanos).
	active atomic.Int64
	// writing counts output writes in progress. A client that does not read
	// blocks them, and with them the command: that is not a silent command.
	writing   atomic.Int64
	closeOnce sync.Once
	closed    chan struct{}
}

func newTerminalInputEnd(reader io.Reader, limit time.Duration, onEnd func()) *terminalInputEnd {
	return &terminalInputEnd{reader: reader, repeat: terminalEOFRepeat, limit: limit, onEnd: onEnd, closed: make(chan struct{})}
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
		now := time.Now()
		r.active.Store(now.UnixNano())
		r.next = now.Add(terminalEOFDelay)
		if n > 0 {
			return n, nil
		}
	}
	if r.onEnd != nil {
		r.onEnd()
		r.onEnd = nil
	}
	for {
		now := time.Now()
		if r.writing.Load() > 0 {
			r.active.Store(now.UnixNano())
		}
		deadline := time.Unix(0, r.active.Load()).Add(r.limit)
		if !now.Before(deadline) {
			return 0, errTerminalInputEnded
		}
		if !now.Before(r.next) {
			r.next = now.Add(r.repeat)
			r.repeat *= 2
			p[0] = terminalEOF
			if r.lineOpen && len(p) > 1 {
				// The first one only hands over the unfinished line.
				r.lineOpen = false
				p[1] = terminalEOF
				return 2, nil
			}
			return 1, nil
		}
		wake := r.next
		if deadline.Before(wake) {
			wake = deadline
		}
		timer := time.NewTimer(time.Until(wake))
		select {
		case <-timer.C:
		case <-r.closed:
			timer.Stop()
			return 0, io.EOF
		}
	}
}

// Close ends a waiting Read; the stream calls it when it stops.
func (r *terminalInputEnd) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	if closer, ok := r.reader.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// watch returns w, noting every write as output of the command.
func (r *terminalInputEnd) watch(w io.Writer) io.Writer {
	return terminalOutputWatcher{Writer: w, end: r}
}

type terminalOutputWatcher struct {
	io.Writer
	end *terminalInputEnd
}

func (w terminalOutputWatcher) Write(p []byte) (int, error) {
	w.end.writing.Add(1)
	defer func() {
		w.end.active.Store(time.Now().UnixNano())
		w.end.writing.Add(-1)
	}()
	return w.Writer.Write(p)
}
