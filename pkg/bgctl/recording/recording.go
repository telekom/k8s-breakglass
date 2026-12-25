// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

// Package recording decodes, verifies and exports DebugSession terminal
// recordings (terminal-recording.v1 artifacts, framing versions 1 and 2).
package recording

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// Frame directions.
const (
	Input  byte = 'i'
	Output byte = 'o'
	Resize byte = 'r'
)

// MaxRecordingBytes is the largest recording the server can produce (the
// controller's 512 MiB per-stream limit). Clients refuse larger downloads.
const MaxRecordingBytes = 512 << 20

// MaxFramePayload bounds a single decoded frame to keep a hostile artifact
// from forcing a large allocation.
const MaxFramePayload = 64 << 20

// Frame is one verified recording frame.
type Frame struct {
	Version   byte
	Direction byte
	// Offset is the monotonic time since the stream started; zero for version 1.
	Offset  time.Duration
	Payload []byte
}

// Size is a terminal size carried by a resize frame.
type Size struct {
	Width  uint16 `json:"width"`
	Height uint16 `json:"height"`
}

// Recording is a fully verified recording.
type Recording struct {
	Frames []Frame
	// SHA256 is the digest of the complete artifact.
	SHA256 string
	Bytes  int64
}

// ParseBytes verifies a recording that is already in memory. Frame payloads
// are sub-slices of data rather than copies, so peak memory is one copy of
// the recording plus frame headers; data must not be modified afterwards.
func ParseBytes(data []byte) (*Recording, error) {
	rec, err := parse(bytes.NewReader(data), func(n uint64, reader io.Reader, offset int64) ([]byte, error) {
		if uint64(len(data))-uint64(offset) < n { // #nosec G115 -- offset counts bytes already read, so it is in [0, len(data)].
			return nil, io.ErrUnexpectedEOF
		}
		payload := data[offset : offset+int64(n) : offset+int64(n)]       // #nosec G115 -- n <= MaxFramePayload (64 MiB), checked by parse.
		if _, err := io.CopyN(io.Discard, reader, int64(n)); err != nil { // #nosec G115 -- n <= MaxFramePayload (64 MiB), checked by parse.
			return nil, err
		}
		return payload, nil
	})
	return rec, err
}

// Parse reads and verifies a recording: frame versions are consistent,
// directions are known, every frame carries the SHA-256 of its predecessor,
// and version 2 time offsets never go backwards.
func Parse(r io.Reader) (*Recording, error) {
	return parse(r, func(n uint64, reader io.Reader, _ int64) ([]byte, error) {
		payload := make([]byte, n)
		_, err := io.ReadFull(reader, payload)
		return payload, err
	})
}

// payloadFunc returns the next n payload bytes from reader; offset is the
// payload's position in the stream.
type payloadFunc func(n uint64, reader io.Reader, offset int64) ([]byte, error)

func parse(r io.Reader, readPayload payloadFunc) (*Recording, error) {
	digest := sha256.New()
	counted := &countingReader{r: io.TeeReader(r, digest)}
	reader := bufio.NewReader(counted)
	var previous [sha256.Size]byte
	var frames []Frame
	var version byte
	var last time.Duration
	var offset int64
	for {
		first, err := reader.ReadByte()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(frames) == 0 {
			version = first
		}
		if first != version || (version != 1 && version != 2) {
			return nil, fmt.Errorf("frame %d: unsupported or mixed version %d", len(frames), first)
		}
		headerSize := 1 + 1 + 8 + sha256.Size
		if version == 2 {
			headerSize += 8
		}
		header := make([]byte, headerSize)
		header[0] = first
		if _, err := io.ReadFull(reader, header[1:]); err != nil {
			return nil, fmt.Errorf("frame %d: truncated header: %w", len(frames), err)
		}
		frame := Frame{Version: version, Direction: header[1]}
		lengthAt := 2
		if version == 2 {
			offset := binary.BigEndian.Uint64(header[2:10])
			if offset > uint64(1<<63-1) || time.Duration(offset) < last {
				return nil, fmt.Errorf("frame %d: time offset is not monotonic", len(frames))
			}
			frame.Offset, last = time.Duration(offset), time.Duration(offset)
			lengthAt = 10
		}
		switch {
		case frame.Direction == Input || frame.Direction == Output:
		case frame.Direction == Resize && version == 2:
		default:
			return nil, fmt.Errorf("frame %d: invalid direction %q", len(frames), frame.Direction)
		}
		length := binary.BigEndian.Uint64(header[lengthAt : lengthAt+8])
		if length > MaxFramePayload {
			return nil, fmt.Errorf("frame %d: payload of %d bytes exceeds limit", len(frames), length)
		}
		if !bytes.Equal(header[lengthAt+8:], previous[:]) {
			return nil, fmt.Errorf("frame %d: hash chain broken", len(frames))
		}
		payload, err := readPayload(length, reader, offset+int64(headerSize))
		if err != nil {
			return nil, fmt.Errorf("frame %d: truncated payload: %w", len(frames), err)
		}
		frame.Payload = payload
		offset += int64(headerSize) + int64(length)
		chain := sha256.New()
		chain.Write(header)
		chain.Write(frame.Payload)
		copy(previous[:], chain.Sum(nil))
		frames = append(frames, frame)
	}
	if len(frames) == 0 {
		return nil, errors.New("recording is empty")
	}
	return &Recording{Frames: frames, SHA256: hex.EncodeToString(digest.Sum(nil)), Bytes: counted.n}, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// AsciicastOptions configures WriteAsciicast.
type AsciicastOptions struct {
	// IncludeInput also exports typed input as "i" events.
	IncludeInput bool
	// Width and Height are used until the first resize frame (default 80x24).
	Width, Height uint16
	Timestamp     time.Time
}

// WriteAsciicast exports the recording as asciicast v2 (asciinema). Resize
// frames become "r" events. Version 1 recordings have no timing; all events
// are placed at time zero.
func (rec *Recording) WriteAsciicast(w io.Writer, opts AsciicastOptions) error {
	width, height := opts.Width, opts.Height
	if width == 0 || height == 0 {
		width, height = 80, 24
	}
	// Only a size set before anything was printed is the initial size; later
	// resizes stay timed "r" events.
	for _, frame := range rec.Frames {
		if frame.Direction == Output && len(frame.Payload) > 0 {
			break
		}
		if frame.Direction == Resize {
			var size Size
			if json.Unmarshal(frame.Payload, &size) == nil && size.Width > 0 && size.Height > 0 {
				width, height = size.Width, size.Height
			}
		}
	}
	header := map[string]any{"version": 2, "width": width, "height": height}
	if !opts.Timestamp.IsZero() {
		header["timestamp"] = opts.Timestamp.Unix()
	}
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(header); err != nil {
		return fmt.Errorf("write asciicast header: %w", err)
	}
	// Frames split at arbitrary byte boundaries; carry an incomplete UTF-8
	// sequence into the next event of the same direction instead of letting
	// JSON encoding replace its fragments.
	pending := map[byte][]byte{}
	var lastOffset time.Duration
	for _, frame := range rec.Frames {
		lastOffset = frame.Offset
		code, data := string(frame.Direction), ""
		switch frame.Direction {
		case Input, Output:
			if frame.Direction == Input && !opts.IncludeInput {
				continue
			}
			text := append(pending[frame.Direction], frame.Payload...)
			cut := completeUTF8Prefix(text)
			pending[frame.Direction] = append([]byte(nil), text[cut:]...)
			data = string(text[:cut])
		case Resize:
			var size Size
			if err := json.Unmarshal(frame.Payload, &size); err != nil {
				return fmt.Errorf("decode resize frame: %w", err)
			}
			data = fmt.Sprintf("%dx%d", size.Width, size.Height)
		}
		if data == "" && frame.Direction != Resize {
			continue
		}
		if err := encoder.Encode([]any{frame.Offset.Seconds(), code, data}); err != nil {
			return fmt.Errorf("write asciicast event: %w", err)
		}
	}
	for _, direction := range []byte{Output, Input} {
		if rest := pending[direction]; len(rest) > 0 {
			if err := encoder.Encode([]any{lastOffset.Seconds(), string(direction), string(rest)}); err != nil {
				return fmt.Errorf("write asciicast event: %w", err)
			}
		}
	}
	return nil
}

// completeUTF8Prefix returns the length of b without a trailing incomplete
// (but possibly valid) UTF-8 sequence.
func completeUTF8Prefix(b []byte) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax+1; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return i
			}
			break
		}
	}
	return len(b)
}
