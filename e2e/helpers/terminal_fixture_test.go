// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package helpers

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIncrementalCrashFixtureWaitsForSecondGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", IncrementalCrashFixtureCommand)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = stdin.Close()
		cancel()
		_ = cmd.Wait()
	})
	reader := bufio.NewReader(stdout)
	ready, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "ready\n", ready)
	_, err = io.WriteString(stdin, "go\n")
	require.NoError(t, err)
	prefix := make([]byte, 128<<10)
	_, err = io.ReadFull(reader, prefix)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("a", len(prefix)), string(prefix))

	pipe, ok := stdout.(*os.File)
	require.True(t, ok)
	require.NoError(t, pipe.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
	_, err = reader.ReadByte()
	require.ErrorIs(t, err, os.ErrDeadlineExceeded, "the fixture must block before the tail")
	require.NoError(t, pipe.SetReadDeadline(time.Time{}))
	_, err = io.WriteString(stdin, "go\n")
	require.NoError(t, err)
	tail := make([]byte, 400000+len("unreached\n"))
	_, err = io.ReadFull(reader, tail)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("a", 400000)+"unreached\n", string(tail))
	require.NoError(t, cmd.Wait())
}
