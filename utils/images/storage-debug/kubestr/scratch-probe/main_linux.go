// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func openScratch(path string, size int64) (*os.File, error) {
	dir, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("open test directory %q without symlinks: %w", path, err)
	}
	defer unix.Close(dir)

	fd, err := unix.Openat(dir, ".", unix.O_TMPFILE|unix.O_EXCL|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("create anonymous scratch file in %q (requires O_TMPFILE): %w", path, err)
	}
	file := os.NewFile(uintptr(fd), "storage-debug scratch")
	// fio's layout of a short read/write file can try to unlink its filename.
	if err := file.Truncate(size); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("size anonymous scratch file: %w", err)
	}
	return file, nil
}

func probe(file *os.File, limit time.Duration, command string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...) // #nosec G204 G702 -- fixed fio/ioping binaries, bounded integer args, no shell
	cmd.ExtraFiles = []*os.File{file}                 // /proc/self/fd/3 in the child
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "storage-report: %s: %v\n", command, err)
		return "fail"
	}
	return "pass"
}

func bounded(value string, max int) (int, bool) {
	n, err := strconv.Atoi(value)
	return n, err == nil && n >= 1 && n <= max
}

func run(args []string, output io.Writer) error {
	if len(args) != 4 {
		return fmt.Errorf("expected test directory, size in MiB, runtime in seconds, and ioping count")
	}
	path := args[0]
	size, validSize := bounded(args[1], 1024)
	runtime, validRuntime := bounded(args[2], 60)
	count, validCount := bounded(args[3], 20)
	if !strings.HasPrefix(path, "/") || strings.Contains(path+"/", "/../") || !validSize || !validRuntime || !validCount {
		return fmt.Errorf("invalid test directory or benchmark bounds")
	}
	file, err := openScratch(path, int64(size)<<20)
	if err != nil {
		return err
	}
	defer file.Close()

	const scratch = "/proc/self/fd/3"
	limit := time.Duration(runtime+5) * time.Second
	// Use a thread so the timeout cannot leave a fio worker holding the file open.
	fio := probe(file, limit, "fio", "--name=storage-debug", "--filename="+scratch,
		"--allow_file_create=0", "--thread=1", fmt.Sprintf("--size=%dM", size),
		fmt.Sprintf("--runtime=%ds", runtime), "--time_based", "--rw=readwrite",
		"--bs=4k", "--iodepth=1", "--group_reporting", "--output-format=json")
	ioping := probe(file, limit, "ioping", "-c", strconv.Itoa(count), scratch)
	_, err = fmt.Fprintf(output, "fio_status=%s\nioping_status=%s\n", fio, ioping)
	return err
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "storage-report:", err)
		os.Exit(1)
	}
}
