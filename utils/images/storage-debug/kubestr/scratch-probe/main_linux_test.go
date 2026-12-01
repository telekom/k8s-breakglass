// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestScratchDescriptor(t *testing.T) {
	dir := t.TempDir()
	const size = 1 << 20
	scratch, err := openScratch(dir, size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scratch.Close() })

	var file, mount unix.Stat_t
	if err := unix.Fstat(int(scratch.Fd()), &file); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(dir, &mount); err != nil {
		t.Fatal(err)
	}
	if file.Dev != mount.Dev || file.Nlink != 0 || file.Size != size || file.Mode != unix.S_IFREG|0600 {
		t.Fatalf("scratch has device %d (want %d), links %d, size %d, mode %o",
			file.Dev, mount.Dev, file.Nlink, file.Size, file.Mode)
	}
	if got := probe(scratch, time.Second, "/bin/sh", "-ec", "printf written >> /proc/self/fd/3"); got != "pass" {
		t.Fatalf("descriptor write: %s", got)
	}
	data := make([]byte, len("written"))
	if _, err := scratch.ReadAt(data, size); err != nil || string(data) != "written" {
		t.Fatalf("scratch data = %q, err = %v", data, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scratch directory entries = %v, err = %v", entries, err)
	}
}

func TestOpenScratchRejectsSymlinkEvidenceDirectory(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	evidence := filepath.Join(root, "evidence")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, evidence); err != nil {
		t.Fatal(err)
	}

	scratch, err := openScratch(evidence, 1)
	if scratch != nil {
		_ = scratch.Close()
	}
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("openScratch(%q) error = %v, want ELOOP", evidence, err)
	}
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		t.Fatalf("symlink target entries = %v, err = %v", entries, err)
	}
}

func TestOpenScratchRejectsIntermediateSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	evidence := filepath.Join(target, "evidence")
	link := filepath.Join(root, "link")
	if err := os.MkdirAll(evidence, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	scratch, err := openScratch(filepath.Join(link, "evidence"), 1)
	if scratch != nil {
		_ = scratch.Close()
	}
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("openScratch(%q) error = %v, want ELOOP", filepath.Join(link, "evidence"), err)
	}
	entries, err := os.ReadDir(evidence)
	if err != nil || len(entries) != 0 {
		t.Fatalf("symlink target entries = %v, err = %v", entries, err)
	}
}

func TestRunRejectsInvalidSetup(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	for _, args := range [][]string{
		{},
		{missing, "1", "1", "1"},
		{"/", "1025", "1", "1"},
		{"/", "1", "61", "1"},
		{"/", "1", "1", "21"},
	} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("run(%q) accepted invalid setup", args)
		}
	}
}

func TestRunReportsProbeFailure(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	for name, status := range map[string]string{"fio": "0", "ioping": "1"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\nexit "+status+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	var report strings.Builder
	if err := run([]string{t.TempDir(), "1", "1", "1"}, &report); err != nil {
		t.Fatal(err)
	}
	if got := report.String(); got != "fio_status=pass\nioping_status=fail\n" {
		t.Fatalf("unexpected probe results: %q", got)
	}
}
