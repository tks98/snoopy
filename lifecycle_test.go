//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tks98/snoopy/v2/internal/output"
	"github.com/tks98/snoopy/v2/internal/tracer"
)

func TestPipelineWriteFailure(t *testing.T) {
	p := newPipeline(addrFilter{}, []output.Printer{output.NewJSON(failingWriter{}, output.Options{})}, 0)
	if !p.consume(&tracer.Event{Function: tracer.FuncSSLWrite, Size: 1, Data: []byte("x")}) || p.writeErr == nil {
		t.Fatal("write failure lost on cancellation")
	}
	if !p.consume(&tracer.Event{}) || !strings.Contains(p.writeErr.Error(), "broken pipe") {
		t.Fatal("first error lost while draining")
	}
	err := closeOutputs([]func() error{func() error { return io.ErrShortWrite }, func() error { return syscall.ENOSPC }})
	if !errors.Is(err, io.ErrShortWrite) || !errors.Is(err, syscall.ENOSPC) {
		t.Errorf("missing close errors: %v", err)
	}
}

func TestHARFinalWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.har")
	ps, finish, err := openPrinters(config{har: path, quiet: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := finish(); err == nil {
			t.Error("final rename error was ignored")
		}
	}()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ps[0].Print(&tracer.Event{Function: tracer.FuncSSLWrite}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivatePcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.pcap")
	for i := range 2 {
		if i > 0 {
			if err := os.Chmod(path, 0644); err != nil {
				t.Fatal(err)
			}
		}
		f, err := privatePcap(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("got %v, %v", info, err)
		}
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if f, err := privatePcap(path + ".link"); err == nil {
		f.Close()
		t.Error("followed a symlink")
	}
}

// Run with sudo, the outputs belong to who ran it, who else couldn't read them.
func TestOutputsBelongToSudoUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Setenv("SUDO_UID", "1234")
	t.Setenv("SUDO_GID", "1235")
	dir := t.TempDir()
	pcap, har := filepath.Join(dir, "out.pcap"), filepath.Join(dir, "out.har")
	f, err := privatePcap(pcap)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := output.NewHAR(nil, "test", output.Options{}).WriteFile(har); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{pcap, har} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1235 || info.Mode().Perm() != 0600 {
			t.Errorf("%s: owner %d:%d, mode %v", filepath.Base(path), st.Uid, st.Gid, info.Mode())
		}
	}
}

func TestRequestCountPipelined(t *testing.T) {
	var b bytes.Buffer
	r := output.NewRequests(&b, output.Options{})
	p := newPipeline(addrFilter{}, []output.Printer{r}, 1)
	call := func(fn tracer.Function, data string) bool {
		return p.consume(&tracer.Event{Function: fn, Data: []byte(data), Size: uint32(len(data)), ConnID: 1})
	}
	call(tracer.FuncSSLWrite, strings.Repeat("GET /one HTTP/1.1\r\nHost: example.com\r\n\r\n", 2))
	if !call(tracer.FuncSSLRead, strings.Repeat("HTTP/1.1 204 No Content\r\n\r\n", 2)) || r.Shown() != 1 || strings.Count(b.String(), "\n") != 1 {
		t.Errorf("wrong count: %q", b.String())
	}
}

func TestWatchFamilyStartupExit(t *testing.T) {
	for _, root := range []procKey{{2147483647, "1"}, {os.Getpid(), "stale"}} {
		stopped := false
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		watchFamily(ctx, root, map[procKey]bool{root: true}, func() { stopped = true })
		cancel()
		if !stopped {
			t.Fatal("lost startup exit")
		}
	}
}

func TestRetryChildRegistration(t *testing.T) {
	child := procKey{7, "1"}
	calls := 0
	register := func(uint32) error {
		calls++
		if calls <= 2 {
			return syscall.E2BIG
		}
		return nil
	}
	var traced map[procKey]bool
	for i := range 4 {
		traced = registeredChildren(map[procKey]bool{child: true}, traced, register)
		if traced[child] != (i >= 2) {
			t.Fatalf("wrong registered state on attempt %d", i)
		}
	}
	if calls != 3 {
		t.Fatalf("%d attempts", calls)
	}
	next := procKey{7, "2"}
	traced = registeredChildren(map[procKey]bool{next: true}, traced, register)
	if calls != 4 || !traced[next] || traced[child] {
		t.Fatal("recycled PID inherited registration")
	}
}

func TestConflictingExportPaths(t *testing.T) {
	if _, err := parseFlags([]string{"--har", "capture", "--pcap", "./capture"}, io.Discard); err == nil {
		t.Fatal("two writers accepted the same destination")
	}
}
