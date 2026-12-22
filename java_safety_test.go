//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJavaNameSelection(t *testing.T) {
	pid := os.Getpid()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !javaNameMatches("", pid) || !javaNameMatches(filepath.Base(exe), pid) {
		t.Fatal("the unfiltered process or its executable name was excluded")
	}
	const other = "snoopy-nonmatching-test-process"
	if javaNameMatches(other, pid) {
		t.Fatal("accepted a nonmatching process")
	}
	// With an explicit PID, fail before inspecting the JVM or staging jars.
	key, _ := processKey(pid)
	_, err = startJava(t.Context(), config{pid: pid, comm: other, java: true}, nil, key)
	if err == nil || !strings.Contains(err.Error(), "--comm") {
		t.Fatalf("mismatched JVM selection: %v", err)
	}
}

func TestJavaSessionOwnership(t *testing.T) {
	pid := os.Getpid()
	first, err := lockJVM(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if other, err := lockJVM(pid); err == nil {
		other.Close()
		t.Fatal("a second CLI could replace a running agent session")
	}
	// Closing the descriptor also happens on a crash without shutdown.
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, err := lockJVM(pid)
	if err != nil {
		t.Fatalf("could not recover after the owner exited: %v", err)
	}
	next.Close()
}

// Even after a container scan chose the process, a changed name or a reused
// PID must stop the load before inspecting or modifying the target JVM.
func TestJavaRechecksContainerSelection(t *testing.T) {
	self, ok := processKey(os.Getpid())
	if !ok {
		t.Fatal("reading our process identity")
	}
	for _, tc := range []struct {
		comm string
		key  procKey
	}{
		{"snoopy-nonmatching-test-process", self},
		{"", procKey{pid: self.pid, start: self.start + "0"}},
	} {
		loader := javaLoader{cfg: config{comm: tc.comm}}
		if err := loader.load(t.Context(), tc.key); err == nil || !strings.Contains(err.Error(), "no longer matches") {
			t.Errorf("stale selection %v: %v", tc, err)
		}
	}
}
