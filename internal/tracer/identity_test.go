//go:build linux

package tracer

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestProcessMatchNeverInherited(t *testing.T) {
	for _, prefix := range []string{"chosen", "chosen-long-executable"} {
		tr := &Tracer{opts: Options{Comm: prefix}}
		ev := &Event{PID: 7, Comm: "chosen"}
		name := prefix
		read := func(string) ([]byte, error) {
			if name == "" {
				return nil, os.ErrNotExist
			}
			return []byte(name + "\n"), nil
		}
		matches := func(_ int, p string) bool { return strings.HasPrefix(name, p) }
		if !tr.matchProcess(ev, read, matches) {
			t.Fatal("original process excluded")
		}
		name = "different"
		if tr.matchProcess(ev, read, matches) || ev.Comm != name {
			t.Fatal("stale name or match")
		}
		name = ""
		ev.Comm = prefix
		if tr.matchProcess(ev, read, matches) {
			t.Fatal("thread name accepted without process identity")
		}
	}
}

func TestRegistrationWarnings(t *testing.T) {
	tr := new(Tracer)
	full := fmt.Errorf("capacity: %w", syscall.E2BIG)
	if tr.RegistrationWarning(full) == nil || tr.RegistrationWarning(full) != nil || tr.RegistrationWarning(syscall.EIO) == nil {
		t.Fatal("only repeated capacity warnings should be silenced")
	}
}
