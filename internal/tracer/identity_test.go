//go:build linux

package tracer

import (
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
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

// A process's last events are often handled once it has exited, when /proc
// can't tell its name anymore.
func TestProcessMatchAfterExit(t *testing.T) {
	const long = "chosen-long-executable"
	now := time.Unix(1000, 0)
	for name, tc := range map[string]struct {
		comm    string
		btf     bool
		before  string // what /proc said a second before it exited, if asked
		age     time.Duration
		event   Event
		want    bool
		process string
	}{
		"main thread":                  {comm: "chosen", event: Event{PID: 7, TID: 7, Comm: "chosen"}, want: true, process: "chosen"},
		"another program":              {comm: "chosen", event: Event{PID: 7, TID: 7, Comm: "other"}, process: "other"},
		"thread, not seen before":      {comm: "chosen", event: Event{PID: 7, TID: 8, Comm: "chosen"}, want: true, process: "chosen"},
		"renamed thread, seen before":  {comm: "chosen", before: "chosen", event: Event{PID: 7, TID: 8, Comm: "worker"}, want: true, process: "chosen"},
		"thread of another program":    {comm: "chosen", before: "other", event: Event{PID: 7, TID: 8, Comm: "chosen"}, process: "other"},
		"seen too long ago":            {comm: "chosen", before: "chosen", age: time.Hour, event: Event{PID: 7, TID: 8, Comm: "worker"}, process: "worker"},
		"long name, seen before":       {comm: long, before: long, event: Event{PID: 7, TID: 7, Comm: long[:15]}, want: true, process: long[:15]},
		"long name with BTF":           {comm: long, btf: true, before: long, event: Event{PID: 7, TID: 7, Comm: long[:15]}, want: true, process: long[:15]},
		"long name, another before":    {comm: long, btf: true, before: "chosen-long-exec-2", event: Event{PID: 7, TID: 7, Comm: long[:15]}, process: long[:15]},
		"long name, seen too long ago": {comm: long, btf: true, before: long, age: time.Hour, event: Event{PID: 7, TID: 7, Comm: long[:15]}, process: long[:15]},
	} {
		t.Run(name, func(t *testing.T) {
			tr := &Tracer{opts: Options{Comm: tc.comm}, haveBTF: tc.btf}
			running := tc.before
			read := func(string) ([]byte, error) {
				if running == "" {
					return nil, os.ErrNotExist
				}
				return []byte(running + "\n"), nil
			}
			matches := func(_ int, p string) bool { return strings.HasPrefix(running, p) }
			if tc.before != "" {
				tr.matchProcess(&Event{PID: 7, TID: 9, Comm: "any", Time: now}, read, matches)
				running = ""
			}
			ev := tc.event
			ev.Time = now.Add(time.Second + tc.age)
			if got := tr.matchProcess(&ev, read, matches); got != tc.want || ev.Comm != tc.process {
				t.Errorf("match %v as %q, want %v as %q", got, ev.Comm, tc.want, tc.process)
			}
		})
	}
}

func TestRegistrationWarnings(t *testing.T) {
	tr := new(Tracer)
	full := fmt.Errorf("capacity: %w", syscall.E2BIG)
	if tr.RegistrationWarning(full) == nil || tr.RegistrationWarning(full) != nil || tr.RegistrationWarning(syscall.EIO) == nil {
		t.Fatal("only repeated capacity warnings should be silenced")
	}
}
