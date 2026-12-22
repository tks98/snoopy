package main

import (
	"syscall"
	"testing"
)

func TestWaitChild(t *testing.T) {
	for _, tc := range []struct {
		command string
		success bool
	}{
		{"exit 0", true},
		{"exit 1", false},
		{"kill -KILL $$", false},
	} {
		pid, err := syscall.ForkExec("/bin/sh", []string{"sh", "-c", tc.command}, &syscall.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		if err := waitChild(pid); (err == nil) != tc.success {
			t.Errorf("%s: waitChild = %v, want success %t", tc.command, err, tc.success)
		}
		if err := waitChild(pid); err == nil {
			t.Error("waitChild succeeded for a child already reaped")
		}
	}
}
