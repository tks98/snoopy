package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Exercise the real EXIT trap with inert commands. Setup always fails before
// the first build. Neither kubectl nor kind ever sees a real kubeconfig.
func TestE2ECleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the kind script requires a Unix shell")
	}
	for _, tc := range []struct {
		stage string
		want  string
	}{
		{"create-failure", ""},
		{"bad-context", ""},
		{"namespace-exists", ""},
		{"restricted-exists", "snoopy-e2e\n"},
		{"replaced", "snoopy-e2e-restricted\n"},
		{"reused", "snoopy-e2e\nsnoopy-e2e-restricted\n"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "calls")
			write := func(name, body string) {
				t.Helper()
				script := `#!/bin/bash
set -eu
if [ "$KUBECONFIG" = "$HOME/caller" ]; then echo "wrong config" >> "$LOG"; exit 1; fi
` + body
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0755); err != nil {
					t.Fatal(err)
				}
			}
			write("kind", `case "$1 $2" in
  "get clusters") if [ "$STAGE" != create-failure ]; then echo snoopy-e2e; fi ;;
  "get kubeconfig") echo test ;;
  "create cluster") echo failed >&2; exit 1 ;;
  *) echo "unexpected kind command" >> "$LOG"; exit 1 ;;
esac`)
			write("kubectl", `case "$1 $2" in
  "config current-context") if [ "$STAGE" = bad-context ]; then echo other; else echo kind-snoopy-e2e; fi ;;
  "create namespace")
    echo "$3-uid"
    case "$STAGE/$3" in
      namespace-exists/snoopy-e2e|restricted-exists/snoopy-e2e-restricted) echo failed >&2; exit 1 ;;
    esac ;;
  "get namespace") if [ "$STAGE/$3" = replaced/snoopy-e2e ]; then echo other; else echo "$3-uid"; fi ;;
  "delete namespace") echo "$3" >> "$LOG" ;;
  *) echo "unexpected kubectl command" >> "$LOG"; exit 1 ;;
esac`)
			write("go", "echo failed >&2; exit 1")
			cmd := exec.Command("bash", "e2e.sh")
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "HOME=" + dir, "KUBECONFIG=" + dir + "/caller", "STAGE=" + tc.stage, "LOG=" + log}
			if tc.stage != "reused" {
				cmd.Env = append(cmd.Env, "KEEP_CLUSTER=1")
			}
			out, err := cmd.CombinedOutput()
			if err == nil || (!strings.Contains(string(out), "failed") && !strings.Contains(string(out), "wrong kind context")) {
				t.Fatalf("expected controlled setup failure, got %v, %s", err, out)
			}
			got, err := os.ReadFile(log)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("deletions %q, want %q", got, tc.want)
			}
		})
	}
}
