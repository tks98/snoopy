//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/tks98/snoopy/v2/internal/discover"
	"github.com/tks98/snoopy/v2/internal/javaagent"
	"github.com/tks98/snoopy/v2/internal/procinfo"
	"github.com/tks98/snoopy/v2/internal/tracer"
	"golang.org/x/sys/unix"
)

const (
	// javaReadyTimeout is how long the agent has to say it's ready once
	// loaded.
	javaReadyTimeout = 5 * time.Second
	// javaScanInterval is how often the --container containers are looked
	// in for JVMs that started since.
	javaScanInterval = 3 * time.Second
	// javaStartupGrace is how long a JVM found that way can't be attached to
	// before snoopy says so: one that just started may not be ready.
	javaStartupGrace = 30 * time.Second
	// javaLoadTimeout is how long loading the agent may take.
	javaLoadTimeout = 10 * time.Second
	// javaStopTimeout is how long the agents have, together, to be told to
	// stop when snoopy does.
	javaStopTimeout = 3 * time.Second
)

// javaLoader loads snoopy's Java agent into the JVMs --java is for: the
// --pid one, or those in the --container containers, now and as they
// start. Each gets a session registered for its frames first.
type javaLoader struct {
	cfg      config
	t        *tracer.Tracer
	jars     javaagent.Jars
	resolver *procinfo.Resolver

	mu       sync.Mutex
	loaded   map[procKey]javaSession
	failing  map[procKey]time.Time // first failure of JVMs not loaded yet
	reported map[procKey]bool
}

type javaSession struct {
	jar   string // the agent's path as the JVM sees it
	nonce uint64
	lock  *os.File
}

// lockJVM keeps two snoopy runs from taking over the same agent. The
// process directory lives as long as this PID generation. Closing the
// descriptor (even on a crash) lets a later run take over a stale agent.
func lockJVM(pid int) (*os.File, error) {
	dir, err := os.Open(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		dir.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fmt.Errorf("another snoopy session already owns process %d", pid)
		}
		return nil, fmt.Errorf("lock process %d for the Java agent: %w", pid, err)
	}
	return dir, nil
}

// procKey is a process, told apart from a later one with its PID.
type procKey struct {
	pid   int
	start string
}

// startJava loads the agent into the JVMs --java is for, and returns what
// stops it: each agent is told to stop capturing (it can't be unloaded) and
// its session goes. With --pid, a JVM that can't have the agent is an
// error; with --container, a warning.
func startJava(ctx context.Context, cfg config, t *tracer.Tracer, selected procKey) (stop func(), err error) {
	// Validate an explicit selection before looking for the jars.
	if cfg.pid != 0 {
		if selected.pid != cfg.pid || !selected.alive() {
			return nil, fmt.Errorf("--java: no process %d", cfg.pid)
		}
		if !javaNameMatches(cfg.comm, cfg.pid) {
			return nil, fmt.Errorf("--java: process %d does not match --comm %q", cfg.pid, cfg.comm)
		}
		if err := isJVM(cfg.pid); err != nil {
			return nil, err
		}
	}
	jars, err := javaAgentJars(cfg.javaAgent)
	if err != nil {
		return nil, err
	}
	l := &javaLoader{cfg: cfg, t: t, jars: jars, resolver: procinfo.NewResolver("/proc"),
		loaded: map[procKey]javaSession{}, failing: map[procKey]time.Time{}, reported: map[procKey]bool{}}
	if cfg.pid != 0 {
		if err := l.load(ctx, selected); err != nil {
			return nil, err
		}
		return l.stop, nil
	}
	if l.scan(ctx) == 0 {
		logf("--java: no JVM in the containers yet; loading the agent into them as they start")
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(javaScanInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				l.scan(ctx)
			}
		}
	}()
	return func() {
		cancel()
		<-done
		l.stop()
	}, nil
}

// Java sessions bypass the normal probe selection. Check the same name
// constraint before touching a JVM, even when the container matches.
func javaNameMatches(comm string, pid int) bool {
	return comm == "" || discover.NameMatches(pid, comm)
}

// scan loads the agent into the JVMs in the --container containers that
// don't have it, and returns how many JVMs have it.
func (l *javaLoader) scan(ctx context.Context) int {
	l.forgetExited()
	dirs, _ := os.ReadDir("/proc")
	for _, d := range dirs {
		if ctx.Err() != nil {
			break
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		key, ok := processKey(pid)
		if !ok || l.has(key) {
			continue
		}
		id := l.resolver.ContainerID(uint32(pid))
		if _, ok := l.cfg.containers.match(id); !ok || id == "" {
			continue
		}
		if !javaNameMatches(l.cfg.comm, pid) {
			continue
		}
		if ok, _ := javaagent.IsHotSpot(pid); !ok {
			continue
		}
		if err := l.load(ctx, key); err != nil && ctx.Err() == nil {
			l.failed(key, err)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.loaded)
}

// forgetExited drops what's kept of the JVMs that exited. Their sessions
// went with them, in the BPF program.
func (l *javaLoader) forgetExited() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, session := range l.loaded {
		if !key.alive() {
			session.lock.Close()
			delete(l.loaded, key)
		}
	}
	for key := range l.failing {
		if !key.alive() {
			delete(l.failing, key)
			delete(l.reported, key)
		}
	}
}

func (l *javaLoader) has(key procKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.loaded[key]
	return ok
}

// failed notes that a JVM couldn't have the agent, and says so once it's
// been failing for javaStartupGrace: one that just started may not be
// ready to be attached to.
func (l *javaLoader) failed(key procKey, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	first, seen := l.failing[key]
	if !seen {
		first = time.Now()
		l.failing[key] = first
	}
	if !l.reported[key] && time.Since(first) >= javaStartupGrace {
		l.reported[key] = true
		logf("warning: %v", err)
	}
}

// isJVM returns an error if process pid isn't a HotSpot JVM.
func isJVM(pid int) error {
	if _, ok := processKey(pid); !ok {
		return fmt.Errorf("--java: no process %d", pid)
	}
	if ok, err := javaagent.IsHotSpot(pid); err != nil {
		return fmt.Errorf("--java: %w", err)
	} else if !ok {
		return fmt.Errorf("--java: process %d isn't a HotSpot JVM (it has no libjvm.so)", pid)
	}
	return nil
}

// load revalidates the selected process before staging anything. A reused
// PID could belong to a different container by the time we get the lock.
func (l *javaLoader) load(ctx context.Context, key procKey) error {
	pid := key.pid
	lock, err := lockJVM(pid)
	if err != nil {
		return fmt.Errorf("--java: %w", err)
	}
	defer func() {
		if lock != nil {
			lock.Close()
		}
	}()
	if !key.alive() || !javaNameMatches(l.cfg.comm, pid) {
		return fmt.Errorf("--java: process %d no longer matches the selection", pid)
	}
	if err := isJVM(pid); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	jar, err := javaagent.Stage(pid, l.jars)
	if err != nil {
		return fmt.Errorf("--java: %w", err)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	nonce := binary.LittleEndian.Uint64(b[:])
	if err := l.t.RegisterJava(uint32(pid), nonce); err != nil {
		return err
	}
	start := time.Now()
	loadCtx, cancel := context.WithTimeout(ctx, javaLoadTimeout)
	defer cancel()
	if _, err := javaagent.LoadContext(loadCtx, pid, jar, fmt.Sprintf("nonce=%d,max=%d", nonce, l.cfg.maxSize)); err != nil {
		l.t.UnregisterJava(uint32(pid))
		if ctx.Err() != nil {
			return fmt.Errorf("--java: interrupted while loading the agent into process %d", pid)
		}
		return fmt.Errorf("--java: loading the agent into process %d: %w", pid, err)
	}
	for !l.t.JavaReady(uint32(pid)) && time.Since(start) < javaReadyTimeout && ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
	}
	if l.t.JavaReady(uint32(pid)) {
		logf("Java agent loaded into process %d%s in %v; tracing its SSLSocket and SSLEngine calls",
			pid, l.where(pid), time.Since(start).Round(time.Millisecond))
	} else {
		logf("warning: --java: the agent was loaded into process %d, but nothing it captures is seen; its stderr may say why", pid)
	}
	l.mu.Lock()
	l.loaded[key] = javaSession{jar: jar, nonce: nonce, lock: lock}
	lock = nil // the session owns it until stop or process exit
	delete(l.failing, key)
	l.mu.Unlock()
	return nil
}

// where names the container a JVM is in, as --container did.
func (l *javaLoader) where(pid int) string {
	id := l.resolver.ContainerID(uint32(pid))
	if id == "" {
		return ""
	}
	if name, _ := l.cfg.containers.match(id); name != "" {
		return " (" + name + ")"
	}
	return " (container " + id[:min(len(id), 12)] + ")"
}

// stop tells each agent to stop capturing, all at once and for
// javaStopTimeout at most, and drops its session. A second Ctrl-C, which
// snoopy no longer catches by now, exits without waiting.
func (l *javaLoader) stop() {
	l.forgetExited()
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.loaded); n > 0 {
		logf("telling the Java agent in %d %s to stop capturing (Ctrl-C to exit now, leaving it capturing for no one)", n, plural(n, "JVM", "JVMs"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), javaStopTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for key, session := range l.loaded {
		wg.Go(func() {
			if !key.alive() {
				return
			}
			options := fmt.Sprintf("disable,nonce=%d", session.nonce)
			if _, err := javaagent.LoadContext(ctx, key.pid, session.jar, options); err != nil && key.alive() {
				logf("warning: --java: couldn't tell the agent in process %d to stop capturing: %v", key.pid, err)
			}
		})
	}
	wg.Wait()
	for key, session := range l.loaded {
		l.t.UnregisterJava(uint32(key.pid))
		session.lock.Close()
	}
	clear(l.loaded)
}

// processKey returns a process's PID and start time (field 22 of its stat).
func processKey(pid int) (procKey, bool) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procKey{}, false
	}
	s, ok := procinfo.ParseStat(stat)
	if !ok || !s.Complete || s.Exited() {
		return procKey{}, false
	}
	return procKey{pid, strconv.FormatUint(s.Start, 10)}, true
}

// alive reports whether the process is still running, not another that
// took its PID.
func (k procKey) alive() bool {
	now, ok := processKey(k.pid)
	return ok && now == k
}

// javaAgentJars finds the agent's jars: in dir if given, else next to
// snoopy's executable (a release archive's), in java/out beside it (a
// source tree's build) or ../share/snoopy/java (the image's, a package's),
// else the ones built into snoopy.
func javaAgentJars(dir string) (javaagent.Jars, error) {
	if dir != "" {
		return javaagent.LoadJars(dir)
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		for _, d := range []string{exeDir, filepath.Join(exeDir, "java", "out"), filepath.Join(exeDir, "..", "share", "snoopy", "java")} {
			if _, err := os.Stat(filepath.Join(d, javaagent.AgentJar)); err == nil {
				return javaagent.LoadJars(d)
			}
		}
	}
	return javaagent.Embedded(), nil
}
