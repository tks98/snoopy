package tracer

import (
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// With no consumer at all, even repeated notices at capacity mustn't
// create additional queued jobs or block the reader.
func TestRescanStalledInspector(t *testing.T) {
	q := newRescanQueue()
	now := time.Unix(100, 0)
	for pid := 1; pid <= maxRescanPIDs; pid++ {
		q.add(pid, 7, false, now)
	}
	for i := range 10 * maxRescanPIDs {
		q.add(i%maxRescanPIDs+1, 7, true, now)
	}
	q.add(maxRescanPIDs+1, 7, false, now)
	q.add(maxRescanPIDs+2, 8, true, now)
	if len(q.pending) != maxRescanPIDs || len(q.byPID) != maxRescanPIDs {
		t.Fatalf("queued %d jobs for %d processes", len(q.pending), len(q.byPID))
	}
	if err := q.warning(); err == nil || !strings.Contains(err.Error(), "skipped 2 notices") {
		t.Fatalf("overflow warning: %v", err)
	}
	if err := q.warning(); err != nil {
		t.Fatalf("repeated warning: %v", err)
	}
	// After a long stall, a single inspection per process suffices.
	seen := make(map[int]bool)
	for {
		pid, start, ok := q.due(now.Add(time.Minute))
		if !ok {
			break
		}
		if seen[pid] || start != 7 {
			t.Fatalf("unexpected rescan: pid %d, start %d", pid, start)
		}
		seen[pid] = true
	}
	if len(seen) != maxRescanPIDs || len(q.byPID) != 0 || len(q.pending) != 0 {
		t.Fatalf("inspected %d, pending %d, remembered %d", len(seen), len(q.pending), len(q.byPID))
	}
	q.add(maxRescanPIDs+1, 9, false, now)
	if pid, _, ok := q.due(now); !ok || pid != maxRescanPIDs+1 {
		t.Fatal("no room after drain")
	}
}

func TestRescanSchedule(t *testing.T) {
	q := newRescanQueue()
	now := time.Unix(100, 0)
	q.add(7, 1, false, now)
	q.add(7, 1, true, now)
	q.add(7, 1, true, now.Add(10*time.Millisecond))
	// The second library notice keeps the 20 ms look and moves the last
	// to 310 ms. Neither changes the process's exec schedule.
	for _, ms := range []int{0, 20, 50, 310, 500, 3000} {
		at := now.Add(time.Duration(ms) * time.Millisecond)
		if _, _, ok := q.due(at.Add(-time.Nanosecond)); ok {
			t.Fatalf("unexpected look before %d ms", ms)
		}
		if pid, start, ok := q.due(at); !ok || pid != 7 || start != 1 {
			t.Fatalf("at %d ms: pid %d, start %d, ok %v", ms, pid, start, ok)
		}
	}
	if len(q.pending) != 0 {
		t.Fatalf("%d processes left", len(q.pending))
	}
}

func TestRescanReusedPID(t *testing.T) {
	q := newRescanQueue()
	now := time.Unix(100, 0)
	q.add(7, 1, false, now)
	q.add(8, 2, true, now)
	q.add(7, 3, true, now.Add(time.Second))
	q.forget(7, 1) // the inspector's old /proc read finished late
	if _, _, ok := q.due(now); ok {
		t.Fatal("old PID's immediate inspection survived")
	}
	if pid, _, ok := q.due(now.Add(time.Second)); !ok || pid != 8 {
		t.Fatal("replacement didn't move behind the earlier job")
	}
	if pid, start, ok := q.due(now.Add(1020 * time.Millisecond)); !ok || pid != 7 || start != 3 {
		t.Fatal("replacement process lost")
	}
	q.forget(7, 3)
	if len(q.pending) != 0 || len(q.byPID) != 0 {
		t.Fatal("retained exited process")
	}
}

func TestRescanWakeAndStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := newRescanQueue()
		stop := make(chan struct{})
		done := make(chan struct{})
		got := make(chan int)
		go func() {
			defer close(done)
			timer := time.NewTimer(0)
			defer timer.Stop()
			for {
				select {
				case <-stop:
					return
				case <-q.changed:
				case <-q.wait(timer):
					if pid, _, ok := q.due(time.Now()); ok {
						got <- pid
					}
				}
			}
		}()
		synctest.Wait()
		now := time.Now()
		q.add(1, 1, true, now)
		synctest.Wait()
		q.add(2, 1, false, now)
		if pid := <-got; pid != 2 || time.Since(now) != 0 {
			t.Fatal("earlier job didn't wake inspector immediately")
		}
		if pid := <-got; pid != 1 || time.Since(now) != 20*time.Millisecond {
			t.Fatal("library deadline changed")
		}
		close(stop)
		<-done
		if time.Since(now) != 20*time.Millisecond {
			t.Fatal("stop waited for pending inspections")
		}
	})
}
