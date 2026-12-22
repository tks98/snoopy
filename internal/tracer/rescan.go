package tracer

import (
	"container/heap"
	"fmt"
	"sync"
	"time"
)

// maxRescanPIDs bounds work waiting for the inspector, even when a slow
// inspection outlasts every delay. There is one timer, owned by the inspector.
const maxRescanPIDs = 4096

type rescanQueue struct {
	mu      sync.Mutex
	byPID   map[int]*rescan
	pending rescanHeap
	changed chan struct{} // the inspector may need to wake sooner
	skipped uint64
}

type rescan struct {
	pid   int
	start uint64 // a reused PID replaces the previous process's schedule
	index int    // in pending
	next  time.Time
	times []time.Time // one slot for each exec and library delay
}

func newRescanQueue() *rescanQueue {
	return &rescanQueue{byPID: make(map[int]*rescan), changed: make(chan struct{}, 1)}
}

func (q *rescanQueue) schedule(pid int, library bool) {
	if start, ok := procStart(pid); ok {
		q.add(pid, start, library, time.Now())
	}
}

func (q *rescanQueue) add(pid int, start uint64, library bool, now time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var earliest time.Time
	if len(q.pending) > 0 {
		earliest = q.pending[0].next
	}
	r := q.byPID[pid]
	if r == nil {
		if len(q.byPID) >= maxRescanPIDs {
			q.skipped++
			return
		}
		r = &rescan{pid: pid, index: -1, times: make([]time.Time, len(rescanDelays)+len(libraryRescanDelays))}
		q.byPID[pid] = r
	}
	if r.start != start {
		clear(r.times)
		r.start = start
	}

	delays, slots := rescanDelays, r.times[:len(rescanDelays)]
	if library {
		delays, slots = libraryRescanDelays, r.times[len(rescanDelays):]
	}
	// A burst of notices mustn't keep postponing the first look. Keep
	// the last look relative to the most recent notice as well.
	for i, d := range delays {
		if slots[i].IsZero() || i == len(delays)-1 {
			slots[i] = now.Add(d)
		}
	}
	r.advance(time.Time{})
	if r.index < 0 {
		heap.Push(&q.pending, r)
	} else {
		heap.Fix(&q.pending, r.index)
	}
	if earliest.IsZero() || r.next.Before(earliest) {
		select {
		case q.changed <- struct{}{}:
		default:
		}
	}
}

// advance coalesces all the looks already due into one inspection.
func (r *rescan) advance(now time.Time) {
	r.next = time.Time{}
	for i, at := range r.times {
		if !at.After(now) {
			r.times[i] = time.Time{}
		} else if r.next.IsZero() || at.Before(r.next) {
			r.next = at
		}
	}
}

func (q *rescanQueue) wait(timer *time.Timer) <-chan time.Time {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 {
		return nil
	}
	timer.Reset(time.Until(q.pending[0].next))
	return timer.C
}

// due takes one process from the queue. The next deadline may have
// changed since the timer fired, or the PID may now belong to another.
func (q *rescanQueue) due(now time.Time) (pid int, start uint64, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) == 0 || q.pending[0].next.After(now) {
		return 0, 0, false
	}
	r := q.pending[0]
	r.advance(now)
	if r.next.IsZero() {
		heap.Pop(&q.pending)
		delete(q.byPID, r.pid)
	} else {
		heap.Fix(&q.pending, 0)
	}
	return r.pid, r.start, true
}

// forget frees the remaining slots of a process that exited, unless the
// reader has already scheduled a replacement with the same PID.
func (q *rescanQueue) forget(pid int, start uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if r := q.byPID[pid]; r != nil && r.start == start {
		heap.Remove(&q.pending, r.index)
		delete(q.byPID, pid)
	}
}

// warning reports overflow once per sweep and at shutdown. Only the
// inspector and its caller report warnings, so the reader never logs.
func (q *rescanQueue) warning() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.skipped == 0 {
		return nil
	}
	n := q.skipped
	q.skipped = 0
	return fmt.Errorf("process rescan queue full (%d processes), skipped %d notices; calls may be missing", maxRescanPIDs, n)
}

type rescanHeap []*rescan

func (h rescanHeap) Len() int           { return len(h) }
func (h rescanHeap) Less(i, j int) bool { return h[i].next.Before(h[j].next) }
func (h rescanHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *rescanHeap) Push(x any) {
	r := x.(*rescan)
	r.index = len(*h)
	*h = append(*h, r)
}
func (h *rescanHeap) Pop() any {
	i := len(*h) - 1
	r := (*h)[i]
	(*h)[i] = nil
	*h = (*h)[:i]
	return r
}
