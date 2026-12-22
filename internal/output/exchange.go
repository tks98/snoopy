package output

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

// HTTPFilter keeps the HTTP exchanges (a request and its response) that
// match all of what's set: a method, a path, a status. An event shows if
// it's part of a matching exchange, as its request, its response, or their
// bodies. Since a request's status isn't known when it's sent, with Status
// set only responses show, saying which request they answer.
type HTTPFilter struct {
	Methods []string // any of these, ignoring case
	Paths   []string // starting with any of these, query left out
	Status  []StatusRange
}

// StatusRange is a range of status codes, as in "500", "5xx" or "400-499".
type StatusRange struct{ From, To int }

// ParseStatus parses a status code, a class like 5xx, or a range.
func ParseStatus(s string) (StatusRange, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 3 && s[0] >= '1' && s[0] <= '5' && s[1:] == "xx" {
		n := int(s[0]-'0') * 100
		return StatusRange{n, n + 99}, nil
	}
	from, to, isRange := strings.Cut(s, "-")
	a, err := strconv.Atoi(from)
	if err != nil || a < 100 || a > 599 {
		return StatusRange{}, fmt.Errorf("%q isn't a status code, a class like 5xx, or a range like 400-499", s)
	}
	if !isRange {
		return StatusRange{a, a}, nil
	}
	b, err := strconv.Atoi(to)
	if err != nil || b < a || b > 599 {
		return StatusRange{}, fmt.Errorf("%q isn't a status code, a class like 5xx, or a range like 400-499", s)
	}
	return StatusRange{a, b}, nil
}

// exchange is an HTTP request and its response, as far as they were seen.
type exchange struct {
	method, path string
	status       int // 0 until the response's headers are seen
	reqDir       tracer.Direction
}

func (e *exchange) String() string {
	if e.method == "" {
		return "a request from before snoopy"
	}
	return e.method + " " + e.path
}

// label is String, with the target's secrets masked if redact is set.
func (e *exchange) label(redact bool) string {
	if redact && e.method != "" {
		return e.method + " " + redactTarget(e.path)
	}
	return e.String()
}

func (f *HTTPFilter) match(e *exchange) bool {
	if len(f.Methods) > 0 {
		ok := false
		for _, m := range f.Methods {
			ok = ok || strings.EqualFold(m, e.method)
		}
		if !ok {
			return false
		}
	}
	if len(f.Paths) > 0 {
		path, _, _ := strings.Cut(e.path, "?")
		ok := false
		for _, p := range f.Paths {
			ok = ok || strings.HasPrefix(path, p)
		}
		if !ok {
			return false
		}
	}
	if len(f.Status) > 0 {
		ok := false
		for _, r := range f.Status {
			ok = ok || e.status >= r.From && e.status <= r.To
		}
		if !ok {
			return false
		}
	}
	return true
}

// exchangeTracker follows HTTP exchanges across events, as HAR does: in
// order on an HTTP/1.x connection, by stream on HTTP/2 and HTTP/3.
type exchangeTracker struct {
	conns map[harConnKey]*exConn
}

type exConn struct {
	queue   []*exchange
	current map[tracer.Direction]*exchange
	streams streams[*exchange]
}

// connKey returns the connection an event belongs to, of the process that
// made it: connection handles are only unique within a process (Go's are
// heap addresses, the Java agent numbers connections from 1, and file
// descriptors are reused across processes).
func connKey(ev *tracer.Event, dc decoded) harConnKey {
	if dc.isQUIC {
		return harConnKey{pid: ev.PID, quic: dc.quicConn}
	}
	return harConnKey{pid: ev.PID, tcp: connOf(ev)}
}

// maxConnStreams bounds how many exchanges are kept by stream on a
// connection, and keepFinished how many finished ones are kept a while, for
// the rest of their last DATA frames; maxQueued bounds the HTTP/1.x
// requests waiting for their responses on one.
const (
	maxConnStreams = 4096
	keepFinished   = 64
	maxQueued      = 1024
)

// streams holds what's open on the streams of an HTTP/2 or HTTP/3
// connection. A stream is forgotten when keepFinished more have finished
// after it, or, if more than maxConnStreams are open, with the oldest half
// (streams are numbered in the order they're opened).
type streams[T any] struct {
	m        map[uint64]T
	finished []uint64
}

func (s *streams[T]) get(id uint64) T { return s.m[id] }

func (s *streams[T]) set(id uint64, v T) {
	if s.m == nil {
		s.m = map[uint64]T{}
	}
	if _, ok := s.m[id]; !ok && len(s.m) >= maxConnStreams {
		ids := slices.Sorted(maps.Keys(s.m))
		for _, old := range ids[:len(ids)/2] {
			delete(s.m, old)
		}
	}
	s.m[id] = v
}

func (s *streams[T]) finish(id uint64) {
	if _, ok := s.m[id]; !ok || slices.Contains(s.finished, id) {
		return
	}
	s.finished = append(s.finished, id)
	if len(s.finished) > keepFinished {
		delete(s.m, s.finished[0])
		s.finished = slices.Delete(s.finished, 0, 1)
	}
}

// streamEnd is a stream that an event ends in its direction, or resets.
type streamEnd struct {
	id    uint64
	reset bool
}

// streamEnds returns the streams an HTTP/2 or HTTP/3 event ends or resets.
func streamEnds(dc decoded) []streamEnd {
	var out []streamEnd
	for _, f := range dc.http2 {
		switch {
		case f.Type == "RST_STREAM":
			out = append(out, streamEnd{uint64(f.Stream), true})
		case f.EndsStream:
			out = append(out, streamEnd{uint64(f.Stream), false})
		}
	}
	// A QUIC stream ends once its data has all arrived, which may be after
	// the packet with its FIN: packets can come out of order.
	for _, it := range dc.quic {
		rest, reset := strings.CutPrefix(it.Frame, "RESET_STREAM id=")
		if !reset {
			continue
		}
		id, _, _ := strings.Cut(rest, " ")
		if n, err := strconv.ParseUint(id, 10, 64); err == nil {
			out = append(out, streamEnd{n, true})
		}
	}
	for _, id := range dc.quicEnded {
		out = append(out, streamEnd{id, false})
	}
	return out
}

func newExchangeTracker() *exchangeTracker {
	return &exchangeTracker{conns: map[harConnKey]*exConn{}}
}

// touched returns one exchange per segment or frame, including nil for
// pieces we cannot attribute. Never admit a whole call just because one
// of its exchanges matched: several streams can share a single write.
func (t *exchangeTracker) touched(ev *tracer.Event, dc decoded) []*exchange {
	key := connKey(ev, dc)
	c := t.conns[key]
	if c == nil {
		if len(t.conns) >= maxHARConns {
			clear(t.conns)
		}
		c = &exConn{current: map[tracer.Direction]*exchange{}}
		t.conns[key] = c
	}
	dir := ev.Function.Direction()
	var out []*exchange
	switch {
	case dc.isQUIC:
		for _, it := range dc.quic {
			var e *exchange
			switch {
			case it.HTTP3 == "HEADERS" && it.Headers != nil:
				e = c.headers(dir, it.Stream, it.Headers)
			case strings.HasPrefix(it.HTTP3, "DATA"):
				e = c.streams.get(it.Stream)
			}
			out = append(out, e)
		}
	case dc.isHTTP2:
		for _, f := range dc.http2 {
			var e *exchange
			switch {
			case f.Headers != nil && !f.push:
				e = c.headers(dir, uint64(f.Stream), f.Headers)
			case f.Type == "DATA":
				e = c.streams.get(uint64(f.Stream))
			}
			out = append(out, e)
		}
	default:
		for _, s := range dc.http1 {
			var e *exchange
			switch {
			case s.message() != nil:
				e = c.http1(dir, s.message(), s.lateRequest)
			case s.inBody || s.body.Encoding != "" || s.ws != nil: // WebSocket after its handshake too
				e = c.current[dir]
			}
			out = append(out, e)
		}
	}
	// A response's end ends its exchange.
	for _, end := range streamEnds(dc) {
		if e := c.streams.get(end.id); e != nil && (end.reset || dir != e.reqDir) {
			c.streams.finish(end.id)
		}
	}
	return out
}

func (c *exConn) http1(dir tracer.Direction, m *httpMessage, late bool) *exchange {
	if !strings.HasPrefix(m.startLine, "HTTP/") {
		method, rest, _ := strings.Cut(m.startLine, " ")
		target, _, _ := strings.Cut(rest, " ")
		if e := c.current[opposite(dir)]; late && e != nil && e.method == "" && e.reqDir == dir {
			e.method, e.path = method, target // the request of the 101 before it
			c.current[dir] = e
			return e
		}
		e := &exchange{method: method, path: target, reqDir: dir}
		c.queue = append(c.queue, e)
		if len(c.queue) > maxQueued {
			c.queue = c.queue[1:]
		}
		c.current[dir] = e
		return e
	}
	_, status, _ := strings.Cut(m.startLine, " ")
	code, _, _ := strings.Cut(status, " ")
	n, _ := strconv.Atoi(code)
	var e *exchange
	if len(c.queue) > 0 {
		e = c.queue[0]
		if n < 100 || n >= 200 || n == 101 {
			c.queue = c.queue[1:]
		}
	}
	if e == nil {
		e = &exchange{reqDir: opposite(dir)}
	}
	e.status = n
	c.current[dir] = e
	return e
}

func (c *exConn) headers(dir tracer.Direction, stream uint64, fields []hpack.HeaderField) *exchange {
	var method, path, status string
	for _, f := range fields {
		switch f.Name {
		case ":method":
			method = f.Value
		case ":path":
			path = f.Value
		case ":status":
			status = f.Value
		}
	}
	e := c.streams.get(stream)
	switch {
	case method == "CONNECT" && e != nil && e.method == "" && e.reqDir == dir:
		e.method, e.path = method, path // its response came first (see http2Conn.wsAnswers)
	case method != "":
		e = &exchange{method: method, path: path, reqDir: dir}
		c.streams.set(stream, e)
	case status != "":
		if e == nil {
			e = &exchange{reqDir: opposite(dir)}
			c.streams.set(stream, e)
		}
		e.status, _ = strconv.Atoi(status)
	}
	return e
}

// keep removes unrelated pieces before grep and printing. The raw TLS
// call cannot be shown if it would also include omitted pieces.
func (f *HTTPFilter) keep(dc *decoded, parts []*exchange, redact bool) {
	var matched []string
	var last *exchange
	n := 0
	for i, e := range parts {
		if e == nil || !f.match(e) {
			continue
		}
		if len(f.Status) > 0 && e != last {
			matched = append(matched, e.label(redact))
			last = e
		}
		switch {
		case dc.isQUIC:
			dc.quic[n] = dc.quic[i]
		case dc.isHTTP2:
			dc.http2[n] = dc.http2[i]
		default:
			dc.http1[n] = dc.http1[i]
		}
		n++
	}
	switch {
	case dc.isQUIC:
		dc.quic = dc.quic[:n]
	case dc.isHTTP2:
		dc.http2 = dc.http2[:n]
	default:
		dc.http1 = dc.http1[:n]
	}
	dc.filteredOut = n == 0
	if n != len(parts) {
		dc.data = nil
	}
	if len(matched) > 0 {
		dc.answers = "for " + strings.Join(matched, ", ")
	}
}
