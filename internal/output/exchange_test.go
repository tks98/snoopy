package output

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

func TestParseStatus(t *testing.T) {
	for s, want := range map[string]StatusRange{"404": {404, 404}, "5xx": {500, 599}, "5XX": {500, 599}, "400-499": {400, 499}} {
		if got, err := ParseStatus(s); err != nil || got != want {
			t.Errorf("%q: %v, %v", s, got, err)
		}
	}
	for _, s := range []string{"6xx", "abc", "99", "500-400", "200-700", ""} {
		if _, err := ParseStatus(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

// Two exchanges on an HTTP/1.1 connection: which events each filter keeps.
func TestHTTPFilterHTTP1(t *testing.T) {
	evs := []*tracer.Event{
		event(tracer.FuncSSLWrite, "GET /health HTTP/1.1\r\nHost: x\r\n\r\n"),
		event(tracer.FuncSSLWrite, "POST /v1/charges?x=1 HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}"),
		event(tracer.FuncSSLRead, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
		event(tracer.FuncSSLRead, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 4\r\n\r\n"),
		event(tracer.FuncSSLRead, "oops"),        // the 502's body
		event(tracer.FuncSSLWrite, "not HTTP\n"), // on another connection
	}
	evs[5].ConnID = 0xabc
	for _, c := range []struct {
		name   string
		filter HTTPFilter
		want   []int // the events shown
	}{
		{"method", HTTPFilter{Methods: []string{"post"}}, []int{1, 3, 4}},
		{"path", HTTPFilter{Paths: []string{"/v1/"}}, []int{1, 3, 4}},
		{"path, other", HTTPFilter{Paths: []string{"/health"}}, []int{0, 2}},
		{"status", HTTPFilter{Status: []StatusRange{{500, 599}}}, []int{3, 4}},
		{"method and status", HTTPFilter{Methods: []string{"GET"}, Status: []StatusRange{{500, 599}}}, nil},
	} {
		d := newDecoders(Options{Filter: &c.filter})
		var shown []int
		for i, ev := range evs {
			if !d.decode(ev).filteredOut {
				shown = append(shown, i)
			}
		}
		if !equalInts(shown, c.want) {
			t.Errorf("%s: shown %v, want %v", c.name, shown, c.want)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// HTTP/2: by stream; a response says which request it answers.
func TestHTTPFilterHTTP2(t *testing.T) {
	client := newHTTP2Writer(true)
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true,
		BlockFragment: client.block(":method", "GET", ":path", "/ok", ":authority", "x")})
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndStream: true, EndHeaders: true,
		BlockFragment: client.block(":method", "GET", ":path", "/fails", ":authority", "x")})
	server := newHTTP2Writer(false)
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, EndStream: true, EndHeaders: true,
		BlockFragment: server.block(":status", "503")})
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true,
		BlockFragment: server.block(":status", "200")})

	var out bytes.Buffer
	p := NewBrief(&out, Options{Filter: &HTTPFilter{Status: []StatusRange{{500, 599}}}})
	for _, ev := range append(events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<20), events(tracer.FuncSSLRead, server.buf.Bytes(), 1<<20)...) {
		if err := p.Print(ev); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(out.String(), "503") || !strings.Contains(out.String(), "(for GET /fails)") || strings.Contains(out.String(), "/ok") {
		t.Errorf("output:\n%s", out.String())
	}
	if p.Filtered() != 1 { // the client's call; the server's one has the 503
		t.Errorf("filtered %d", p.Filtered())
	}
}

// HAR keeps the entries that match.
func TestHTTPFilterHAR(t *testing.T) {
	var out bytes.Buffer
	h := NewHAR(&out, "test", Options{Filter: &HTTPFilter{Status: []StatusRange{{404, 404}}}})
	for _, ev := range []*tracer.Event{
		event(tracer.FuncSSLWrite, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n"),
		event(tracer.FuncSSLRead, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
		event(tracer.FuncSSLWrite, "GET /b HTTP/1.1\r\nHost: x\r\n\r\n"),
		event(tracer.FuncSSLRead, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
	} {
		h.Print(ev)
	}
	h.Close()
	l := readHAR(t, out.Bytes())
	if len(l.Log.Entries) != 1 || !strings.HasSuffix(l.Log.Entries[0].Request.URL, "/b") {
		t.Errorf("entries:\n%s", out.String())
	}
}

// Two processes whose connection handles have the same value (Go's are heap
// addresses, the Java agent numbers connections from 1) have exchanges of
// their own.
func TestHTTPFilterProcesses(t *testing.T) {
	a := event(tracer.FuncGoWrite, "GET /a HTTP/1.1\r\nHost: x\r\n\r\n")
	a.PID = 100
	b := event(tracer.FuncGoWrite, "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
	b.PID = 200
	bResp := event(tracer.FuncGoRead, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
	bResp.PID = 200
	evs := []*tracer.Event{a, b, bResp}

	d := newDecoders(Options{Filter: &HTTPFilter{Methods: []string{"POST"}}})
	var shown []int
	for i, ev := range evs {
		if !d.decode(ev).filteredOut {
			shown = append(shown, i)
		}
	}
	if !equalInts(shown, []int{1, 2}) {
		t.Errorf("--method POST: shown %v, want [1 2]", shown)
	}
	d = newDecoders(Options{Filter: &HTTPFilter{Status: []StatusRange{{500, 599}}}})
	for i, ev := range evs {
		if dc := d.decode(ev); !dc.filteredOut && (i != 2 || dc.answers != "for POST /b") {
			t.Errorf("--status 5xx: event %d shown, %q", i, dc.answers)
		}
	}

	var out bytes.Buffer
	h := NewHAR(&out, "test", Options{})
	for _, ev := range evs {
		h.Print(ev)
	}
	h.Close()
	l := readHAR(t, out.Bytes())
	if len(l.Log.Entries) != 2 || l.Log.Entries[0].Response.Status != 0 || l.Log.Entries[1].Response.Status != 500 {
		t.Errorf("HAR:\n%s", out.String())
	}
}

// What's kept of a connection's streams is bounded: finished ones are let
// go, and open ones beyond maxConnStreams.
func TestExchangeStreamsBounded(t *testing.T) {
	ex := newExchangeTracker()
	req := &tracer.Event{Function: tracer.FuncSSLWrite, ConnID: 1}
	resp := &tracer.Event{Function: tracer.FuncSSLRead, ConnID: 1}
	fields := func(kv ...string) (out []hpack.HeaderField) {
		for i := 0; i < len(kv); i += 2 {
			out = append(out, hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
		}
		return out
	}
	conn := func() *exConn { return ex.conns[harConnKey{tcp: 1}] }
	for i := uint32(1); i < 20000; i += 2 {
		ex.touched(req, decoded{isHTTP2: true, http2: []http2Frame{{Type: "HEADERS", Stream: i, Flags: []string{"END_STREAM"},
			EndsStream: true, Headers: fields(":method", "GET", ":path", "/x")}}})
		ex.touched(resp, decoded{isHTTP2: true, http2: []http2Frame{{Type: "HEADERS", Stream: i,
			Headers: fields(":status", "200")}}})
		// The response's last DATA, in two calls: it ends with the second.
		ex.touched(resp, decoded{isHTTP2: true, http2: []http2Frame{{Type: "DATA", Stream: i, Flags: []string{"END_STREAM"}}}})
		if got := ex.touched(resp, decoded{isHTTP2: true, http2: []http2Frame{{Type: "DATA", Stream: i, Continued: true,
			EndsStream: true}}}); len(got) != 1 {
			t.Fatalf("stream %d: the rest of its DATA wasn't followed", i)
		}
	}
	if n := len(conn().streams.m); n > keepFinished {
		t.Errorf("%d finished streams kept", n)
	}
	// Streams that never finish.
	for i := uint32(1 << 20); i < 1<<20+3*maxConnStreams; i += 2 {
		ex.touched(req, decoded{isHTTP2: true, http2: []http2Frame{{Type: "HEADERS", Stream: i,
			Headers: fields(":method", "GET", ":path", "/x")}}})
	}
	if n := len(conn().streams.m); n > maxConnStreams {
		t.Errorf("%d open streams kept", n)
	}
	// HTTP/1.x requests that aren't answered.
	for i := 0; i < 3*maxQueued; i++ {
		ex.touched(req, decoded{http1: []http1Segment{{msg: &httpMessage{startLine: "GET / HTTP/1.1", complete: true}}}})
	}
	if n := len(conn().queue); n > maxQueued {
		t.Errorf("%d requests queued", n)
	}
}

// HTTP/1.x headers can end in a later call, including when the first
// call did not have enough bytes to recognize the protocol yet.
func TestExchangeSplitHeaders(t *testing.T) {
	const req = "GET /one HTTP/1.1\r\nHost: example.com\r\nX-Test: value\r\n\r\n"
	const resp = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Type: text/plain\r\n\r\nabc"
	want := "GET https://example.com/one HTTP/1.1 → 200, text/plain, 3 bytes, 2ms"
	for _, splitRequest := range []bool{true, false} {
		limit := len(resp)
		if splitRequest {
			limit = len(req)
		}
		for i := 1; i < limit; i++ {
			var evs []*tracer.Event
			if splitRequest {
				evs = []*tracer.Event{event(tracer.FuncSSLWrite, req[:i]), event(tracer.FuncSSLWrite, req[i:]), event(tracer.FuncSSLRead, resp)}
			} else {
				evs = []*tracer.Event{event(tracer.FuncSSLWrite, req), event(tracer.FuncSSLRead, resp[:i]), event(tracer.FuncSSLRead, resp[i:])}
			}
			lines := requestLines(t, Options{}, evs...)
			if got := lines[2]; !strings.Contains(got, want) || strings.Count(got, "GET ") != 1 {
				t.Fatalf("split request=%t at %d: got %q, want %q", splitRequest, i, got, want)
			}
			var buf bytes.Buffer
			j := NewJSON(&buf, Options{Filter: &HTTPFilter{Paths: []string{"/one"}}})
			for _, ev := range evs {
				if err := j.Print(ev); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Count(buf.String(), `"type":"request"`) != 1 || strings.Count(buf.String(), `"type":"response"`) != 1 ||
				!strings.Contains(buf.String(), "example.com") {
				t.Fatalf("split request=%t at %d: filtered output %s", splitRequest, i, buf.String())
			}
		}
	}
}

// A call containing an included and an excluded exchange must not carry
// the excluded one through another representation, such as raw bytes.
func TestFilterMixedExchanges(t *testing.T) {
	h1 := event(tracer.FuncSSLWrite, "GET /selected HTTP/1.1\r\nHost: x\r\n\r\nGET /unrelated HTTP/1.1\r\nHost: x\r\n\r\n")
	client := newHTTP2Writer(true)
	for i, path := range []string{"/unrelated", "/selected"} {
		client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(i*2 + 1), EndStream: true, EndHeaders: true, BlockFragment: client.block(":method", "GET", ":scheme", "https", ":authority", "x", ":path", path)})
	}
	h2 := events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<16)[0]
	req := func(id uint64, path string) []byte {
		fields := cat([]byte{0, 0, 0xd1, 0xd7}, literalField(":authority", "x"), literalField(":path", path))
		return streamFrameBytes(id, 0, h3Frame(1, fields), true)
	}
	h3 := quicEvent(tracer.FuncQUICSend, cat(req(0, "/unrelated"), req(4, "/selected")))
	for name, ev := range map[string]*tracer.Event{"h1": h1, "h2": h2, "h3": h3} {
		t.Run(name, func(t *testing.T) {
			opts := Options{Filter: &HTTPFilter{Paths: []string{"/selected"}}}
			dc := newDecoders(opts).decode(ev)
			if dc.filteredOut || len(dc.data) != 0 {
				t.Fatalf("filtered out=%t, raw length=%d", dc.filteredOut, len(dc.data))
			}
			for _, redact := range []bool{false, true} {
				opts.Redact = redact
				var out bytes.Buffer
				for _, p := range []Printer{NewText(&out, opts), NewJSON(&out, opts), NewBrief(&out, opts)} {
					out.Reset()
					if err := p.Print(ev); err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(out.String(), "/selected") || strings.Contains(out.String(), "unrelated") || strings.Contains(out.String(), "data_base64") {
						t.Errorf("%T redacted=%t: %s", p, redact, out.String())
					}
				}
			}
			var hex bytes.Buffer
			if err := NewText(&hex, Options{Hex: true, Filter: opts.Filter}).Print(ev); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(hex.String(), "raw bytes omitted") || strings.Contains(hex.String(), "00000000") {
				t.Errorf("hex output: %s", hex.String())
			}
		})
	}
}
