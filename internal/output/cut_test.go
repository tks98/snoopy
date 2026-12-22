package output

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

// captured cuts an event's data to its first n bytes, as --max-size does.
func captured(ev *tracer.Event, n int) *tracer.Event {
	ev.Data = ev.Data[:n]
	return ev
}

// A header block whose end wasn't captured still tells which request or
// response it is: the ones after it mustn't take its place.
func TestCutHeaders(t *testing.T) {
	long := strings.Repeat("x", 600)
	request := func(path string) *tracer.Event {
		return event(tracer.FuncSSLWrite, "GET "+path+" HTTP/1.1\r\nHost: api.example\r\n\r\n")
	}
	response := func(status string) *tracer.Event {
		return event(tracer.FuncSSLRead, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n")
	}
	bigRequest := "GET /first HTTP/1.1\r\nHost: api.example\r\nCookie: " + long + "\r\n\r\n"
	bigResponse := "HTTP/1.1 500 Oops\r\nSet-Cookie: " + long + "\r\nContent-Length: 0\r\n\r\n"
	for name, evs := range map[string]func() []*tracer.Event{
		"request": func() []*tracer.Event {
			return []*tracer.Event{captured(event(tracer.FuncSSLWrite, bigRequest), 256), response("500 Oops"), request("/second"), response("200 OK")}
		},
		"response": func() []*tracer.Event {
			return []*tracer.Event{request("/first"), captured(event(tracer.FuncSSLRead, bigResponse), 256), request("/second"), response("200 OK")}
		},
		"request in two calls": func() []*tracer.Event {
			return []*tracer.Event{event(tracer.FuncSSLWrite, bigRequest[:50]), captured(event(tracer.FuncSSLWrite, bigRequest[50:]), 100),
				response("500 Oops"), request("/second"), response("200 OK")}
		},
		"nothing of the second call": func() []*tracer.Event {
			return []*tracer.Event{event(tracer.FuncSSLWrite, bigRequest[:50]), captured(event(tracer.FuncSSLWrite, bigRequest[50:]), 0),
				response("500 Oops"), request("/second"), response("200 OK")}
		},
		"too long to follow": func() []*tracer.Event {
			huge := "GET /first HTTP/1.1\r\nHost: api.example\r\nCookie: " + strings.Repeat("x", maxHTTP1Head)
			return []*tracer.Event{event(tracer.FuncSSLWrite, huge), response("500 Oops"), request("/second"), response("200 OK")}
		},
		"too long, in two calls": func() []*tracer.Event {
			return []*tracer.Event{event(tracer.FuncSSLWrite, bigRequest[:100]), event(tracer.FuncSSLWrite, strings.Repeat("x", maxHTTP1Head)),
				response("500 Oops"), request("/second"), response("200 OK")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			entries := readHAR(t, harOf(t, Options{}, evs()...)).Log.Entries
			var got []string
			for _, e := range entries {
				got = append(got, e.Request.URL)
			}
			if want := []string{"https://api.example/first", "https://api.example/second"}; !slices.Equal(got, want) {
				t.Fatalf("requests %q, want %q", got, want)
			}
			if a, b := entries[0].Response.Status, entries[1].Response.Status; a != 500 || b != 200 {
				t.Errorf("statuses %d and %d, want 500 and 200", a, b)
			}

			status, err := ParseStatus("5xx")
			if err != nil {
				t.Fatal(err)
			}
			for _, filter := range []*HTTPFilter{{Paths: []string{"/first"}}, {Status: []StatusRange{status}}} {
				var b bytes.Buffer
				p := NewBrief(&b, Options{Filter: filter})
				for _, ev := range evs() {
					if err := p.Print(ev); err != nil {
						t.Fatal(err)
					}
				}
				if !strings.Contains(b.String(), "500 Oops") || strings.Contains(b.String(), "200 OK") {
					t.Errorf("filter %+v shows:\n%s", filter, &b)
				}
			}
		})
	}
}

// Masking covers a header block that was cut, and one split across calls,
// wherever the split is.
func TestCutHeadersRedacted(t *testing.T) {
	const secret = "q7Zk9Lm2"
	start := "GET /first HTTP/1.1\r\nHost: api.example\r\n"
	req := start + "Authorization: Bearer " + strings.Repeat(secret, 60) + "\r\nCookie: sid=" + strings.Repeat(secret, 10) + "\r\n\r\n"
	value := strings.Index(req, secret)
	for name, newPrinter := range map[string]func(*bytes.Buffer, Options) Printer{
		"text":  func(b *bytes.Buffer, o Options) Printer { return NewText(b, o) },
		"json":  func(b *bytes.Buffer, o Options) Printer { return NewJSON(b, o) },
		"brief": func(b *bytes.Buffer, o Options) Printer { return NewBrief(b, o) },
	} {
		for _, filter := range []*HTTPFilter{nil, {Paths: []string{"/first"}}} {
			// The last splits are inside the value, but recognizably so.
			for split := len(start); split <= value+20; split++ {
				for _, cut := range []bool{false, true} {
					rest := event(tracer.FuncSSLWrite, req[split:])
					if cut {
						captured(rest, 100)
					}
					var b bytes.Buffer
					p := newPrinter(&b, Options{Redact: true, Filter: filter})
					for _, ev := range []*tracer.Event{event(tracer.FuncSSLWrite, req[:split]), rest} {
						if err := p.Print(ev); err != nil {
							t.Fatal(err)
						}
					}
					if strings.Contains(b.String(), secret) {
						t.Fatalf("%s, split at %d, cut %v, filter %v: not masked:\n%s", name, split, cut, filter != nil, &b)
					}
				}
			}
		}
	}
}

// A TLS connection through an HTTPS proxy runs inside another one, over the
// same socket: its calls come right after the outer one's, which carry its
// records. It's one stream of its own, not a new one with each call.
func TestPcapTLSInTLS(t *testing.T) {
	const outer, inner = 0xa, 0xb
	record := func(n int) string { return "\x17\x03\x03\x00" + string(rune(n)) + strings.Repeat("\xee", n) }
	type call struct {
		conn uint64
		fn   tracer.Function
		data string
	}
	connect := []call{
		{outer, tracer.FuncSSLWrite, "CONNECT example.com:443 HTTP/1.1\r\n\r\n"},
		{outer, tracer.FuncSSLRead, "HTTP/1.1 200 OK\r\n\r\n"},
		{outer, tracer.FuncSSLWrite, "\x16\x03\x01\x00\x20" + strings.Repeat("\xee", 32)},
	}
	var exchanges []call
	for range 20 {
		exchanges = append(exchanges,
			call{outer, tracer.FuncSSLWrite, record(40)}, call{inner, tracer.FuncSSLWrite, "ask."},
			// A record's header and the rest, in two reads.
			call{outer, tracer.FuncSSLRead, record(40)[:5]}, call{outer, tracer.FuncSSLRead, record(40)[5:]},
			call{inner, tracer.FuncSSLRead, "answer."})
	}
	for name, tc := range map[string]struct {
		calls []call
		syns  int
	}{
		"from the start":  {slices.Concat(connect, exchanges), 2},
		"from the middle": {exchanges, 2},
		// The outer connection's first call isn't seen to carry TLS.
		"from the middle of a record": {exchanges[3:], 2},
	} {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			p, err := NewPcap(&b)
			if err != nil {
				t.Fatal(err)
			}
			var want string
			for i, c := range tc.calls {
				ev := event(c.fn, c.data)
				ev.ConnID, ev.Time = c.conn, ev.Time.Add(time.Duration(i)*time.Millisecond)
				if err := p.Print(ev); err != nil {
					t.Fatal(err)
				}
				if c.conn == inner {
					want += c.data
				}
			}
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
			var syns int
			var last string // what the last stream carries
			for _, pkt := range readPcap(t, b.Bytes()) {
				if pkt.flags == tcpSYN {
					syns++
					last = ""
				}
				last += string(pkt.payload)
			}
			if syns != tc.syns || last != want {
				t.Errorf("%d handshakes, want %d; the last stream carries %q, want %q", syns, tc.syns, last, want)
			}
		})
	}
}

func TestSudoUser(t *testing.T) {
	for _, tc := range []struct {
		uid, gid string
		ok       bool
	}{{"1000", "1001", true}, {"", "", false}, {"0", "0", false}, {"1000", "", false}, {"-1", "5", false}, {"x", "5", false}} {
		env := map[string]string{"SUDO_UID": tc.uid, "SUDO_GID": tc.gid}
		uid, gid, ok := sudoUser(func(k string) string { return env[k] })
		if ok != tc.ok || ok && (uid != 1000 || gid != 1001) {
			t.Errorf("%q, %q: %d, %d, %v", tc.uid, tc.gid, uid, gid, ok)
		}
	}
}
