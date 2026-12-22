package output

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

func TestHARPrivateReplacement(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "existing.har")
	if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	h := NewHAR(nil, "test", Options{Redact: true})
	for i := range 2 {
		if err := h.WriteFile(path); err != nil {
			t.Fatal(err)
		}
		if got := len(readHAR(t, mustRead(t, path)).Log.Entries); got != i {
			t.Fatalf("got %d entries, want %d", got, i)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("expected private file: %v, %v", info, err)
		}
		if err := h.Print(event(tracer.FuncSSLWrite, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if err := h.WriteFile(path + ".link"); err == nil {
		t.Fatal("accepted a symlink")
	}
	if err := NewHAR(nil, "test", Options{}).WriteFile(dir); err == nil {
		t.Fatal("accepted directory")
	}
	if err := h.WriteFile(dir); err == nil {
		t.Fatal("expected failure replacing directory")
	}
	if err := h.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	if got := len(readHAR(t, mustRead(t, path)).Log.Entries); got != 2 {
		t.Fatalf("retry kept %d entries", got)
	}
}

func TestHARMatchingEntries(t *testing.T) {
	for _, filter := range []*HTTPFilter{{Methods: []string{"POST"}}, {Status: []StatusRange{{500, 599}}}} {
		var b bytes.Buffer
		h := NewHAR(&b, "test", Options{Filter: filter})
		h.maxKept = 1
		for _, ev := range []*tracer.Event{
			event(tracer.FuncSSLWrite, "GET /ignore HTTP/1.1\r\nHost: x\r\n\r\n"),
			event(tracer.FuncSSLRead, "HTTP/1.1 204 No Content\r\n\r\n"),
			event(tracer.FuncSSLWrite, "POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc"),
			event(tracer.FuncSSLRead, "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n"),
			event(tracer.FuncSSLWrite, "POST /later HTTP/1.1\r\nHost: x\r\n\r\n"),
			event(tracer.FuncSSLRead, "HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n"),
		} {
			if err := h.Print(ev); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		entries := readHAR(t, b.Bytes()).Log.Entries
		if len(entries) != 1 || entries[0].Request.URL != "https://x/first" || entries[0].Request.PostData == nil || entries[0].Request.PostData.Text != "abc" || h.omitted != 1 || !strings.Contains(b.String(), "omitted") {
			t.Errorf("wrong retention for %+v: %s", filter, &b)
		}
	}
}

func TestHARSnapshotWhilePrinting(t *testing.T) {
	h := NewHAR(nil, "test", Options{})
	h.Print(event(tracer.FuncSSLWrite, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	h.Print(event(tracer.FuncSSLRead, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: first\n\n"))
	snap := h.snapshot()
	h.Print(event(tracer.FuncSSLRead, "data: second\n\n"))
	var b bytes.Buffer
	if err := snap.encode(&b); err != nil {
		t.Fatal(err)
	}
	if events := harWSEntries(t, b.Bytes())[0].Events; len(events) != 1 || events[0].Data != "first" || strings.Contains(b.String(), "second") {
		t.Fatal("snapshot changed after Print")
	}
}

func TestHARRequestEscaping(t *testing.T) {
	for _, target := range []string{"/a%2Fb?q=foo%20bar", "/a%20b?", "/a%2520b", "/one%2ftwo"} {
		b := harOf(t, Options{}, event(tracer.FuncSSLWrite, "GET "+target+" HTTP/1.1\r\nHost: x\r\n\r\n"))
		if got := readHAR(t, b).Log.Entries[0].Request.URL; got != "https://x"+target {
			t.Errorf("%q became %q", target, got)
		}
	}
}

func TestRedactAllEventSourceFields(t *testing.T) {
	body := "event: Bearer TYPEMARKER\nid: Bearer IDMARKER\ndata: Bearer DATAMARKER\n\n"
	req := event(tracer.FuncSSLWrite, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	resp := event(tracer.FuncSSLRead, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"+body)
	opts := Options{Redact: true}
	b := harOf(t, opts, req, resp)
	if events := harWSEntries(t, b)[0].Events; len(events) != 1 || bytes.Contains(b, []byte("MARKER")) {
		t.Error("unmasked or missing event in HAR")
	}
	var out bytes.Buffer
	j := NewJSON(&out, opts)
	j.Print(req)
	j.Print(resp)
	if !strings.Contains(out.String(), "sse_events") || strings.Contains(out.String(), "MARKER") {
		t.Error("unmasked or missing event in JSON")
	}
}

func TestPcapEndpointReuse(t *testing.T) {
	var b bytes.Buffer
	p, err := NewPcap(&b)
	if err != nil {
		t.Fatal(err)
	}
	a := event(tracer.FuncSSLWrite, "a")
	c := event(tracer.FuncSSLWrite, "c")
	c.ConnID++
	c.Time = a.Time.Add(time.Minute)
	for _, ev := range []*tracer.Event{a, c} {
		if err := p.Print(ev); err != nil {
			t.Fatal(err)
		}
		peer := *ev
		peer.Local, peer.Remote = ev.Remote, ev.Local
		peer.PID++
		if err := p.Print(&peer); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	var bodies string
	var fins, syns int
	for _, pkt := range readPcap(t, b.Bytes()) {
		if pkt.flags == tcpSYN {
			syns++
		}
		if pkt.flags&tcpFIN != 0 {
			fins++
		}
		bodies += string(pkt.payload)
	}
	if bodies != "ac" || syns != 2 || fins != 2 || p.EndpointReuses() != 1 {
		t.Errorf("payload %q, %d handshakes, %d closes", bodies, syns, fins)
	}
}
