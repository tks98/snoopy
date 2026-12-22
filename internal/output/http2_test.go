package output

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

// http2Writer builds one direction of an HTTP/2 connection.
type http2Writer struct {
	buf bytes.Buffer
	fr  *http2.Framer
	hb  bytes.Buffer
	enc *hpack.Encoder
}

func newHTTP2Writer(client bool) *http2Writer {
	w := &http2Writer{}
	if client {
		w.buf.WriteString(http2.ClientPreface)
	}
	w.fr = http2.NewFramer(&w.buf, nil)
	w.enc = hpack.NewEncoder(&w.hb)
	w.fr.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 16384})
	return w
}

func (w *http2Writer) block(fields ...string) []byte {
	w.hb.Reset()
	for i := 0; i < len(fields); i += 2 {
		w.enc.WriteField(hpack.HeaderField{Name: fields[i], Value: fields[i+1]})
	}
	return append([]byte(nil), w.hb.Bytes()...)
}

// afterFirstFrame returns b without its first frame: a server's side of a
// connection seen from after its SETTINGS, as one that started before
// snoopy would be.
func afterFirstFrame(b []byte) []byte {
	return b[9+int(b[0])<<16|int(b[1])<<8|int(b[2]):]
}

// events splits b into calls of the given sizes (the last size repeats).
func events(fn tracer.Function, b []byte, sizes ...int) []*tracer.Event {
	var out []*tracer.Event
	for i := 0; len(b) > 0; i++ {
		n := min(sizes[min(i, len(sizes)-1)], len(b))
		out = append(out, &tracer.Event{PID: 7, ConnID: 0x1000, Function: fn, Size: uint32(n), Data: b[:n]})
		b = b[n:]
	}
	return out
}

func headersOf(t *testing.T, c *http2Conns, evs []*tracer.Event) [][]string {
	t.Helper()
	var out [][]string
	for _, ev := range evs {
		frames, ok, note := c.process(ev)
		if !ok {
			t.Fatalf("not decoded: %s", note)
		}
		for _, f := range frames {
			if f.Headers != nil {
				var h []string
				for _, hf := range f.Headers {
					h = append(h, hf.Name+": "+hf.Value)
				}
				out = append(out, h)
			}
		}
	}
	return out
}

func TestHTTP2Headers(t *testing.T) {
	client := newHTTP2Writer(true)
	// The second request reuses the dynamic table entries of the first, and
	// its header block is split over a HEADERS and a CONTINUATION frame.
	req := []string{":method", "GET", ":path", "/a", ":authority", "example.com", "x-snoopy", "one"}
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: client.block(req...), EndStream: true, EndHeaders: true})
	req2 := client.block(":method", "GET", ":path", "/b", ":authority", "example.com", "x-snoopy", "one")
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: req2[:3], EndStream: true})
	client.fr.WriteContinuation(3, true, req2[3:])

	server := newHTTP2Writer(false)
	// Padding and priority fields around the header block.
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: server.block(":status", "200", "content-type", "text/plain"),
		EndHeaders: true, PadLength: 5, Priority: http2.PriorityParam{Weight: 15}})
	server.fr.WriteData(1, true, bytes.Repeat([]byte("hello "), 3000)) // spans several calls
	server.fr.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: server.block(":method", "GET", ":path", "/pushed"), EndHeaders: true})
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: server.block(":status", "404", "content-type", "text/plain"), EndHeaders: true, EndStream: true})

	// Clients write the 24-byte connection preface in one call; after it,
	// frames may be split anywhere.
	for _, sizes := range [][]int{{1 << 20}, {24, 1}, {30, 7, 13, 1000}, {50}} {
		c := newHTTP2Conns(newBodyPool(), nil)
		got := headersOf(t, c, events(tracer.FuncSSLWrite, client.buf.Bytes(), sizes...))
		want := [][]string{
			{":method: GET", ":path: /a", ":authority: example.com", "x-snoopy: one"},
			{":method: GET", ":path: /b", ":authority: example.com", "x-snoopy: one"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("sizes %v, requests: got %q, want %q", sizes, got, want)
		}
		got = headersOf(t, c, events(tracer.FuncSSLRead, server.buf.Bytes(), sizes...))
		want = [][]string{
			{":status: 200", "content-type: text/plain"},
			{":method: GET", ":path: /pushed"},
			{":status: 404", "content-type: text/plain"},
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("sizes %v, responses: got %q, want %q", sizes, got, want)
		}
	}
}

// Bytes missing inside a DATA payload (a capture cut short by --max-size)
// don't stop decoding; anywhere else they do.
func TestHTTP2MissingBytes(t *testing.T) {
	server := newHTTP2Writer(false)
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: server.block(":status", "200"), EndHeaders: true})
	server.fr.WriteData(1, true, bytes.Repeat([]byte("x"), 20000))
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: server.block(":status", "204"), EndHeaders: true, EndStream: true})
	b := server.buf.Bytes()

	c := newHTTP2Conns(newBodyPool(), nil)
	c.start(http2Key{7, 0x1000}, false) // as if the client's preface was seen
	// One call returns everything, but only the first 100 bytes are captured.
	ev := &tracer.Event{PID: 7, ConnID: 0x1000, Function: tracer.FuncSSLRead, Size: uint32(len(b)), Data: b[:100]}
	if _, ok, note := c.process(ev); ok || !strings.Contains(note, "weren't captured") {
		t.Errorf("hole across frames: ok %v, note %q", ok, note)
	}

	c = newHTTP2Conns(newBodyPool(), nil)
	c.start(http2Key{7, 0x1000}, false)
	dataEnd := len(b) - 9 - 1 // the last HEADERS frame: 9-byte header, 1-byte block
	evs := []*tracer.Event{
		{PID: 7, ConnID: 0x1000, Function: tracer.FuncSSLRead, Size: uint32(dataEnd), Data: b[:100]},
		{PID: 7, ConnID: 0x1000, Function: tracer.FuncSSLRead, Size: uint32(len(b) - dataEnd), Data: b[dataEnd:]},
	}
	if got := headersOf(t, c, evs); !reflect.DeepEqual(got, [][]string{{":status: 200"}, {":status: 204"}}) {
		t.Errorf("hole within DATA: got %q", got)
	}
}

// A connection that started before snoopy is followed from the first call
// that starts with a frame, without its headers.
func TestHTTP2StartedBeforeSnoopy(t *testing.T) {
	server := newHTTP2Writer(false)
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: server.block(":status", "200"), EndHeaders: true})
	server.fr.WriteData(1, false, []byte("<html>"))
	server.fr.WriteData(1, true, []byte("</html>"))
	stream := server.buf.Bytes()

	c := newHTTP2Conns(newBodyPool(), nil)
	var got []string
	var notes int
	// The first call starts in the middle of the SETTINGS frame, and is
	// skipped; the next starts with the HEADERS frame.
	for _, ev := range append(events(tracer.FuncSSLRead, stream[3:15], 1<<20), events(tracer.FuncSSLRead, stream[15:], 25)...) {
		frames, ok, note := c.process(ev)
		if note != "" {
			notes++
		}
		if !ok {
			got = append(got, "skipped")
			continue
		}
		for _, f := range frames {
			desc := f.Type
			if f.HeadersLost {
				desc += " (lost)"
			}
			if len(f.Data) > 0 {
				desc += " " + string(f.Data)
			}
			got = append(got, desc)
		}
	}
	want := []string{"skipped", "HEADERS (lost)", "DATA <html>", "DATA </html>"}
	if !reflect.DeepEqual(got, want) || notes != 1 {
		t.Errorf("got %q and %d notes, want %q and 1", got, notes, want)
	}

	// Data that doesn't start with a frame isn't taken for HTTP/2.
	c = newHTTP2Conns(newBodyPool(), nil)
	if _, ok, _ := c.process(events(tracer.FuncSSLRead, []byte("hello, world"), 1<<20)[0]); ok {
		t.Error("text taken for HTTP/2")
	}
}

func TestTextHTTP2(t *testing.T) {
	client := newHTTP2Writer(true)
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: client.block(":method", "GET", ":path", "/index.html"), EndStream: true, EndHeaders: true})
	client.fr.WriteWindowUpdate(0, 1<<20)
	for _, verbose := range []bool{false, true} {
		var out bytes.Buffer
		p := NewText(&out, Options{Verbose: verbose})
		for _, ev := range events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<20) {
			if err := p.Print(ev); err != nil {
				t.Fatal(err)
			}
		}
		for _, want := range []string{"HTTP/2 HEADERS stream=1", "[END_STREAM,END_HEADERS]", ":path: /index.html"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("verbose %v: output lacks %q:\n%s", verbose, want, out.String())
			}
		}
		// The frames that only keep the connection going are left out.
		for _, s := range []string{"HTTP/2 connection preface", "HTTP/2 SETTINGS stream=0", "HTTP/2 WINDOW_UPDATE stream=0"} {
			if strings.Contains(out.String(), s) != verbose {
				t.Errorf("verbose %v: %q shown: %v\n%s", verbose, s, !verbose, out.String())
			}
		}
	}

	// A call with only those is left out, and counted.
	var out bytes.Buffer
	p := NewText(&out, Options{})
	server := newHTTP2Writer(false)
	server.fr.WriteWindowUpdate(0, 1<<20)
	client = newHTTP2Writer(true)
	for _, ev := range []*tracer.Event{events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<20)[0], events(tracer.FuncSSLRead, server.buf.Bytes(), 1<<20)[0]} {
		if err := p.Print(ev); err != nil {
			t.Fatal(err)
		}
	}
	if out.Len() != 0 || p.Hidden() != 2 {
		t.Errorf("%d hidden; printed:\n%s", p.Hidden(), out.String())
	}

	// A connection that started before snoopy gets one note.
	out.Reset()
	server = newHTTP2Writer(false)
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 3, BlockFragment: server.block(":status", "200"), EndHeaders: true})
	server.fr.WriteData(3, true, []byte("hello"))
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 5, BlockFragment: server.block(":status", "404"), EndHeaders: true, EndStream: true})
	p = NewText(&out, Options{})
	for _, ev := range events(tracer.FuncSSLRead, afterFirstFrame(server.buf.Bytes()), 40) {
		ev.ConnID = 0x2000
		if err := p.Print(ev); err != nil {
			t.Fatal(err)
		}
	}
	text := out.String()
	if strings.Count(text, "started before snoopy") != 1 || strings.Count(text, "(headers not decoded)") != 2 || !strings.Contains(text, "hello") {
		t.Errorf("late connection:\n%s", text)
	}
}

// TLS records captured where they're encrypted and decrypted have a
// different encryption context, the event's ConnID, for each direction.
// Their socket ties the directions together.
func TestHTTP2RecordsShareTheirSocket(t *testing.T) {
	client := newHTTP2Writer(true)
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: client.block(":method", "GET", ":path", "/"), EndStream: true, EndHeaders: true})
	server := newHTTP2Writer(false)
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: server.block(":status", "200"), EndHeaders: true})

	for _, tc := range []struct {
		name     string
		fd       int32
		decoded  bool
		lostNote bool
	}{
		{"socket known", 5, true, false},
		{"socket unknown", -1, false, true}, // each direction on its own: the response's looks like a late connection
	} {
		c := newHTTP2Conns(newBodyPool(), nil)
		write := events(tracer.FuncRecordSend, client.buf.Bytes(), 1<<20)[0]
		read := events(tracer.FuncRecordRecv, afterFirstFrame(server.buf.Bytes()), 1<<20)[0]
		write.ConnID, read.ConnID = 0xaaaa, 0xbbbb
		write.FD, read.FD = tc.fd, tc.fd
		if _, ok, _ := c.process(write); !ok {
			t.Fatalf("%s: request not decoded", tc.name)
		}
		frames, ok, note := c.process(read)
		var headers []hpack.HeaderField
		for _, f := range frames {
			if f.Type == "HEADERS" {
				headers = f.Headers
			}
		}
		if got := ok && len(headers) == 1 && headers[0].Value == "200"; got != tc.decoded {
			t.Errorf("%s: response headers decoded: %v (%v)", tc.name, got, headers)
		}
		if got := strings.Contains(note, "started before snoopy"); got != tc.lostNote {
			t.Errorf("%s: note %q", tc.name, note)
		}
	}
}

// A server sends its SETTINGS before reading the client's preface, so its
// side is often seen first; that's the connection starting, not one that
// started before snoopy.
func TestHTTP2ServerSettingsFirst(t *testing.T) {
	c := newHTTP2Conns(newBodyPool(), nil)
	server := newHTTP2Writer(false) // its SETTINGS
	client := newHTTP2Writer(true)
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: client.block(":method", "GET", ":path", "/"), EndStream: true, EndHeaders: true})
	for _, ev := range []*tracer.Event{events(tracer.FuncSSLWrite, server.buf.Bytes(), 1<<20)[0], events(tracer.FuncSSLRead, client.buf.Bytes(), 1<<20)[0]} {
		_, ok, note := c.process(ev)
		if !ok || note != "" {
			t.Errorf("%v: ok %v, note %q", ev.Function, ok, note)
		}
	}
}

// The payload and the length byte of padding can each fall in their own
// call. A promise uses the parent's stream, including its CONTINUATION,
// but must not steal the parent's response.
func TestHTTP2ExtensionPushAndPadding(t *testing.T) {
	client, server := newHTTP2Writer(true), newHTTP2Writer(false)
	client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true,
		BlockFragment: client.block(":method", "GET", ":scheme", "https", ":authority", "example.com", ":path", "/parent")})
	server.fr.WriteRawFrame(0xc, 0, 0, []byte("\x00\x13https://example.com"))
	promise := server.block(":method", "GET", ":scheme", "https", ":authority", "example.com", ":path", "/pushed", "x-reused", "shared")
	server.fr.WritePushPromise(http2.PushPromiseParam{StreamID: 1, PromiseID: 2, BlockFragment: promise[:3]})
	server.fr.WriteContinuation(1, true, promise[3:])
	server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: server.block(":status", "200", "x-reused", "shared")})
	server.fr.WriteDataPadded(1, true, []byte("abc"), []byte{0, 0})
	if !http2Aligned(server.buf.Bytes()) {
		t.Fatal("SETTINGS followed by ORIGIN not recognized")
	}
	if http2Aligned(afterFirstFrame(server.buf.Bytes())) {
		t.Fatal("extension alone used to identify HTTP/2")
	}
	for _, step := range []int{1, 10, 1 << 16} {
		evs := append(events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<16), events(tracer.FuncSSLRead, server.buf.Bytes(), step)...)
		var buf bytes.Buffer
		h := NewHAR(&buf, "test", Options{})
		d := newDecoders(Options{Filter: &HTTPFilter{Paths: []string{"/parent"}}})
		var data []byte
		for _, ev := range evs {
			if err := h.Print(ev); err != nil {
				t.Fatal(err)
			}
			dc := d.decode(ev)
			for _, f := range dc.http2 {
				if f.push {
					t.Fatal("push promise matched the parent filter")
				}
				data = append(data, f.Data...)
			}
		}
		if err := h.Close(); err != nil {
			t.Fatal(err)
		}
		entries := readHAR(t, buf.Bytes()).Log.Entries
		if len(entries) != 1 || entries[0].Response.Status != 200 || entries[0].Response.Content.Text != "abc" || entries[0].Response.BodySize != 3 || string(data) != "abc" {
			t.Fatalf("step %d: entries=%+v filtered data=%q", step, entries, data)
		}
	}
}

func TestHTTP2ResetTime(t *testing.T) {
	for _, headers := range []bool{false, true} {
		client, server := newHTTP2Writer(true), newHTTP2Writer(false)
		client.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndStream: true, EndHeaders: true,
			BlockFragment: client.block(":method", "GET", ":scheme", "https", ":authority", "example.com", ":path", "/reset")})
		if headers {
			server.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: server.block(":status", "200")})
		}
		before := server.buf.Len()
		server.fr.WriteRSTStream(1, http2.ErrCodeCancel)
		evs := append(events(tracer.FuncSSLWrite, client.buf.Bytes(), 1<<16), events(tracer.FuncSSLRead, server.buf.Bytes(), before)...)
		after := requestLines(t, Options{}, evs...)
		if got := after[len(after)-1]; !strings.Contains(got, "reset") || !strings.HasSuffix(got, ", 2ms\n") {
			t.Errorf("response headers=%t, got %q", headers, got)
		}
	}
}
