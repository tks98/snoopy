package output

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

// http1Conns follows the HTTP/1.x messages on connections, to undo their
// bodies' Content-Encoding: a body is framed by Content-Length or the
// chunked transfer coding, or runs to the end of the connection, and comes
// spread over many calls.
type http1Conns struct {
	conns map[http2Key]*http1Conn
	clock uint64
	pool  *bodyPool
}

type http1Conn struct {
	dirs     [2]http1Dir // by tracer.Direction
	headSent bool        // the last request was HEAD, so its response has no body
	ws       *wsConn     // once it switched to WebSocket
	// Events come in the order their calls returned, and a write can
	// return after the peer has read what it sent, so the two directions'
	// calls around a switch to WebSocket can come out of order. wsAsk is
	// set from a request asking for the switch until its response, with
	// the request's direction and the extensions it offered (see wsEarly);
	// wsLate from a 101 whose request wasn't seen, until wsAskDir's next
	// call, which may be that request.
	wsAsk     bool
	wsAskDir  tracer.Direction
	wsAskExt  []string
	wsLate    bool
	wsGuessed bool // ws was started by wsEarly, before the 101
	lastUsed  uint64
}

// What the next bytes of a direction are.
const (
	h1Start   = iota // a message's start line (or not HTTP/1: not followed)
	h1Head           // more of a header block
	h1Length         // body bytes, left of them to come
	h1Chunked        // a chunked body
	h1ToClose        // body bytes until the connection closes
	h1Gone           // not HTTP/1 anymore (switched protocols, a tunnel)
	h1WS             // switched to WebSocket (see websocket.go)
)

// Where a chunked body is.
const (
	chunkSize    = iota // in a chunk-size line
	chunkData           // in a chunk's data, left of it to come
	chunkDataEnd        // in the CRLF after a chunk's data
	chunkTrailer        // in the trailer section, after the last chunk
)

type http1Dir struct {
	state   int
	head    []byte    // a header block so far
	started time.Time // the call in which this header block began
	left    int64     // body or chunk bytes still to come
	chunk   int
	line    []byte // a chunk-size or trailer line so far
	body    *bodyDecoder
	info    bodyInfo   // of the body being read
	sse     *sseStream // for a text/event-stream body
}

// http1Segment is a part of an event's data: a start line and headers, or
// bytes of a body as sent (chunked framing included) with what they decoded
// to.
type http1Segment struct {
	msg *httpMessage
	// A continuation is shown as raw bytes, but pairing and filtering
	// need the whole header block, once, when it is complete.
	assembled *httpMessage
	// cut is set if msg's header block is all there will be of it: the rest
	// wasn't captured, or is too long to follow.
	cut     bool
	started time.Time
	raw     []byte
	// begun is the start of a header block that goes on in later calls, as
	// sent, for masking what follows it.
	begun  []byte
	inBody bool // raw is (part of) a message body
	// payload is the body's bytes among raw: raw without chunked framing.
	payload []byte
	body    bodyPart
	// ends is set on the segment that completes a message: its headers if
	// it has no body, else its body's last bytes. A body that ends when the
	// connection closes never gets one.
	ends bool
	// For body bytes: the body's content type, if known, and how many of
	// its bytes came before these (chunked framing included).
	contentType string
	offset      int64
	// For a text/event-stream body: isSSE, and the events these bytes
	// completed.
	isSSE bool
	sse   []sseEvent
	// ws is set on the segments of a connection that switched to WebSocket.
	ws *wsPart
	// lateRequest is set on a request that came after its 101 response,
	// whose call returned first (see http1Conn.wsLate).
	lateRequest bool
}

func (s http1Segment) message() *httpMessage {
	if s.msg != nil && (s.msg.complete || s.cut) {
		return s.msg
	}
	return s.assembled
}

const (
	maxHTTP1Conns = 4096
	maxHTTP1Head  = 64 << 10
	maxChunkLine  = 4 << 10
)

func newHTTP1Conns(pool *bodyPool) *http1Conns {
	return &http1Conns{conns: map[http2Key]*http1Conn{}, pool: pool}
}

// process splits an event's data into segments, decoding encoded bodies.
// It returns nil for connections it doesn't follow, whose data starts with
// neither a message nor more of one.
func (c *http1Conns) process(ev *tracer.Event) []http1Segment {
	key := http2Key{ev.PID, connOf(ev)}
	conn := c.conns[key]
	if conn == nil {
		if !startsHTTP1(ev.Data) && !startLinePrefix(ev.Data) {
			return nil
		}
		if len(c.conns) >= maxHTTP1Conns {
			c.evict()
		}
		conn = &http1Conn{}
		c.conns[key] = conn
	}
	c.clock++
	conn.lastUsed = c.clock
	d := &conn.dirs[ev.Function.Direction()]
	segs := conn.add(d, ev.Data, ev.Time, c.pool)
	if missing := int(ev.Size) - len(ev.Data); missing > 0 {
		if d.state == h1WS {
			segs = conn.ws.lose(ev.Function.Direction(), segs, missing, missingWhy(ev))
			return segs
		}
		if d.state == h1Head {
			segs = d.cutHead(segs)
		}
		if dec := d.lose(missing, missingWhy(ev)); dec != nil {
			if p := decodeBody(dec, nil, false); p.Err != "" {
				segs = append(segs, http1Segment{body: p})
			}
		}
	}
	return segs
}

func (c *http1Conns) evict() {
	var oldest http2Key
	var oldestUse uint64 = 1<<64 - 1
	for k, conn := range c.conns {
		if conn.lastUsed < oldestUse {
			oldest, oldestUse = k, conn.lastUsed
		}
	}
	for i := range c.conns[oldest].dirs {
		c.conns[oldest].dirs[i].endBody(errors.New("connection no longer followed"))
	}
	delete(c.conns, oldest)
}

func startsHTTP1(b []byte) bool {
	return http1Request.Match(b) || http1Response.Match(b)
}

var http1StartPrefix = regexp.MustCompile(`^(H(T(T(P(/(1(\.([01]( \d{0,3})?)?)?)?)?)?)?)?|[A-Z]{1,10}( \S*( H?T?T?P?/?1?\.?[01]?)?)?)$`)

// startLinePrefix reports whether b, a call's data, could be the first part
// of a start line that the next call completes.
func startLinePrefix(b []byte) bool {
	return len(b) > 0 && len(b) <= maxHTTP1Head && http1StartPrefix.Match(bytes.TrimSuffix(b, []byte("\r")))
}

func (conn *http1Conn) add(d *http1Dir, data []byte, at time.Time, pool *bodyPool) []http1Segment {
	var segs []http1Segment
	for len(data) > 0 {
		switch d.state {
		case h1Start:
			d.started = at
			if !startsHTTP1(data) && conn.wsEarly(d) {
				continue
			}
			if !startsHTTP1(data) {
				if startLinePrefix(data) { // the start line continues in the next call
					d.head, d.state = append(d.head[:0], data...), h1Head
				}
				// Otherwise lost track of the messages; wait for the next one.
				return append(segs, http1Segment{raw: data})
			}
			end := headEnd(data)
			if end < 0 {
				m, _ := parseHTTP1(data)
				if len(data) > maxHTTP1Head {
					return append(segs, http1Segment{msg: &m, cut: true})
				}
				d.head = append(d.head[:0], data...)
				d.state = h1Head
				return append(segs, http1Segment{msg: &m, begun: data})
			}
			m, _ := parseHTTP1(data[:end])
			conn.startBody(d, m, pool)
			segs = append(segs, http1Segment{msg: &m, ends: d.headersOnly()})
			data = data[end:]
		case h1Head:
			old := len(d.head)
			d.head = append(d.head, data...)
			end := headEnd(d.head)
			if end < 0 {
				segs = append(segs, http1Segment{raw: data})
				if len(d.head) > maxHTTP1Head {
					segs = d.cutHead(segs)
					d.head, d.state = nil, h1Start
				}
				return segs
			}
			m, ok := parseHTTP1(d.head[:end])
			d.head = nil
			if !ok { // a start line's beginning, it seemed
				d.state = h1Start
				return append(segs, http1Segment{raw: data[:end-old]})
			}
			conn.startBody(d, m, pool)
			segs = append(segs, http1Segment{raw: data[:end-old], assembled: &m, started: d.started, ends: d.headersOnly()})
			data = data[end-old:]
		case h1Length:
			n := min(int64(len(data)), d.left)
			d.left -= n
			seg := d.bodySegment(data[:n], data[:n], decodeBody(d.body, data[:n], d.left == 0), d.left == 0)
			seg.ends = d.left == 0
			segs = append(segs, seg)
			if d.left == 0 {
				d.body, d.state = nil, h1Start
			}
			data = data[n:]
		case h1Chunked:
			n, body, done, ok := d.chunked(data)
			seg := d.bodySegment(data[:n], body, decodeBody(d.body, body, done && ok), done && ok)
			if !ok {
				// Lost track of the framing; wait for the next message.
				d.endBody(errors.New("bad chunked framing"))
				if seg.body.Encoding != "" {
					seg.body.Err = "bad chunked framing"
				}
				done = true
			}
			seg.ends = done && ok
			segs = append(segs, seg)
			if done {
				d.body, d.state = nil, h1Start
			}
			data = data[n:]
		case h1ToClose:
			return append(segs, d.bodySegment(data, data, decodeBody(d.body, data, false), false))
		case h1WS:
			dir := conn.dirOf(d)
			if conn.wsLate && dir == conn.wsAskDir {
				conn.wsLate = false
				if end := headEnd(data); end >= 0 && http1Request.Match(data) && conn.ws.atFrame(dir) {
					m, _ := parseHTTP1(data[:end])
					segs = append(segs, http1Segment{msg: &m, ends: true, lateRequest: true})
					data = data[end:]
					continue
				}
			}
			if conn.ws.atFrame(dir) && startsHTTP1(data) { // a new connection with the same handle
				conn.dirs, conn.ws, conn.headSent = [2]http1Dir{}, nil, false
				continue
			}
			return append(segs, conn.ws.segments(dir, data)...)
		default: // h1Gone
			return append(segs, http1Segment{raw: data})
		}
	}
	return segs
}

// cutHead makes do with what there is of a header block whose rest won't
// come, on the last of segs, which ends with it: its start line still tells
// which request or response it is, for pairing and filtering.
func (d *http1Dir) cutHead(segs []http1Segment) []http1Segment {
	if len(segs) == 0 { // nothing of this call was captured
		segs = append(segs, http1Segment{})
	}
	last := &segs[len(segs)-1]
	if last.msg != nil { // it began in this call
		last.cut = true
	} else if m, ok := parseHTTP1(d.head); ok {
		last.assembled, last.started = &m, d.started
	}
	return segs
}

// headersOnly reports whether the message whose headers were just read
// ends with them: it has no body, or the connection stops being HTTP/1.x.
func (d *http1Dir) headersOnly() bool {
	return d.state == h1Start || d.state == h1Gone || d.state == h1WS
}

func (conn *http1Conn) dirOf(d *http1Dir) tracer.Direction {
	if d == &conn.dirs[tracer.Write] {
		return tracer.Write
	}
	return tracer.Read
}

// bodySegment returns the segment for bytes of the body being read; last
// is set if they end it.
func (d *http1Dir) bodySegment(raw, payload []byte, part bodyPart, last bool) http1Segment {
	seg := http1Segment{raw: raw, payload: payload, inBody: true, body: part, contentType: d.info.contentType, offset: d.info.seen}
	d.info.seen += int64(len(raw))
	seg.sse, seg.isSSE = d.sse.feed(payload, part, last)
	return seg
}

// headEnd returns where the header block at the start of b ends, after its
// blank line, or -1.
func headEnd(b []byte) int {
	if i := bytes.Index(b, []byte("\r\n\r\n")); i >= 0 {
		return i + 4
	}
	if i := bytes.Index(b, []byte("\n\n")); i >= 0 {
		return i + 2
	}
	return -1
}

// startBody sets up for the body, if any, that follows a message's headers
// (RFC 9112, section 6).
func (conn *http1Conn) startBody(d *http1Dir, m httpMessage, pool *bodyPool) {
	header := func(name string) string {
		for _, h := range m.headers {
			if strings.EqualFold(strings.TrimSpace(h[0]), name) {
				return h[1]
			}
		}
		return ""
	}
	d.state = h1Start
	chunked := strings.Contains(strings.ToLower(header("Transfer-Encoding")), "chunked")
	length, lengthErr := strconv.ParseInt(header("Content-Length"), 10, 64)
	if response, ok := strings.CutPrefix(m.startLine, "HTTP/"); ok {
		_, rest, _ := strings.Cut(response, " ")
		status, _ := strconv.Atoi(strings.TrimSpace(rest[:min(3, len(rest))]))
		if status >= 200 {
			conn.wsRefused()
		}
		switch {
		case status == 101: // switching protocols, e.g. to WebSocket
			conn.switchProtocols(m.headers, conn.dirOf(d))
			return
		case status < 200 || status == 204 || status == 304 || conn.headSent:
			return // no body
		case chunked:
			d.state = h1Chunked
		case lengthErr == nil:
			d.state, d.left = h1Length, length
		default:
			d.state = h1ToClose
		}
	} else {
		method, _, _ := strings.Cut(m.startLine, " ")
		conn.headSent = method == "HEAD"
		conn.wsAsk, conn.wsAskExt = false, nil
		if method == "GET" && hasToken(header("Upgrade"), "websocket") {
			conn.wsAsk, conn.wsAskDir = true, conn.dirOf(d)
			for _, h := range m.headers {
				if strings.EqualFold(strings.TrimSpace(h[0]), "Sec-WebSocket-Extensions") {
					conn.wsAskExt = append(conn.wsAskExt, h[1])
				}
			}
		}
		switch {
		case method == "CONNECT": // a tunnel follows
			d.state = h1Gone
			return
		case chunked:
			d.state = h1Chunked
		case lengthErr == nil:
			d.state, d.left = h1Length, length
		}
	}
	if d.state == h1Length && d.left <= 0 {
		d.state = h1Start
		return
	}
	d.chunk, d.line, d.sse = chunkSize, nil, nil
	if d.state != h1Start {
		d.body = pool.start(header("Content-Encoding"))
		d.info = bodyInfo{contentType: header("Content-Type")}
		if isEventStream(d.info.contentType) {
			d.sse = newSSEStream(d.body != nil)
		}
	}
}

// hasToken reports whether a comma-separated header value has a token, in
// any case.
func hasToken(value, token string) bool {
	for _, p := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(p), token) {
			return true
		}
	}
	return false
}

// switchProtocols follows a connection that a 101 response, sent in
// direction server with these headers, switched to another protocol: to
// WebSocket, from its next bytes in each direction, if it says so.
func (conn *http1Conn) switchProtocols(headers [][2]string, server tracer.Direction) {
	client := opposite(server)
	asked, early := conn.wsAsk, conn.ws
	guessed := conn.wsGuessed
	conn.wsAsk, conn.wsAskExt, conn.wsGuessed, conn.wsLate = false, nil, false, false
	state := h1Gone
	if conn.ws = newWSConn(headers, server); conn.ws != nil {
		state = h1WS
		// Without the request before it, the request's call returned after
		// this one: it may come next, before the client's frames.
		conn.wsLate, conn.wsAskDir = !asked, client
	}
	clientDir := conn.dirs[client]
	conn.dirs[tracer.Read], conn.dirs[tracer.Write] = http1Dir{state: state}, http1Dir{state: state}
	if guessed && conn.ws != nil { // keep reading the frames wsEarly started on
		conn.ws.dirs[client] = early.dirs[client].negotiated(conn.ws.dirs[client])
		conn.dirs[client] = clientDir
	}
}

// wsEarly starts reading a direction as WebSocket when bytes that aren't
// HTTP/1.x follow its request to switch to WebSocket before the response
// came (see wsAsk): the server's write of the 101 can return after it read
// the client's first frames. The offered extensions stand in for the
// accepted ones until the response. It reports whether it did.
func (conn *http1Conn) wsEarly(d *http1Dir) bool {
	dir := conn.dirOf(d)
	if !conn.wsAsk || conn.wsGuessed || dir != conn.wsAskDir {
		return false
	}
	conn.ws, conn.wsGuessed = newWSStream(conn.wsAskExt, opposite(dir)), true
	d.state = h1WS
	return true
}

// wsRefused gives up on a switch to WebSocket that a final response other
// than 101 refused. If wsEarly took the client's bytes for frames, there's
// no telling where its next message starts.
func (conn *http1Conn) wsRefused() {
	if conn.wsGuessed {
		conn.dirs[conn.wsAskDir] = http1Dir{state: h1Gone}
		conn.ws = nil
	}
	conn.wsAsk, conn.wsAskExt, conn.wsGuessed = false, nil, false
}

// chunked reads chunked framing from b: it returns how many bytes it used,
// the body bytes among them, and whether the body ended; ok is false if the
// framing is broken.
func (d *http1Dir) chunked(b []byte) (n int, body []byte, done, ok bool) {
	// Body bytes are copied out only if there's framing between them.
	var parts [][]byte
	for n < len(b) {
		switch d.chunk {
		case chunkData:
			k := int(min(int64(len(b)-n), d.left))
			parts = append(parts, b[n:n+k])
			n += k
			if d.left -= int64(k); d.left == 0 {
				d.chunk = chunkDataEnd
			}
			continue
		}
		i := bytes.IndexByte(b[n:], '\n')
		if i < 0 {
			d.line = append(d.line, b[n:]...)
			return len(b), join(parts), false, len(d.line) <= maxChunkLine
		}
		line := strings.TrimSpace(string(append(d.line, b[n:n+i]...)))
		d.line = nil
		n += i + 1
		switch d.chunk {
		case chunkSize:
			size, _, _ := strings.Cut(line, ";") // chunk extensions
			v, err := strconv.ParseInt(strings.TrimSpace(size), 16, 64)
			if err != nil || v < 0 {
				return n, join(parts), true, false
			}
			if v == 0 {
				d.chunk = chunkTrailer
			} else {
				d.chunk, d.left = chunkData, v
			}
		case chunkDataEnd:
			if line != "" {
				return n, join(parts), true, false
			}
			d.chunk = chunkSize
		case chunkTrailer:
			if line == "" {
				return n, join(parts), true, true
			}
		}
	}
	return n, join(parts), false, true
}

func join(parts [][]byte) []byte {
	if len(parts) == 1 {
		return parts[0]
	}
	return bytes.Join(parts, nil)
}

// lose accounts for bytes of the direction that weren't captured, for the
// reason why (missingWhy), and returns the body decoder it stopped, if any.
func (d *http1Dir) lose(n int, why string) *bodyDecoder {
	dec := d.body
	lost := fmt.Errorf("bytes of the body weren't captured (%s)", why)
	d.info.seen += int64(n)
	d.sse.lose()
	switch d.state {
	case h1Length:
		d.endBody(lost)
		if d.left -= int64(n); d.left <= 0 {
			d.state, d.body = h1Start, nil
		}
	case h1Chunked, h1Head:
		d.endBody(lost)
		d.state, d.head, d.body = h1Start, nil, nil // the framing is lost
	case h1ToClose:
		d.endBody(lost)
	default:
		return nil
	}
	return dec
}

func (d *http1Dir) endBody(err error) {
	if d.body != nil {
		d.body.fail(err)
	}
}
