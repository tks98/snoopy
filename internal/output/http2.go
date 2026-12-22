package output

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/net/http2/hpack"

	"github.com/tks98/snoopy/v2/internal/tracer"
)

// http2Frame is one HTTP/2 frame, or part of a DATA frame, found in an event.
type http2Frame struct {
	Type      string
	Stream    uint32
	Length    int      // the frame's payload length
	Flags     []string // e.g. END_STREAM
	Continued bool     // more of a DATA frame that started in an earlier event
	// EndsStream is set on what ends its stream: the rest of an END_STREAM
	// DATA frame's payload, which may come in later events than its header,
	// or the frame completing a header block whose HEADERS had END_STREAM.
	EndsStream bool
	Data       []byte // DATA body bytes in this event, without padding
	push       bool   // headers of a PUSH_PROMISE, possibly on a CONTINUATION
	// Headers is the decoded header block, on the HEADERS, PUSH_PROMISE or
	// CONTINUATION frame that completes it.
	Headers []hpack.HeaderField
	// HeadersLost is set on a frame that completes a header block that
	// couldn't be decoded, because the connection started before snoopy.
	HeadersLost bool
	// For a body with a Content-Encoding: what this frame's part of it
	// decoded to, or why it couldn't be.
	Body bodyPart
	// For DATA: the body's content type, if known, and how many of its
	// bytes came before this frame's.
	ContentType string
	Offset      int64
	// For DATA on a gRPC stream: IsGRPC, and the messages this frame
	// completed.
	IsGRPC bool
	GRPC   []grpcMessage
	// For DATA on a text/event-stream stream, and the trailers ending one:
	// IsSSE, and the events this frame completed.
	IsSSE bool
	SSE   []sseEvent
	// WS is, for DATA on a stream that's a WebSocket (RFC 8441), the
	// WebSocket frames in its payload.
	WS *wsPart
}

// bodyPart is what a piece of a message body decoded to.
type bodyPart struct {
	Encoding string // the body's Content-Encoding; empty if it has none
	Decoded  []byte
	Offset   int64 // decoded bytes of the body before these
	Err      string
}

// decodeBody passes a piece of a body to its decoder, ending the body if
// last is set.
func decodeBody(dec *bodyDecoder, piece []byte, last bool) bodyPart {
	if dec == nil {
		return bodyPart{}
	}
	part := bodyPart{Encoding: dec.encoding, Offset: int64(dec.decoded)}
	part.Decoded = dec.write(piece)
	if last {
		part.Decoded = append(part.Decoded, dec.end()...)
	}
	if err := dec.failed(); err != nil {
		if dec.reported { // said so already: show the rest as sent
			return bodyPart{}
		}
		part.Err, dec.reported = err.Error(), true
	}
	return part
}

// contentEncoding returns a message's Content-Encoding, if its headers
// start one with a body: not an interim (1xx) response.
func contentEncoding(fields []hpack.HeaderField) string {
	var encoding string
	for _, f := range fields {
		switch f.Name {
		case ":status":
			if strings.HasPrefix(f.Value, "1") {
				return ""
			}
		case "content-encoding":
			encoding = f.Value
		}
	}
	return encoding
}

// contentType returns a message's Content-Type, if its headers start one
// with a body.
func contentType(fields []hpack.HeaderField) string {
	var typ string
	for _, f := range fields {
		switch f.Name {
		case ":status":
			if strings.HasPrefix(f.Value, "1") {
				return ""
			}
		case "content-type":
			typ = f.Value
		}
	}
	return typ
}

// bodyInfo is what's known about a message body being followed, to show
// it: its content type, and how many of its bytes went by.
type bodyInfo struct {
	contentType string
	seen        int64
}

// maxBodyInfos bounds the bodies followed per direction of a connection; a
// body whose end goes unnoticed would otherwise stay forever.
const maxBodyInfos = 1024

// http2Stopped starts the note of a direction whose decoding stopped.
const http2Stopped = "HTTP/2 decoding stopped for this direction of the connection: "

// missingWhy says why bytes of an event weren't captured, for what to do
// about it: the ring buffer had no room for them, they couldn't be read
// from the process, or the call was longer than --max-size.
func missingWhy(ev *tracer.Event) string {
	switch {
	case ev.Incomplete:
		return "the ring buffer was full; see --buffer-size"
	case ev.ReadError:
		return "they couldn't be read from the process's memory"
	}
	return "raise --max-size"
}

// http2Conns decodes the HTTP/2 connections seen in events. HPACK
// compresses each side's headers against a table built up over the whole
// connection, so headers are decoded from the connection preface on, and
// decoding stops for a direction if bytes of it go missing. A connection
// that started before snoopy is followed from the first call that starts
// with a frame, without its headers.
type http2Conns struct {
	conns   map[http2Key]*http2Conn
	clock   uint64 // for evicting the least recently used connection
	pool    *bodyPool
	schemas *ProtoSchemas // --proto's
}

type http2Key struct {
	pid  uint32
	conn uint64
}

type http2Conn struct {
	dirs [2]http2Dir // by tracer.Direction
	// paths are the streams' requests' :paths, which their responses'
	// gRPC messages are named by: the request's and the response's headers
	// come in different directions.
	paths map[uint32]string
	// wsOffers are the streams whose requests are extended CONNECTs for
	// WebSocket, until their responses; ws the streams that a response
	// made WebSocket, until they end.
	wsOffers map[uint32]bool
	ws       map[uint32]*http2WS
	// wsAnswers are the 2xx responses on streams without such a request so
	// far, until they end: it may still come. Calls come in the order they
	// returned, and the write of a request can return after its response was
	// read.
	wsAnswers map[uint32]*wsConn
	schemas   *ProtoSchemas
	late      bool // started before snoopy: no preface, no headers
	noted     bool // the note saying so was returned
	lastUsed  uint64
}

// http2Dir is one direction of a connection, as a byte stream of frames.
type http2Dir struct {
	dec      *hpack.Decoder // nil if the connection's start wasn't seen
	synced   bool           // the framing is followed
	buf      []byte         // unparsed bytes, starting at a frame header
	dataLeft int            // payload bytes still to come of the current DATA frame
	skipLeft int            // bytes left of an unknown extension frame
	skipped  bool           // this call contained bytes of an extension frame
	data     dataFrame
	block    []byte              // header block being assembled
	fields   []hpack.HeaderField // the block's fields as they're decoded
	// The size of fields, and whether some were left out to keep it under
	// maxHeaderList.
	fieldsSize int
	fieldsCut  bool
	note       string // to return from process
	// The HEADERS frame the block started with: its stream, and whether it
	// ends the stream.
	blockStream    uint32
	blockEndStream bool
	broken         bool
	bodies         map[uint32]*bodyDecoder // by stream, for encoded bodies
	infos          map[uint32]*bodyInfo    // by stream
	grpc           map[uint32]*grpcStream  // by stream, for gRPC calls
	sse            map[uint32]*sseStream   // by stream, for text/event-stream bodies
	conn           *http2Conn
	dir            tracer.Direction // which of conn's directions this is
}

// http2WS is a stream that's a WebSocket: its decoder, and which of its
// directions ended (END_STREAM), after which it's forgotten.
type http2WS struct {
	c     *wsConn
	ended [2]bool
}

// dataFrame is the DATA frame being read, to find its body bytes: a padded
// frame's payload starts with the padding length and ends with padding.
type dataFrame struct {
	stream    uint32
	length    int  // payload length
	off       int  // payload bytes read so far
	pad       int  // padding length, -1 until read
	endStream bool // END_STREAM
}

// bodyLost advances past n bytes of the frame's payload that weren't
// captured, and returns how many of them were body bytes. A padded frame
// whose padding length wasn't captured is taken to have none.
func (f *dataFrame) bodyLost(n int) int {
	if n == 0 {
		return 0 // the padding length may still be in the next call
	}
	start := f.off
	f.off += n
	if f.pad < 0 {
		f.pad = 0
		return n - 1 // the missing padding length isn't body data
	}
	if f.pad == 0 {
		return n
	}
	lo, hi := max(start, 1), min(f.off, f.length-f.pad)
	return max(hi-lo, 0)
}

// bodyBytes returns the body bytes in the next piece of the frame's payload.
func (f *dataFrame) bodyBytes(piece []byte) []byte {
	start := f.off
	f.off += len(piece)
	if f.pad == 0 {
		return piece
	}
	if f.pad < 0 && start == 0 && len(piece) > 0 {
		f.pad = int(piece[0])
	}
	lo, hi := max(start, 1), min(f.off, f.length-f.pad)
	if lo >= hi {
		return nil
	}
	return piece[lo-start : hi-start]
}

const (
	maxHTTP2Conns   = 4096
	maxHTTP2Pending = 1 << 20 // larger frames and header blocks than this are given up on
	// The largest HPACK dynamic table followed. Browsers advertise 64 KiB
	// (SETTINGS_HEADER_TABLE_SIZE), most others the default 4 KiB; a larger
	// table only makes room for one header to be repeated many times over.
	maxHPACKTable = 64 << 10
	// The most of a header block's fields shown, counted as HPACK does (RFC
	// 9113, section 6.5.2), in the ballpark of the limits servers set on
	// it. One byte can refer to a table entry, so a small block can
	// otherwise decode to gigabytes.
	maxHeaderList = 256 << 10
)

func newHTTP2Conns(pool *bodyPool, schemas *ProtoSchemas) *http2Conns {
	return &http2Conns{conns: map[http2Key]*http2Conn{}, pool: pool, schemas: schemas}
}

// process returns the frames in an event of an HTTP/2 connection, and ok.
// ok is false for other connections, and for a direction whose decoding has
// stopped. note, if not empty, says why it just stopped, or that the
// connection started before snoopy.
func (c *http2Conns) process(ev *tracer.Event) (frames []http2Frame, ok bool, note string) {
	key := http2Key{ev.PID, connOf(ev)}
	data := ev.Data
	conn := c.conns[key]
	if bytes.HasPrefix(data, []byte(http2Preface)) {
		conn = c.start(key, false) // a new connection, possibly reusing the handle
		data = data[len(http2Preface):]
		frames = append(frames, http2Frame{Type: "connection preface"})
	} else if conn == nil {
		if !http2Aligned(data) {
			return nil, false, ""
		}
		// A server's first frame is SETTINGS (RFC 9113, section 3.4), which
		// it often sends before reading the client's preface: that's the
		// connection starting too, not one that started before snoopy.
		conn = c.start(key, !http2ServerPreface(data))
	}
	c.clock++
	conn.lastUsed = c.clock
	d := &conn.dirs[ev.Function.Direction()]
	if d.broken {
		return nil, false, ""
	}
	d.note = ""
	if !d.synced {
		if !http2Aligned(data) { // wait for a call that starts with a frame
			return nil, false, ""
		}
		d.synced = true
	}

	missing := max(int(ev.Size)-len(ev.Data), 0) // truncated, dropped or unreadable
	more, err := d.add(data, missing, missingWhy(ev), c.pool)
	if err != nil {
		d.buf, d.block = nil, nil
		d.endBodies(err)
		if conn.late {
			// Not HTTP/2 after all, or bytes went missing. Without headers
			// to decode, the frames can be picked up again.
			d.synced, d.dataLeft, d.skipLeft = false, 0, 0
			return nil, false, ""
		}
		d.broken = true
		return nil, false, http2Stopped + err.Error()
	}
	note = d.note
	if conn.late && !conn.noted {
		conn.noted = true
		note = "this HTTP/2 connection started before snoopy, so its headers can't be decoded"
	}
	return append(frames, more...), true, note
}

// http2ServerPreface reports whether data starts with a SETTINGS frame that
// isn't an acknowledgment, as a server's side of a connection does.
func http2ServerPreface(data []byte) bool {
	return len(data) >= 9 && data[3] == 0x4 && data[4]&0x1 == 0 && binary.BigEndian.Uint32(data[5:9])&0x7fffffff == 0
}

func (c *http2Conns) start(key http2Key, late bool) *http2Conn {
	if old, ok := c.conns[key]; ok {
		old.close()
	} else if len(c.conns) >= maxHTTP2Conns {
		var oldest http2Key
		var oldestUse uint64 = 1<<64 - 1
		for k, v := range c.conns {
			if v.lastUsed < oldestUse {
				oldest, oldestUse = k, v.lastUsed
			}
		}
		c.conns[oldest].close()
		delete(c.conns, oldest)
	}
	conn := &http2Conn{late: late, paths: map[uint32]string{}, wsOffers: map[uint32]bool{}, ws: map[uint32]*http2WS{},
		wsAnswers: map[uint32]*wsConn{},
		schemas:   c.schemas}
	for i := range conn.dirs {
		d := &conn.dirs[i]
		d.conn, d.dir = conn, tracer.Direction(i)
		if !late {
			d.dec = hpack.NewDecoder(4096, d.field)
			// The peer's SETTINGS may allow a larger table; we only listen.
			d.dec.SetAllowedMaxDynamicTableSize(maxHPACKTable)
			d.synced = true
		}
		d.bodies = map[uint32]*bodyDecoder{}
		d.infos = map[uint32]*bodyInfo{}
		d.grpc = map[uint32]*grpcStream{}
		d.sse = map[uint32]*sseStream{}
	}
	c.conns[key] = conn
	return conn
}

// close gives up on the bodies still being decoded.
func (conn *http2Conn) close() {
	for i := range conn.dirs {
		conn.dirs[i].endBodies(errors.New("connection no longer followed"))
	}
}

func (d *http2Dir) endBodies(err error) {
	for stream, dec := range d.bodies {
		dec.fail(err)
		delete(d.bodies, stream)
	}
}

// trimBodies makes room in d.bodies, which keeps a stream's decoder from
// its headers to its end: a peer that never ends its streams would
// otherwise fill it. The pool gives up on all but maxLiveBodies of them,
// so dropping the ones it gave up on is enough.
func (d *http2Dir) trimBodies() {
	if len(d.bodies) < maxBodyInfos {
		return
	}
	for stream, dec := range d.bodies {
		if dec.err != nil {
			delete(d.bodies, stream)
		}
	}
}

// add parses the bytes of one call: data, followed by missing bytes that
// weren't captured, for the reason why (missingWhy). Missing bytes are fine
// within the payload of a DATA frame, which isn't needed to follow the
// connection; anywhere else, the framing or the header table is lost.
func (d *http2Dir) add(data []byte, missing int, why string, pool *bodyPool) ([]http2Frame, error) {
	var frames []http2Frame
	d.skipped = false
	d.buf = append(d.buf, data...)
	for {
		if d.skipLeft > 0 {
			d.skipped = true
			n := min(len(d.buf), d.skipLeft)
			d.buf, d.skipLeft = d.buf[n:], d.skipLeft-n
			if d.skipLeft > 0 {
				if missing > d.skipLeft {
					return frames, fmt.Errorf("bytes after an extension frame weren't captured (%s)", why)
				}
				d.skipLeft -= missing
				return frames, nil
			}
			continue
		}
		if d.dataLeft > 0 {
			n := min(d.dataLeft, len(d.buf))
			if n > 0 {
				f := http2Frame{Type: "DATA", Stream: d.data.stream, Continued: true, Data: d.buf[:n]}
				d.buf, d.dataLeft = d.buf[n:], d.dataLeft-n
				d.dataPiece(&f)
				frames = append(frames, f)
			}
			if d.dataLeft > 0 { // all captured bytes used up
				if missing > d.dataLeft {
					return frames, fmt.Errorf("bytes after a DATA frame weren't captured (%s)", why)
				}
				lost := d.data.bodyLost(missing)
				if lost > 0 {
					d.sse[d.data.stream].lose()
				}
				if dec := d.bodies[d.data.stream]; dec != nil && lost > 0 {
					dec.fail(fmt.Errorf("bytes of the body weren't captured (%s)", why))
					if p := decodeBody(dec, nil, false); p.Err != "" {
						if n := len(frames); n > 0 && frames[n-1].Stream == d.data.stream {
							frames[n-1].Body.Encoding, frames[n-1].Body.Err = p.Encoding, p.Err
						} else {
							frames = append(frames, http2Frame{Type: "DATA", Stream: d.data.stream, Continued: true, Body: p})
						}
					}
				}
				d.dataLeft -= missing
				d.wsLost(&frames, lost, why)
				if info := d.infos[d.data.stream]; info != nil {
					info.seen += int64(lost)
				}
				if d.dataLeft == 0 && d.data.endStream {
					delete(d.bodies, d.data.stream)
					delete(d.infos, d.data.stream)
					delete(d.sse, d.data.stream)
					d.wsEnd(d.data.stream)
					if n := len(frames); n > 0 && frames[n-1].Stream == d.data.stream {
						frames[n-1].EndsStream = true
					} else {
						frames = append(frames, http2Frame{Type: "DATA", Stream: d.data.stream, Continued: true, EndsStream: true})
					}
				}
				return frames, nil
			}
			continue
		}
		if len(d.buf) < 9 {
			if missing > 0 {
				return frames, fmt.Errorf("bytes of a frame header weren't captured (%s)", why)
			}
			return frames, nil
		}
		length := int(d.buf[0])<<16 | int(d.buf[1])<<8 | int(d.buf[2])
		typ, flags := d.buf[3], d.buf[4]
		stream := binary.BigEndian.Uint32(d.buf[5:9])
		// Once aligned, unknown extension frames are length-delimited
		// too (RFC 9113 section 4.1). Skip them without buffering them.
		if int(typ) >= len(http2FrameTypes) {
			d.buf, d.skipLeft, d.skipped = d.buf[9:], length, true
			continue
		}
		if !validHTTP2Frame(typ, flags, length, stream) {
			return frames, fmt.Errorf("invalid frame header %x", d.buf[:9])
		}
		f := http2Frame{Type: http2FrameTypes[typ], Stream: stream, Length: length, Flags: http2FlagNames(typ, flags)}
		if typ == 0 { // DATA: show the payload as it arrives
			const endStream, padded = 0x1, 0x8
			n := min(length, len(d.buf)-9)
			f.Data = d.buf[9 : 9+n]
			d.buf, d.dataLeft = d.buf[9+n:], length-n
			d.data = dataFrame{stream: stream, length: length, endStream: flags&endStream != 0}
			if flags&padded != 0 {
				d.data.pad = -1
			}
			d.dataPiece(&f)
			frames = append(frames, f)
			continue
		}
		if len(d.buf) < 9+length {
			if missing > 0 {
				return frames, fmt.Errorf("bytes of a %s frame weren't captured (%s)", f.Type, why)
			}
			if len(d.buf) > maxHTTP2Pending {
				return frames, fmt.Errorf("%s frame of %d bytes is too large to follow", f.Type, length)
			}
			return frames, nil
		}
		payload := d.buf[9 : 9+length]
		d.buf = d.buf[9+length:]
		if err := d.headerBlock(&f, typ, flags, payload, pool); err != nil {
			return frames, err
		}
		if typ == 3 { // RST_STREAM
			if dec := d.bodies[stream]; dec != nil {
				dec.fail(errors.New("the stream was reset"))
				delete(d.bodies, stream)
			}
			delete(d.infos, stream)
			delete(d.sse, stream)
			delete(d.conn.ws, stream)
			delete(d.conn.wsOffers, stream)
			delete(d.conn.wsAnswers, stream)
		}
		frames = append(frames, f)
	}
}

// dataPiece fills in what's known about the body that a piece of the
// current DATA frame's payload is part of, and decodes the piece if the body
// has a Content-Encoding.
func (d *http2Dir) dataPiece(f *http2Frame) {
	stream := d.data.stream
	body := d.data.bodyBytes(f.Data)
	f.Data = body
	info := d.info(stream)
	f.ContentType, f.Offset = info.contentType, info.seen
	info.seen += int64(len(body))
	dec := d.bodies[stream]
	last := d.data.off >= d.data.length && d.data.endStream
	if gs := d.grpc[stream]; gs != nil {
		f.IsGRPC = true
		f.GRPC = append(f.GRPC, gs.add(body)...)
		if last {
			delete(d.grpc, stream)
		}
	}
	if last {
		delete(d.bodies, stream)
		delete(d.infos, stream)
	}
	f.Body = decodeBody(dec, body, last)
	f.EndsStream = last
	if ss := d.sse[stream]; ss != nil {
		f.SSE, f.IsSSE = ss.feed(body, f.Body, last)
		if last {
			delete(d.sse, stream)
		}
	}
	if ws := d.conn.ws[stream]; ws != nil && len(body) > 0 {
		f.WS = ws.c.decode(d.dir, body)
	}
	if last {
		d.wsEnd(stream)
	}
}

// wsLost accounts for n body bytes of the current DATA frame that weren't
// captured, for the reason why, if its stream is a WebSocket: on the last
// of frames if that's more of the frame, else on a new item.
func (d *http2Dir) wsLost(frames *[]http2Frame, n int, why string) {
	ws := d.conn.ws[d.data.stream]
	if ws == nil || n == 0 {
		return
	}
	if k := len(*frames); k > 0 && (*frames)[k-1].Type == "DATA" && (*frames)[k-1].Stream == d.data.stream {
		last := &(*frames)[k-1]
		last.WS = ws.c.skip(d.dir, last.WS, n, why)
		return
	}
	if p := ws.c.skip(d.dir, nil, n, why); p != nil {
		*frames = append(*frames, http2Frame{Type: "DATA", Stream: d.data.stream, Continued: true, WS: p})
	}
}

// wsEnd notes that this direction of a stream ended, and forgets the
// stream's WebSocket once both have.
func (d *http2Dir) wsEnd(stream uint32) {
	delete(d.conn.wsAnswers, stream)
	if ws := d.conn.ws[stream]; ws != nil {
		ws.ended[d.dir] = true
		if ws.ended[opposite(d.dir)] {
			delete(d.conn.ws, stream)
		}
	}
}

// wsHeaders notes a request that's an extended CONNECT for WebSocket, and
// follows its stream as a WebSocket once a 2xx response accepts it.
func (d *http2Dir) wsHeaders(stream uint32, fields []hpack.HeaderField) {
	c := d.conn
	if wsConnect(fields) {
		if ws := c.wsAnswers[stream]; ws != nil {
			delete(c.wsAnswers, stream)
			c.webSocket(stream, ws)
			return
		}
		if len(c.wsOffers) >= maxBodyInfos {
			clear(c.wsOffers)
		}
		c.wsOffers[stream] = true
		return
	}
	status, ok := headerField(fields, ":status")
	if !ok || strings.HasPrefix(status, "1") {
		return
	}
	if !c.wsOffers[stream] {
		if ws := wsAccept(fields, d.dir); ws != nil && !d.blockEndStream {
			if len(c.wsAnswers) >= maxBodyInfos {
				clear(c.wsAnswers)
			}
			c.wsAnswers[stream] = ws
		}
		return
	}
	delete(c.wsOffers, stream)
	if ws := wsAccept(fields, d.dir); ws != nil {
		c.webSocket(stream, ws)
	}
}

// webSocket follows a stream as a WebSocket from here on.
func (c *http2Conn) webSocket(stream uint32, ws *wsConn) {
	if len(c.ws) >= maxBodyInfos {
		clear(c.ws)
	}
	c.ws[stream] = &http2WS{c: ws}
}

// info returns what's known about a stream's body, starting to follow it if
// it isn't yet.
func (d *http2Dir) info(stream uint32) *bodyInfo {
	info := d.infos[stream]
	if info == nil {
		if len(d.infos) >= maxBodyInfos {
			clear(d.infos)
		}
		info = &bodyInfo{}
		d.infos[stream] = info
	}
	return info
}

// field is the HPACK decoder's emit function: it collects a header block's
// fields, up to maxHeaderList.
func (d *http2Dir) field(f hpack.HeaderField) {
	if d.fieldsCut || d.fieldsSize+int(f.Size()) > maxHeaderList {
		d.fieldsCut = true
		return
	}
	d.fieldsSize += int(f.Size())
	d.fields = append(d.fields, f)
}

// headerBlock collects the header block fragments of HEADERS, PUSH_PROMISE
// and CONTINUATION frames, and decodes the block once it's complete.
func (d *http2Dir) headerBlock(f *http2Frame, typ, flags byte, p []byte, pool *bodyPool) error {
	const (
		endStream  = 0x1
		endHeaders = 0x4
		padded     = 0x8
		priority   = 0x20
	)
	switch typ {
	case 1, 5: // HEADERS, PUSH_PROMISE
		if flags&padded != 0 {
			if len(p) < 1 || int(p[0]) > len(p)-1 {
				return fmt.Errorf("bad padding in %s frame", f.Type)
			}
			p = p[1 : len(p)-int(p[0])]
		}
		skip := 0
		if typ == 1 && flags&priority != 0 {
			skip = 5
		} else if typ == 5 {
			skip = 4 // promised stream ID
		}
		if len(p) < skip {
			return fmt.Errorf("%s frame too short", f.Type)
		}
		d.block = append(d.block[:0], p[skip:]...)
		d.blockStream, d.blockEndStream = 0, false
		if typ == 1 {
			d.blockStream, d.blockEndStream = f.Stream, flags&endStream != 0
		}
	case 9: // CONTINUATION
		if len(d.block)+len(p) > maxHTTP2Pending {
			return fmt.Errorf("header block of more than %d bytes is too large to follow", maxHTTP2Pending)
		}
		d.block = append(d.block, p...)
	default:
		return nil
	}
	if flags&endHeaders == 0 {
		return nil
	}
	f.EndsStream = d.blockEndStream
	if d.dec == nil {
		d.block = d.block[:0]
		f.HeadersLost = true
		if d.blockEndStream {
			delete(d.infos, d.blockStream)
		}
		return nil
	}
	d.fields, d.fieldsSize, d.fieldsCut = nil, 0, false
	_, err := d.dec.Write(d.block)
	if err == nil {
		err = d.dec.Close()
	}
	d.block = d.block[:0]
	if cap(d.block) > 64<<10 { // let a large block's array go
		d.block = nil
	}
	fields := d.fields
	d.fields = nil
	if err != nil {
		return fmt.Errorf("can't decode header block: %v", err)
	}
	if d.fieldsCut {
		d.note = fmt.Sprintf("a header block on stream %d decoded to more than %d KiB; the rest of its fields aren't shown",
			f.Stream, maxHeaderList>>10)
	}
	f.Headers = fields
	// A push updates HPACK too, but its request doesn't belong to the
	// parent stream on which the promise and continuations arrived.
	f.push = d.blockStream == 0
	if stream := d.blockStream; stream != 0 {
		if d.blockEndStream {
			delete(d.conn.wsAnswers, stream)
			delete(d.infos, stream)
			delete(d.grpc, stream) // trailers, or a call without messages
		} else if typ := contentType(fields); typ != "" {
			d.info(stream).contentType = typ
			path, request := headerField(fields, ":path")
			if request {
				if len(d.conn.paths) >= maxBodyInfos {
					clear(d.conn.paths)
				}
				d.conn.paths[stream] = path
			}
			if isGRPC(typ) && d.grpc[stream] == nil {
				if len(d.grpc) >= maxBodyInfos {
					clear(d.grpc)
				}
				method := d.conn.paths[stream]
				d.grpc[stream] = &grpcStream{encoding: grpcEncoding(fields), method: method, request: request,
					typ: d.conn.schemas.message(method, request)}
			}
		}
		dec := d.bodies[stream]
		if dec == nil { // not trailers
			if enc := contentEncoding(fields); enc != "" && !d.blockEndStream {
				if dec := pool.start(enc); dec != nil {
					d.trimBodies()
					d.bodies[stream] = dec
					if err := dec.failed(); err != nil {
						f.Body = bodyPart{Encoding: enc, Err: err.Error()}
					}
				}
			}
		} else if d.blockEndStream { // trailers end the body
			delete(d.bodies, stream)
			f.Body = decodeBody(dec, nil, true)
		}
		d.sseHeaders(f, stream, fields)
		d.wsHeaders(stream, fields)
	}
	return nil
}

// sseHeaders starts reading a text/event-stream body's events at its
// headers, and ends it at its trailers.
func (d *http2Dir) sseHeaders(f *http2Frame, stream uint32, fields []hpack.HeaderField) {
	switch ss := d.sse[stream]; {
	case ss != nil && d.blockEndStream:
		f.SSE, f.IsSSE = ss.feed(nil, f.Body, true)
		delete(d.sse, stream)
	case ss == nil && !d.blockEndStream && isEventStream(contentType(fields)):
		if len(d.sse) >= maxBodyInfos {
			clear(d.sse)
		}
		d.sse[stream] = newSSEStream(d.bodies[stream] != nil)
	}
}

// headerField returns a header block's field's value, and whether it has
// it.
func headerField(fields []hpack.HeaderField, name string) (string, bool) {
	for _, f := range fields {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}
