# Using snoopy

The flags, what the output shows and leaves out, JSON and pcap output,
containers, and what to do when something doesn't show up. The
[README](../README.md) has the quick start.


## Examples

```bash
sudo snoopy                                 # everything, decoded
sudo snoopy --requests                      # one line per HTTP request and its response
sudo snoopy --brief                         # one line per call, like tcpdump
sudo snoopy --comm curl                     # processes whose name starts with curl
sudo snoopy --pid 1234                      # one process and those it starts
sudo snoopy --container 4b825dc642          # one container (ID prefix)
sudo snoopy --host example.com --port 443   # connections to example.com on port 443
sudo snoopy --count 20                      # stop after 20 calls
sudo snoopy --duration 5m --har api.har     # five minutes of requests, for a HAR viewer
sudo snoopy --comm api --grep 'order_id'    # calls in which order_id shows, bodies decoded
sudo snoopy --comm api --proto api.binpb    # gRPC messages with their fields' names
sudo snoopy --full                          # whole bodies, and binary data as hex dumps
sudo snoopy --json | jq 'select(.direction == "write") | .data'
sudo snoopy --lib /usr/bin/node             # also attach to a binary with OpenSSL linked in
```

## Flags

`snoopy --help` lists every flag:

```text
Which processes:
  --pid PID          only this process and those it starts, until they've
                     all exited
  --comm NAME        only processes whose name, as in /proc/<pid>/comm, or
                     program's file name starts with NAME (curl, firefox, node)
  --container ID     only processes in the container with this ID, or ID
                     prefix; repeatable, or comma-separated. ID=NAME shows
                     NAME for the container's events

Which HTTP exchanges (repeatable, or comma-separated):
  --method METHOD    only requests with this method, and their responses
  --path PREFIX      only requests whose path starts with this, and their
                     responses
  --status STATUS    only responses with this status: 404, 5xx, 400-499;
                     each says which request it answers

Which calls:
  --grep REGEXP      only calls in which REGEXP (Go's syntax) matches
                     something shown: the data, decoded HTTP/2 and HTTP/3
                     headers, decompressed bodies, gRPC fields, server-sent
                     events; not with --requests, whose lines show no bodies

Which connections (repeatable):
  --host HOST        only connections with this IP address, network (CIDR)
                     or host name at either end
  --port PORT        only connections with this port at either end
                     (calls whose peer isn't known are left out, counted)

Output:
  --requests         one line per HTTP request and its response: method,
                     URL, status, type, size and time, once the response
                     ends, and one when a streamed response starts
  --brief            one line per call, like tcpdump
  --json             one JSON object per call
  --full             whole bodies, and binary data as hex dumps (by default,
                     a body's first 2 KiB, each server-sent event's in an
                     event stream, and binary data described)
  --hex              payloads as hex dumps
  --proto FILE       decode gRPC messages with their fields' names, from a
                     descriptor set (protoc --descriptor_set_out=FILE
                     --include_imports, or buf build -o FILE); repeatable
  --redact           mask what's likely secret: credentials in headers,
                     secret query parameters and JSON and form fields, and
                     tokens of well-known kinds, for output to share
  --verbose          also calls that only keep connections going (HTTP/2
                     settings and flow control, QUIC acknowledgments,
                     WebSocket pings), and every file attached to
  --count N          stop after N calls (0, the default: don't)
  --duration TIME    stop after this long: 30s, 5m, 1h
  --pcap FILE        also write the plaintext as TCP streams to a pcap file
                     ("-" for stdout, to pipe to wireshark -k -i - or tcpdump -r -)
  --har FILE         also write the HTTP requests and responses to a HAR file,
                     for browsers' developer tools and other HAR viewers:
                     every few seconds as it changes ("-": to stdout, when
                     snoopy stops)
  --quiet            don't print calls (with --pcap or --har; without them,
                     snoopy only counts the calls)
  --no-color         no colors

Capture:
  --max-size BYTES   bytes to capture per call (default 16384, at most 1048576)
  --buffer-size SIZE the kernel's buffer for captured data until snoopy
                     reads it, which bursts of calls can fill: a power of
                     two, as bytes or with K, M or G (default 16M, at most 1G)
  --java             also Java's own TLS (SunJSSE) in the --pid JVM, or the
                     JVMs in the --container containers, by loading
                     snoopy's agent into them (it stays loaded, idle,
                     after snoopy stops)
  --java-agent DIR   the directory with the agent's jars (default: next to
                     snoopy, or java/out in a source tree, else the ones
                     built into snoopy)
  --lib PATH         also attach to this library or program, e.g. one with
                     OpenSSL linked in statically (repeatable)
  --no-scan          only attach to system libraries and --lib, not to what
                     running and new processes use

  --version          print the version and exit
```

## What you see

The default output shows each call with its decoded HTTP, here curl over
HTTP/1.1:

```console
$ sudo snoopy
snoopy: attached to the openssl and gnutls libraries, and to the program chrome (--verbose lists every file)
snoopy: every process on this machine is traced, so their passwords and tokens show too; --comm, --pid or --container narrows it, --redact masks them
snoopy: tracing; press Ctrl-C to stop
06:42:46.026011 curl (pid 32570) SSL_write 192.168.5.15:58278 > 172.66.147.243:443  116 bytes  2.15ms  fd 5, conn 0x5f49f76814f0
GET / HTTP/1.1
Host: example.com
User-Agent: curl/8.5.0
Accept: */*
Accept-Encoding: deflate, gzip, br, zstd

06:42:46.073841 curl (pid 32570) SSL_read 172.66.147.243:443 > 192.168.5.15:58278  689 bytes  1.58ms  fd 5, conn 0x5f49f76814f0
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Transfer-Encoding: chunked
Server: cloudflare
Content-Encoding: br
...

[br: 341 bytes decoded to 577]
<!doctype html><html lang=en><head><meta charset=utf-8>...<title>Example Domain</title>...
```

Each call shows where its data went, as tcpdump writes it: from the sender's
address to the receiver's, so a read shows the server first. An end whose
address isn't known shows as `local:?` or `peer:?` (see
[Troubleshooting](#troubleshooting)). Calls also show their process and
thread, socket and connection, and container when there is one. Traffic sent
through an HTTPS proxy shows up as the plaintext inside the tunnel, not as
the TLS records sent to the proxy.

A body is shown up to its first 2 KiB, over however many calls it takes, and
the calls after that say how many more bytes of it arrived. Binary bodies,
like images, get a line saying their size and content type. Data that isn't
HTTP is shown as text, or hex-dumped up to 256 bytes. `--full` shows all of
it, binary data as hex dumps.

gRPC calls, which are HTTP/2 with `content-type: application/grpc`, show
their messages decoded as protobuf, each saying which call it's the
request or response of. Without the service's schema, they're shown the
way `protoc --decode_raw` shows them: each field's number and value, nested
messages indented, compressed messages decompressed. A trailer's
`grpc-status` gets its name. Here grpc-go's health check service:

```console
23:32:41.373918 grpcdemo (pid 229940) crypto/tls.(*Conn).Write 127.0.0.1:45960 > 127.0.0.1:50061  139 bytes  fd 3, conn 0x55fb8e441c08
HTTP/2 HEADERS stream=1 length=94 [END_HEADERS]
:method: POST
:path: /grpc.health.v1.Health/Check
...
HTTP/2 DATA stream=1 length=18 [END_STREAM]
gRPC request /grpc.health.v1.Health/Check, 13 bytes
1: "snoopy-demo"

23:32:41.374116 grpcdemo (pid 229940) crypto/tls.(*Conn).Read 127.0.0.1:50061 > 127.0.0.1:45960  102 bytes  fd 3, conn 0x55fb8e441c08
HTTP/2 HEADERS stream=1 length=14 [END_HEADERS]
:status: 200
...
HTTP/2 DATA stream=1 length=7
gRPC response /grpc.health.v1.Health/Check, 2 bytes
1: 1
HTTP/2 HEADERS stream=1 length=24 [END_STREAM,END_HEADERS]
grpc-status: 0 (OK)
grpc-message:
```

With the service's schema, `--proto FILE` shows fields by name, enums by
name, and each message's type. It takes a compiled descriptor set, which
`protoc --descriptor_set_out=FILE --include_imports` or `buf build -o FILE`
makes from the `.proto` files; give it several times for several. Methods
it doesn't have are shown as without it. The same call:

```console
00:50:29.720015 grpcdemo (pid 13148, tid 13153) crypto/tls.(*Conn).Write 127.0.0.1:47444 > 127.0.0.1:39069  83 bytes  7µs  fd 9, conn 0x13055a3ba008
HTTP/2 HEADERS stream=1 length=74 [END_HEADERS]
:method: POST
:scheme: https
:path: /grpc.health.v1.Health/Check
...
00:50:29.720186 grpcdemo (pid 13148, tid 13151) crypto/tls.(*Conn).Write 127.0.0.1:47444 > 127.0.0.1:39069  35 bytes  26µs  fd 9, conn 0x13055a3ba008
HTTP/2 DATA stream=1 length=26 [END_STREAM]
gRPC request /grpc.health.v1.Health/Check (grpc.health.v1.HealthCheckRequest), 21 bytes
service: "payments.v1.Charges"

00:50:29.720760 grpcdemo (pid 13148, tid 13153) crypto/tls.(*Conn).Read 127.0.0.1:39069 > 127.0.0.1:47444  72 bytes  171µs  fd 9, conn 0x13055a3ba008
HTTP/2 HEADERS stream=1 length=14 [END_HEADERS]
:status: 200
content-type: application/grpc
HTTP/2 DATA stream=1 length=7
gRPC response /grpc.health.v1.Health/Check (grpc.health.v1.HealthCheckResponse), 2 bytes
status: SERVING
HTTP/2 HEADERS stream=1 length=24 [END_STREAM,END_HEADERS]
grpc-status: 0 (OK)
```

A message's first 40 lines are shown; `--full` shows all of them.

Streamed responses in Server-Sent Events (`content-type:
text/event-stream`), as LLM APIs send their answers, show each event as the
call carrying it arrives: its name (`message` if it has none), its `id` and
`retry` if it has them, and its data, JSON without the spaces between its
tokens. An event split across calls is shown with the call that ends it,
and a compressed stream decompressed as it goes. Each event's data is shown
up to 2 KiB however long the stream runs; `--full` shows all of it.
Comments, which servers send to keep the connection open, are left out like
the other calls that only keep connections going, and `--verbose` shows
them. Here curl and a test server streaming events over HTTP/2 with gzip:

```console
19:32:06.092734 curl (pid 25006) SSL_read 127.0.0.1:8743 > 127.0.0.1:40268  53 bytes  9µs  fd 6, conn 0xc29421d0f530
HTTP/2 HEADERS stream=1 length=44 [END_HEADERS]
:status: 200
content-encoding: gzip
content-type: text/event-stream
...

19:32:06.092754 curl (pid 25006) SSL_read 127.0.0.1:8743 > 127.0.0.1:40268  105 bytes  12µs  fd 6, conn 0xc29421d0f530
HTTP/2 DATA stream=1 length=96
SSE event content_block_delta
{"type":"content_block_delta","index":0,"delta":{"text":"Hello"}}

19:32:06.493119 curl (pid 25006) SSL_read 127.0.0.1:8743 > 127.0.0.1:40268  24 bytes  47µs  fd 6, conn 0xc29421d0f530
HTTP/2 DATA stream=1 length=15
SSE event content_block_delta
{"type":"content_block_delta","index":1,"delta":{"text":","}}
...

19:32:07.694068 curl (pid 25006) SSL_read 127.0.0.1:8743 > 127.0.0.1:40268  25 bytes  35µs  fd 6, conn 0xc29421d0f530
HTTP/2 DATA stream=1 length=16
SSE event message
[DONE]
```

A connection that switches to WebSocket (an HTTP/1.1 `101 Switching
Protocols` with `Upgrade: websocket`) shows its messages from then on: the
client's unmasked, and compressed ones (permessage-deflate, when the
handshake agreed on it) decompressed once they end. Text and binary
messages are shown as bodies are, the first 2 KiB of each, and a close
frame with its status code and reason. A message's frames in one call are
shown as one; here coder/websocket, which sends a frame per write:

```console
19:37:48.659789 wsgo (pid 33752, tid 33759) crypto/tls.(*Conn).Write 127.0.0.1:46272 > 127.0.0.1:38957  66 bytes  24µs  fd 8, conn 0x48c4b9c08008
WebSocket text length=48 in 3 frames [FIN,compressed]
[permessage-deflate: 48 bytes decoded to 280]
snoopy decodes WebSocket messages. snoopy decodes WebSocket messages. ...

19:37:48.660457 wsgo (pid 33752, tid 33758) crypto/tls.(*Conn).Write 127.0.0.1:38957 > 127.0.0.1:46272  50 bytes  210µs  fd 9, conn 0x48c4b9b5c708
WebSocket text length=48 [FIN,compressed]
[permessage-deflate: 48 bytes decoded to 280]
snoopy decodes WebSocket messages. snoopy decodes WebSocket messages. ...
```

and with `--brief`:

```console
19:37:52.954864 wsgo[33804] 127.0.0.1:35761 > 127.0.0.1:35892 TLS 212: HTTP/1.1 101 Switching Protocols
19:37:52.956247 wsgo[33804] 127.0.0.1:35892 > 127.0.0.1:35761 TLS 68: WebSocket text 32 bytes in 6 frames (permessage-deflate, 26 decoded): fragment one, fragment two
19:37:52.956306 wsgo[33804] 127.0.0.1:35892 > 127.0.0.1:35761 TLS 52: WebSocket binary 16 bytes in 6 frames (permessage-deflate, 10 decoded)
19:37:52.956362 wsgo[33804] 127.0.0.1:35892 > 127.0.0.1:35761 TLS 12: WebSocket close 1000 (normal closure): done
```

Pings and pongs are left out, as HTTP/2's are (`--verbose` shows them), and
a large message's calls are folded in `--brief` as a body's are. A
connection that switched before snoopy started is shown as data. So is a
direction from a call whose bytes weren't all captured (raise
`--max-size`), if a frame header was among them; bytes missing inside a
message only keep it from being decompressed, and, if its sender keeps its
compression context from message to message, the later ones that refer
back to it.

WebSocket over HTTP/2 (RFC 8441) and HTTP/3 (RFC 9220) runs on one stream,
opened with an extended CONNECT (`:method CONNECT`, `:protocol websocket`);
once a 2xx response accepts it, the stream's DATA is shown as WebSocket
frames in the same way, under each DATA frame's line:

```console
08:08:01.369960 wsstreams (pid 17730, tid 17736) crypto/tls.(*Conn).Write 127.0.0.1:38084 > 127.0.0.1:36881  66 bytes  26µs  fd 8, conn 0x242f73a16008
HTTP/2 DATA stream=1 length=57
WebSocket text length=51 [FIN,compressed]
[permessage-deflate: 51 bytes decoded to 392]
snoopy decodes WebSocket over HTTP/2 and HTTP/3. snoopy decodes WebSocket over HTTP/2 and HTTP/3. ...
```

and with `--brief`:

```console
08:07:33.337368 wsstreams[17533] 127.0.0.1:58476 > 127.0.0.1:36725 TLS 26: HTTP/2 DATA s1 WebSocket continuation (text) 11 bytes (permessage-deflate, 26 decoded): fragment one, fragment two
08:07:33.378263 wsstreams[17541] 127.0.0.1:43162 > 127.0.0.1:47152 QUIC 26: HTTP/3 DATA s0 WebSocket close 1000 (normal closure): done
```

`--brief` shows a large body's first call and the one that ends it, with
how many were folded in between; `--verbose` shows each:

```console
00:50:34.972651 curl[13337] 127.0.0.1:45112 > 127.0.0.1:37119 TLS 47: HTTP/2 HEADERS s1 GET 127.0.0.1:37119/big [END_STREAM]
00:50:34.972898 curl[13337] 127.0.0.1:37119 > 127.0.0.1:45112 TLS 43: HTTP/2 HEADERS s1 200, text/plain
00:50:34.972949 curl[13337] 127.0.0.1:37119 > 127.0.0.1:45112 TLS 4105: HTTP/2 DATA s1 4096 bytes
00:50:34.974185 curl[13337] 127.0.0.1:37119 > 127.0.0.1:45112 TLS 4105: HTTP/2 DATA s1 4096 bytes [END_STREAM] [+30 calls folded, 122880 bytes]
```

An event stream's calls aren't folded: each shows the events it completed,
as `HTTP/2 DATA s1 SSE content_block_delta {"type":...}`.

### One line per request

`--requests` shows each HTTP exchange, a request and its response, as one
line once the response has ended: the method, URL and version, then the
status, content type, body size (and decompressed, if it was compressed),
`grpc-status` for gRPC, and the time from request to response. A program
serving the request (the traced process read it) shows `served` before
it:

```console
$ sudo snoopy --comm curl --requests
00:50:32.666244 curl[13221] GET https://127.0.0.1:37119/api/users HTTP/2 → 200, application/json, 61 bytes (gzip, 48 decoded), 811µs
00:50:32.752422 curl[13224] POST https://127.0.0.1:37119/login HTTP/2 → 200, application/json, 84 bytes, 424µs
00:50:32.846872 curl[13225] GET https://127.0.0.1:37119/fail HTTP/2 → 503, text/plain; charset=utf-8, 33 bytes, 778µs
00:50:32.942369 curl[13219] GET https://127.0.0.1:37119/big HTTP/2 → 200, text/plain, 131072 bytes, 1.66ms
```

A streamed response gets a line when it starts too, so that a long answer
shows at once rather than when it ends: an event stream
(`text/event-stream`) when its headers arrive, and any other response that's
still arriving a second after its headers when more of it does. That line
ends with `streaming` and the time the headers took; the one at the end
says how many events an event stream had. An event stream ends at an
OpenAI-style `data: [DONE]` event, since OpenAI's Python SDK stops reading
there, before the body's end. Both start with the request's time:

```console
$ sudo snoopy --comm curl --requests
19:32:13.995664 curl[25072] GET https://127.0.0.1:8743/sse HTTP/1.1 → 200, text/event-stream, streaming, 197µs
19:32:13.995664 curl[25072] GET https://127.0.0.1:8743/sse HTTP/1.1 → 200, text/event-stream, 445 bytes, 5 events, 1.60237s
19:32:17.365792 curl[25078] GET https://127.0.0.1:8743/ndjson HTTP/2 → 200, application/x-ndjson, streaming, 141µs
19:32:17.365792 curl[25078] GET https://127.0.0.1:8743/ndjson HTTP/2 → 200, application/x-ndjson, 68 bytes, 2.40402s
```

Requests and responses are paired as in [HAR files](#har-files). A response
that hasn't ended when snoopy stops isn't shown, nor one whose body ends
only when its connection closes, but for the first line of one that was
streaming. A WebSocket handshake is shown when its response arrives, as
`→ 101, websocket`, or on HTTP/2 and HTTP/3 as `CONNECT https://host/path
HTTP/2 → 200, websocket` (another CONNECT's as `tunnel`); its messages
aren't requests. `--count` counts completed exchanges, even if a single
read finishes several. A streaming progress line does not count toward the
limit. `--method`, `--path` and `--status` apply to these exchanges.

Calls that carry nothing of the requests and responses, only what keeps the
connection going (HTTP/2 `SETTINGS`, `WINDOW_UPDATE` and `PING`, QUIC
packets with only acknowledgments and the like), are left out, and so are
those frames within other calls. When snoopy stops, it says how many calls it
left out; `--verbose` shows them. `--count` counts the calls shown.

Connections that were already open when snoopy started are shown as well as
they can be. HTTP/2 compresses headers against a table built up over the
connection, so for those connections the frames are listed but their headers
can't be decoded, and the same goes for HTTP/3 header blocks that refer to
earlier ones. Firefox's HTTP/3 connections from before snoopy can't be
traced at all, and snoopy warns when it sees them.

`--host` and `--port` need a connection's addresses. Connections whose
addresses aren't known don't match: on kernels without BTF, those of
processes that ended before snoopy looked them up, and Firefox's HTTP/3,
whose UDP socket isn't connected to one server.

snoopy also watches for programs that start while it runs and attaches to
the TLS libraries and Go programs they use. It looks at a new process right
after its `exec` and again after 50 ms, 500 ms and 3 s, since shared libraries
are loaded after the `exec`. TLS calls a new program makes before then are
missed, unless it uses a library snoopy was already attached to, such as the
system `libssl`.

With `--comm`, `--pid` or `--container`, snoopy attaches its probes to the
processes they select rather than to the files, so other programs using the
same library don't pay for them (see [Overhead](#overhead)). Each new process they select
is held at its `exec`, or when it's forked, until snoopy has attached to it
and to the TLS libraries it's about to load, for at most 2 s, so a
short-lived one's first request isn't missed. It's held with ptrace, which
its parent doesn't see: a shell doesn't report it as stopped. A process
that's already being traced (by a debugger or strace) can't be held, so its
first calls can be missed, and so can a forked one's, in the moment before
it's held. Without kernel BTF the probes stay on the files, and only a new
process whose program, root filesystem (a container's or chroot's) or
library path snoopy hasn't seen before is held. Without `--comm`, `--pid`
or `--container` the probes are on the files and nothing is held, since every program's
first run would be.

`--pid` follows the processes the given one starts, which matters for
browsers: Chrome does its networking in a separate process, so `--pid` of
its main process captures that one. Without kernel BTF, a child that doesn't
execute a new program (a fork) is only found by a scan of `/proc` every
second.

## Wireshark and tcpdump

`--pcap` turns each TLS connection into a synthetic TCP stream that carries the
plaintext, using the real addresses where they are known. Wireshark expects
TLS on port 443, so tell it the stream holds the application protocol:

```bash
sudo snoopy --quiet --pcap capture.pcap
wireshark -d tcp.port==443,http capture.pcap      # or http2

# or watch live
sudo snoopy --pcap - | wireshark -k -i - -d tcp.port==443,http
```

tcpdump reads the same stream, for its exact output format and its filters:

```bash
sudo snoopy --quiet --pcap - | tcpdump -r - -nn -A 'port 443'
```

QUIC (HTTP/3) packets aren't written to the pcap. When snoopy sees both
ends of a connection it writes only one copy. A different TLS handle at
the same local endpoint starts a new stream. Since snoopy does not see
TCP closes, it reports how many such restarts it inferred. A connection
through an HTTPS proxy runs inside the one to the proxy: it's a new stream
too, and the outer one's ciphertext is left out from then on.

For both pcap and HAR, choose a separate regular file for each output.
Snoopy replaces existing files with private files (mode `0600`, subject
to the umask), which belong to the user who ran `sudo`. It refuses directories, symlinks and devices. Use `-` to
stream to stdout. A write or final flush failure makes snoopy exit with
an error.

## HAR files

`--har FILE` writes the HTTP requests and responses snoopy sees to a HAR
1.2 file when it stops, which Chrome's and Firefox's developer tools open
(Network, then import), as do other HAR viewers:

```bash
sudo snoopy --comm curl --quiet --har requests.har
```

Each entry is a request with its response, paired in order on an HTTP/1.x
connection and by stream on HTTP/2 and HTTP/3, with headers, cookies, the
query string, bodies decompressed (up to 4 MiB each), and the time from the
request to the response's end. Entries also say which process made them
(`_process`, `_pid`, and `_container` if it ran in one). A request whose
response wasn't seen, or a response whose request was sent before snoopy
started, is kept with a comment saying so. The file is written when snoopy
starts, then rewritten every few seconds as it changes (to a new file that
replaces it, so it always holds a whole log), and once more when snoopy
stops: a long run, or one that's killed, keeps what it captured. A large
log is rewritten less often. `--har -` writes to stdout once, when snoopy
stops. Even a run with no traffic starts with a fresh, empty log.
Only matching entries count toward the 100,000-entry limit. With
`--status`, snoopy waits for a final response before reserving a place.
The log comment reports how many matches exceeded the limit.
`--redact` applies to HAR as to the other outputs.

A WebSocket connection is the entry of its upgrade request (an HTTP/1.1
GET with its 101 response, or an HTTP/2 or HTTP/3 CONNECT with its 200),
with `_resourceType` `websocket` and its messages in
`_webSocketMessages`, as Chrome writes them (and shows them, in the
request's Messages tab, once imported): each message is `type` (`send` or
`receive`, from the traced program's side), `time` (seconds since the
epoch, when its last byte was seen), `opcode` (1 for text, 2 for binary) and
`data`, the text or, for binary, base64. A message is listed once it ends,
however it was split into frames, and compressed ones
(permessage-deflate) as they decompressed. Pings and pongs aren't listed,
and close frames are said in the entry's `comment`, with their status
codes; the entry's `time` lasts until the last frame. An entry keeps up to
100000 messages, 16 MiB of them in all and 4 MiB of each; the comment says
how many more were left out or cut, and which messages had bytes that
weren't captured (see `--max-size`). With `--redact`, secrets in text
messages are masked and binary messages' `data` is left empty.

A `text/event-stream` response's events are also listed in
`_eventSourceMessages`, as Chrome lists them (`time`, `eventName`, which is
`message` for an event with no `event` field, `eventId` and `data`),
keep-alive comments left out. Events after a `[DONE]` are listed too,
though `--requests` ends the exchange there. The body is kept as it is.

## JSON output

Each line is one call to a TLS read or write function:

```json
{"time":"2026-10-12T00:27:49.234626041Z","function":"SSL_write","library":"openssl","direction":"write","process_name":"curl","pid":5919,"tid":5919,"conn_id":"0x55e3c74a8f80","fd":5,"local_addr":"127.0.0.1:46780","remote_addr":"127.0.0.1:8444","latency_ns":83685,"size":84,"captured":84,"data":"GET /curl-h1 HTTP/1.1\r\nHost: 127.0.0.1:8444\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n"}
```

| Field | Description |
| --- | --- |
| `time` | When the call returned. |
| `function`, `library` | The traced function, e.g. `SSL_read`, `EVP_AEAD_CTX_open` or `AES_AEAD (decrypt)` (QUIC packets), `ring::aead open` (QUIC packets in Rust programs), `ngtcp2_crypto_decrypt` or `EVP_CipherUpdate (decrypt)` (in curl) or `cipher.AEAD.Open` (in Go programs using quic-go), or `EVP_AEAD_CTX_open (TLS)` and `ring::aead open (TLS)` (TLS records, for rustls) and `EVP_DecryptUpdate (TLS)` (for Erlang's `ssl`), and its library: `openssl`, `gnutls`, `nss`, `wolfssl`, `mbedtls`, `s2n`, `rustls`, `ngtcp2`, `erlang` or `go`. |
| `direction` | `read` (received from the peer) or `write` (sent to it). |
| `process_name`, `pid`, `tid` | The calling process and thread. |
| `container_id` | The container the process runs in, if any. |
| `container_name` | The name `--container ID=NAME` gave that container, if any. |
| `conn_id` | The library's handle for the connection (`SSL*`, `gnutls_session_t`, `PRFileDesc*`, `WOLFSSL*`, `mbedtls_ssl_context*`, `struct s2n_connection*` or `*tls.Conn`). Stays the same for the lifetime of a connection; a library may reuse it for a later connection. For QUIC packets it is the encryption context, of which a connection uses several. |
| `fd`, `local_addr`, `remote_addr` | The socket, if known. |
| `latency_ns` | Time spent inside the call. |
| `size` | Bytes the call transferred. |
| `captured` | Bytes captured; less than `size` when `truncated` is set (see `--max-size`). |
| `incomplete` | Set when part of the payload was dropped because the ring buffer was full. Calls lost whole aren't output; snoopy says how many on stderr. |
| `read_error` | Set when the payload couldn't be read from the process's memory. |
| `data` / `data_base64` | The captured bytes: as a string if they are valid UTF-8, otherwise base64. HTTP filters omit these fields when the raw call would include unrelated or unassigned data. With `--redact`, `data` is redacted and `data_base64` left out, since HTTP/2's and HTTP/3's headers are compressed in it. |
| `redacted` | Set with `--redact`. |
| `answers` | With `--status`: the request the event's response answers, e.g. `POST /v1/charges`. |
| `http1` | The HTTP/1.x in the data, piece by piece: a `request` (`method`, `target`, `version`, `headers`), a `response` (`version`, `status`, `reason`, `headers`), the `body` bytes of one (`bytes`, without chunked framing), or the rest of a header block an earlier event started (`headers`). `headers_incomplete` is set when a header block's end wasn't captured, and `end` on the piece that completes its message. With `--redact`, targets and headers are masked as in the text output. |
| `http2` | The HTTP/2 frames in the data: `type`, `stream`, `length`, `flags`, `data_bytes`, `continued` (more of a DATA frame from an earlier call), decoded `headers` (`name`, `value`), `body` (see below), and on a gRPC stream's DATA frames the `grpc_messages` they completed (`method`, the call's path, if its request was seen; `request`, set for a request's messages; `type`, with `--proto`; `bytes`, `compressed`, and `protobuf`, the decoded fields a line each as in the text output, or an `error`). HPACK compresses headers against a table built up over the connection, so on a connection that started before snoopy, frames are followed from the first call that starts with one, and a header block has `headers_not_decoded` instead of `headers`. |
| `http2_error` | Why HTTP/2 decoding stopped for this direction of the connection, e.g. because bytes weren't captured. Later events of it have no `http2`. |
| `quic_frames`, `http3` | For a QUIC packet (`EVP_AEAD_CTX_seal`, `EVP_AEAD_CTX_open`, `ring::aead seal`, `ring::aead open`, `ngtcp2_crypto_encrypt`, `ngtcp2_crypto_decrypt`, `EVP_CipherUpdate`, `cipher.AEAD.Seal`, `cipher.AEAD.Open` and `AES_AEAD` events, whose data is the packet's decrypted frames): a summary of each frame, and the HTTP/3 frames its stream data completed: `type`, `stream`, `data_bytes`, decoded `headers`, an `error` if they couldn't be decoded, and `body` (see below). |
| `sse_events` | For a `text/event-stream` body, on its `http1` body pieces and `http2` and `http3` DATA frames (and the trailers that end one): the server-sent events the bytes completed, each with `event` (its name, if it had one), `id` and `retry` if it had them, `data` (its data lines, joined by newlines), `comments`, `bytes` (its length in the body as decoded), and `truncated` (larger than 1 MiB, of which that much is kept) or `incomplete` (the body ended before it did). A comment on its own, which servers send to keep the connection open, is an event with only `comments`. With `--redact`, secrets in `event`, `data`, `id` and comments are masked. |
| `websocket` | On a connection that switched to WebSocket, and on the `http2` and `http3` DATA frames of a stream that's a WebSocket (RFC 8441, RFC 9220), its frames in the data, or the parts of them: `opcode` (`text`, `binary`, `continuation`, `close`, `ping`, `pong`), `message` (a continuation frame's message type), `fin`, `masked`, `compressed` (permessage-deflate), `length` (the payload's), `continued` (more of a frame whose header was in an earlier event), `data_bytes`, the payload in this event, unmasked, as `payload` (UTF-8) or `payload_base64`, `close_code` and `close_reason`, and `end` on the frame that ends its message, and on a whole control frame. A compressed message's payload is in `body` (see below), on the frame that ends it. With `--redact`, payloads are masked as bodies are, and `payload_base64` left out. |
| `websocket_error` | Why WebSocket decoding stopped for this direction of the connection (or of the HTTP/2 or HTTP/3 stream, on its DATA frame), e.g. because bytes of a frame header weren't captured. Later events of it have no `websocket`. |
| `body` | For the bytes of a body with a `Content-Encoding` (gzip, deflate, br, zstd, or several): `content_encoding`, what they decompressed to as `decoded` (UTF-8) or `decoded_base64`, and an `error` once decompressing stops, e.g. because bytes weren't captured. On HTTP/2 and HTTP/3 frames, on the WebSocket frame that ends a compressed message (`permessage-deflate`), and on the event for HTTP/1.x, whose bodies snoopy follows from their headers through `Content-Length` or chunked framing. Bodies are decompressed up to 16 MiB each. |

Fields that don't apply are left out.

## Finding requests

`--method`, `--path` and `--status` keep the HTTP exchanges (a request and
its response) that match, and leave out the rest, including calls that
aren't HTTP:

```bash
sudo snoopy --comm api --path /v1/charges          # requests to /v1/charges..., and their responses
sudo snoopy --comm api --method POST,PUT --brief
sudo snoopy --comm api --status 5xx                # only failed responses
```

Requests are paired with their responses in order on an HTTP/1.x
connection, and by stream on HTTP/2 and HTTP/3, so a response's body is
kept with it. Since a request's status isn't known when it's sent,
`--status` shows responses only, each with the request it answers (`[for
POST /v1/charges]`, or `answers` in JSON). A request from before snoopy
started has no method or path to match. With `--har`, whole entries are
kept or left out. If one call carries parts of multiple exchanges, only
matching segments or frames are shown. A split HTTP/1 header is matched
once it is complete. `--pcap` includes all the captured TCP payloads
regardless of HTTP filters. A WebSocket connection's
messages go with the handshake's request, whose response's status is
101 (on HTTP/2 and HTTP/3, 200). The summary at the end says how
many calls were left out.

`--grep REGEXP` keeps the calls in which a regular expression (Go's syntax)
matches what they show: the data, HTTP/2's and HTTP/3's headers as
decoded, bodies decompressed, gRPC messages' fields, WebSocket messages
unmasked and decompressed. So it finds a value in
a gzipped JSON body or an HTTP/2 header, which a search of the raw bytes
wouldn't. It matches after `--redact`. `--duration` stops snoopy after a
while, `--count` after a number of calls.

`--host` and `--port` need a call's peer address. Calls whose peer isn't
known (SSLEngine's, with `--java`, and those whose socket couldn't be
found, as on kernels without BTF) are left out: snoopy warns once and says
how many when it stops. QUIC packets on a socket that isn't connected, like
quinn's, get their connection's peer from its other packets.

## Sharing output

`--redact` masks what's likely secret, so output can go into an issue or a
chat:

- the values of headers that carry credentials: `Authorization` (keeping
  its scheme, as `Bearer [redacted]`), `Proxy-Authorization`, `Cookie` and
  `Set-Cookie` (keeping the cookies' names and attributes), API key
  headers, and any header whose name says token, secret, password,
  session and the like;
- query parameters and form fields with such names, and `key`, `sig`,
  `code`, `auth`, `pwd` (so OAuth codes, in redirects too);
- JSON fields with such names, and `auth`, `pwd` and `pin`, in bodies,
  also in JSON escaped in a string (as GraphQL variables often are), and
  numbers that are passwords or PINs;
- passwords in URLs, as in `postgres://user:[redacted]@host`;
- tokens of well-known kinds wherever they appear: bearer tokens, JWTs, AWS
  access keys, GitHub, GitLab, Grafana, Slack (and its webhook URLs),
  Stripe, Google, OpenAI, Anthropic, npm, Hugging Face and SendGrid keys,
  webhook signing secrets, and private keys.

It works on what snoopy decodes, in text, `--brief`, JSON and HAR. It can't
be combined with `--hex` or `--pcap`, which show data as sent: there,
HTTP/2's and HTTP/3's headers are compressed, and can't be masked
reliably. A secret split across calls is masked too, but as calls are
printed as they come, the start of a token in the earlier call shows if
it's too short to be recognized there on its own (HAR, written at the end,
masks whole bodies). It catches what's recognizable, not everything a
program might consider secret, so read output before sharing it anyway.

## Java

Java programs whose TLS is native (Netty's tcnative, Conscrypt) are traced
like any other program. Java's own TLS, SunJSSE, has no native library to
attach to, so with `--java` snoopy loads a small agent into the JVM given
with `--pid`, which reports what `SSLSocket` and `SSLEngine` read and wrote
(through `java.net.http.HttpClient` too):

```sh
sudo snoopy --java --pid "$(pgrep -f my-service.jar)"
```

With `--comm`, the JVM must also match the process name or executable
prefix. A mismatched explicit PID fails before the agent is installed.
Snoopy sessions sharing the same procfs coordinate access to each JVM.
Stop the first session before starting another. If that JVM has already
loaded an older agent, restart it to pick up the updated hooks.

The agent is two jars, `snoopy-agent.jar` and `snoopy-hooks.jar`, built
into snoopy, also from `go install`. They're also in the release archives,
in the image (at `/usr/share/snoopy/java`) and attached to each release on
their own, with checksums; snoopy uses jars next to it, or in
`--java-agent`'s directory, before its own, for an agent built with
`java/build.sh` (JDK 21 or later, into `java/out`).

This is experimental: tested with HotSpot 17, 21 and 25 on Linux (x86-64
and arm64), for JVMs of any user on the host or in containers (Docker, a
user namespace as in rootless containers), with `SSLSocket`, `HttpClient` over
HTTP/1.1 and HTTP/2, gRPC's framing over HTTP/2, `SSLEngine` with heap,
direct, sliced, read-only, gathered and scattered buffers, and connections
on virtual threads. As with any program, an HTTP/2 connection that was open
before snoopy started shows its frames and bodies but not its headers. The JVM needs attaching left on, which it is by default
(`-XX:+DisableAttachMechanism` turns it off; snoopy checks before
signalling it), and a writable `/tmp`, where it makes its attach socket and
snoopy puts the agent's jars (`/tmp/.snoopy-java-*`, kept for later runs);
a container with a read-only root needs a tmpfs there. For a container,
give `--pid` the JVM's PID as the host sees it. The agent can't be unloaded: when snoopy stops, it tells
every agent it loaded to stop capturing, which then stays in the JVM, idle,
until it exits. That takes 3 seconds at most; a second Ctrl-C exits at
once, leaving the agents capturing for no one until a later `snoopy
--java` stops them. `SSLEngine` calls have no socket, so they show no
addresses: `--host` and `--port` leave them out, and snoopy warns that it
does and says how many it left out when it stops.

## Containers and Kubernetes

Run snoopy on the host, or in a privileged container that shares the host's
PID namespace, so it can see other containers' processes and their files
through `/proc`. Each release has an image with just the binary and the
Java agent's jars, for amd64 and arm64. Its tag is the release's version
without the `v`; `latest`, the default, is the newest release:

```bash
docker run --rm -it --privileged --pid=host ghcr.io/tks98/snoopy --brief
docker run --rm -it --privileged --pid=host ghcr.io/tks98/snoopy:2.9.1 --comm curl
```

Images of releases after 2.9.1 have attested build provenance, which
`gh attestation verify oci://ghcr.io/tks98/snoopy:VERSION --repo
tks98/snoopy` checks.

In a container, snoopy finds the host's TLS libraries through
`/proc/1/root`, and other containers' through their processes, so it traces
programs on the host and in containers alike.

`--container` takes a container's ID or a prefix of it (`docker ps` shows
12 digits), and can be repeated. `--container ID=NAME` shows NAME for that
container's events: after `container` in text, before the process in
`--brief`, and as `container_name` in JSON. Kubernetes' form,
`containerd://<id>`, is accepted as it is.

On Kubernetes, that's a pod with `hostPID: true` and a privileged container,
on the node to trace, which `kubectl snoopy POD` makes for you: see
[kubernetes.md](kubernetes.md).

## Overhead

Each traced TLS call costs the calling program a few microseconds. Without
`--comm`, `--pid` or `--container`, other programs using a library snoopy is attached to
(the system's OpenSSL) pay for its probes too, a few microseconds per call,
because they're on the library's file; with them, only the processes
selected do. Text output keeps up with tens of thousands of calls
a second; beyond that, the ring buffer that carries captured data to snoopy
fills, and calls are lost, which snoopy warns about as it happens (see
Troubleshooting). [performance.md](performance.md) has the measurements.

## Troubleshooting


**`sudo snoopy` says command not found** after `go install`: `sudo` doesn't
search Go's bin directory. Copy the binary to one it does search, once:
`sudo install "$(go env GOPATH)/bin/snoopy" /usr/local/bin/`.

**Nothing from a browser, or HTTP/2 frames without headers.** Browsers keep
connections open for minutes, and snoopy can't decode the headers of a
connection that started before it did, nor see Firefox's HTTP/3 from before
then. Restart the browser, or open a site it hasn't connected to yet. Also
check the startup lines: a browser outside the usual install locations is
only attached to once it's running, and a warning says if a build can't be
traced.

**`--pid` shows nothing.** The process may not be the one doing the TLS:
browsers and many servers hand it to another process. snoopy follows the
processes the given one starts, so use the parent's PID, or `--comm`.

**Too much output.** Use `--brief`, narrow it down with `--comm`, `--host`
and `--port`, or stop after a number of calls with `--count`.

**`the ring buffer was full, so N calls were lost, whole or in part`.**
The BPF program writes what it captures to a ring buffer of 16 MiB, which
snoopy reads, and a call that doesn't fit is lost: snoopy fell behind, in
a burst of calls or because printing them takes longer than they take to
make (text and JSON take the most; a terminal, or a program reading
`snoopy | less` slowly, holds it up further). The traced programs aren't
slowed down for it. snoopy says so within a second of the first loss, then
at most every 5 seconds while it goes on, and the total when it stops; in
JSON mode too, on stderr, so that stdout stays one object per call. A
larger `--buffer-size` (such as `64M`) rides out longer bursts; `--comm`,
`--pid` or `--container` traces fewer calls; `--brief`, or `--quiet` with
`--pcap`, keeps up with more. A call that lost its end is shown, marked
`[incomplete]` (`incomplete` in JSON). One lost whole leaves a gap in its
connection that snoopy can't see: decoding the connection's HTTP/2 or
HTTP/3 may stop, with a note that lost calls may be why, and an HTTP/2
connection's later headers can come out wrong, since HPACK builds up its
table across the connection.

**Hex dumps instead of HTTP.** The data isn't HTTP that snoopy can follow: a
different protocol, or a connection it joined partway through.

**The first start takes a few seconds.** snoopy analyzes Chromium-based
browsers it finds to locate their TLS functions, and says so while it does.
The result is cached by build ID, in `/root/.cache/snoopy` when run with
`sudo`.

**`run snoopy as root, or with CAP_BPF, CAP_PERFMON, CAP_SYS_RESOURCE and
CAP_SYS_PTRACE`.** It loads an eBPF program, which needs them (see
[Requirements](../README.md#requirements)).

**`permission denied inspecting 1 process (name[pid])`.** snoopy couldn't
read that process's memory map, so TLS libraries and Go programs only it
uses aren't traced. As root that's usually a process another security
policy protects, or one in a user namespace snoopy isn't in; if it's one
you meant to trace, give its file to `--lib`.

**`local:?` or `peer:?` instead of an address.** snoopy didn't learn which
socket the call was for. Programs that do their own socket I/O around their
TLS library, such as Node.js and .NET, don't tell it, nor does Java's
`SSLEngine`; `--host` and `--port` leave such calls out, and say how many
when snoopy stops.

## Upgrading from 1.x


Version 2 replaces the BCC-based implementation, which needed BCC and kernel
headers at runtime and no longer builds against current BCC releases.

- `--json` now prints one compact object per line. Fields were renamed:
  `elapsed_time` → `latency_ns`, `message_size` → `size`,
  `tls_content` → `data` or `data_base64`. `result` was removed.
- `--pid` now restricts tracing to that process and the processes it starts.
  In 1.x it printed every process's events.
- `--comm` matches the processes whose name starts with the given name.
- The Go module path is `github.com/tks98/snoopy/v2`.
- The binary no longer needs to run from the repository directory.
