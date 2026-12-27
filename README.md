# io-protocol

CLOS **object streams** for [cl-stack](https://github.com/egao1980/cl-stack) — Java `ObjectInput` / `ObjectOutput` shape: **`prin1`** out, a **safe reader** in.

Nick: **`stack-io`**. OCI: `ghcr.io/egao1980/cl-systems/io-protocol:0.3.0`

Format codecs live in [`serdes-protocol`](https://github.com/egao1980/serdes-protocol); `read-object` uses its safe S-expression reader (`sexp-protocol:safe-read-sexp`).  
**Cookbook:** [io.md](https://github.com/egao1980/cl-stack/blob/main/docs/cookbooks/io.md) · Brief: [io.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/io.md).

```lisp
(asdf:load-system "io-protocol")

(with-output-to-string (raw)
  (let ((out (stack-io:make-object-output-stream raw)))
    (stack-io:write-object out '(:a 1))
    (stack-io:write-object out "hi")))
;; ⇒ "(:A 1) \"hi\" "

(with-input-from-string (raw "(:A 1) \"hi\"")
  (let ((in (stack-io:make-object-input-stream raw)))
    (list (stack-io:read-object in)
          (stack-io:read-object in)
          (stack-io:read-object in))))
;; ⇒ ((:A 1) "hi" :EOF)
```

Binary streams use the same printed text as UTF-8.

**`read-object` is safe on untrusted input** *(0.3.0)*. It never evaluates (`#.` is refused) and never interns. Symbols read as `NIL`, `T`, keywords that already exist in the image, and the symbols given to `make-object-input-stream :symbols`. Anything else (another symbol, `pkg::name`, `#.`, `#S`, `#+`, backquote, bad syntax, input that ends inside an object) signals `io-read-error`.

```lisp
(stack-io:make-object-input-stream raw :symbols '(my-app:start my-app:stop))
```

- 0.2.0 used plain `read`: `#.` ran code and any symbol was interned. Code that read its own symbols back must now list them in `:symbols`.
- End of input inside an object is now `io-read-error` (0.2.0: `:eof` on character streams).
- Since 0.3.1 both readers return `:eof` after trailing whitespace or complete comments, including nested `#| … |#` comments. An unfinished comment signals `io-read-error`.
- Binary streams decode UTF-8 as the reader requests characters. A socket peer can send a list or quoted string and wait for a reply without sending a newline. A bare number or symbol still needs a delimiter or EOF. Ill-formed octets read as U+FFFD.


## io-socket: deadline-bounded socket streams

System **`io-socket`** (nick **`stack-io-socket`**), same repo, own version. Depends on io-protocol, ip-protocol, atomic-protocol (0.2.0+, the waiter counts; 0.13.1), event-protocol (0.10.0+, cancel tokens; 0.18.0), usocket (0.9.0.4+, the egao1980 fork: its exported socket constructors), trivial-gray-streams and babel; no cffi (SBCL uses sb-alien, CCL `external-call`, ECL `c-inline`, ABCL java.nio). Tested on SBCL (Linux, macOS, Windows) and on CCL, ECL and ABCL (Linux); Miser by hand (0.1.0 on macOS: 65 of 78 tests; 0.13.0 on Windows, fork d43e4d2: 70 of 88, the TLS tests among them; no Unix sockets or multicast yet). OCI: `ghcr.io/egao1980/cl-systems/io-socket:0.18.1`.

Host names and address literals *(0.11.0)*: a string with a colon, or only digits and dots, is an address literal, parsed strictly by ip-protocol (`"1.2.3.999"`, `"1..2.3"`, `"010.1.1.1"` signal `io-socket-error`). Any other string is looked up, whatever its length (0.10.x took 4- and 16-character names such as `"t.co"` for octet vectors). A failed lookup signals `io-socket-error` with the usocket condition as `io-socket-error-cause`, on every Lisp. A write to a closed or shut stream signals `io-socket-error` at once, not at the next flush.

A binary Gray stream with 64 KiB input and output buffers over a **non-blocking** socket. Every wait ends at the earlier of the stream's idle window and the thread's absolute deadline. Sockets are wrapped the same way on every OS, so there is one code path and one set of conditions.

```lisp
(asdf:load-system "io-socket")

(let ((s (stack-io-socket:socket-connect "127.0.0.1" 6379
                                         :connect-timeout 5
                                         :read-timeout 2    ; idle window
                                         :write-timeout 2)))
  (unwind-protect
       (stack-io-socket:with-io-deadline (10)   ; the whole exchange, absolute
         (write-sequence request s)
         (force-output s)
         (read-sequence reply s))
    (close s)))
```

| API | |
|-----|--|
| `socket-connect host port &key connect-timeout read-timeout write-timeout (nodelay t)` | TCP connect → `deadline-stream`. Timeouts in seconds or NIL (no bound). |
| `wrap-socket usocket &key read-timeout write-timeout` | Wrap a connected `usocket:stream-usocket`. Do no further I/O on its own stream. |
| `deadline-stream-socket` / `deadline-stream-fd` | The usocket and the OS descriptor (SBCL; NIL elsewhere). |
| `deadline-stream-peer-host` / `deadline-stream-peer-port` | The peer's address, an octet vector (4 for IPv4, 16 for IPv6, network order, as the kernel reports it), and its port. `socket-connect`: the server; `socket-accept`: the client. Read once when the stream is made, so still there after `close`. NIL for Unix-domain sockets and named pipes (and if the lookup failed). For a `tls-stream`, ask its `tls-stream-raw`. *(0.14.0)* |
| `deadline-stream-read-timeout` / `-write-timeout` | `setf`-able idle windows. |
| `read-byte`, `read-sequence`, `write-byte`, `write-sequence`, `listen`, `finish-output`, `force-output`, `clear-output` | Gray methods. Large `read-sequence`/`write-sequence` on an octet vector go straight to the socket. |
| `deadline-stream-buffered-input stream` | Octets already read from the socket into the stream's input buffer and not yet consumed (0 once closed). Never blocks. *(0.4.0)* |
| `deadline-stream-pending-input stream` | → `(values total kernel)`: buffered input plus the octets the kernel holds on the descriptor (`FIONREAD`; macOS `SO_NREAD`; Windows `ioctlsocket FIONREAD`). It falls only as octets are consumed, so a `listen` or read that fills the buffer does not hide them. Outside SBCL → `(values buffered nil)`. Never blocks. *(0.4.0)* |
| `wait-readable stream &key timeout` | T once an octet (or EOF) can be read, NIL when TIMEOUT or `*io-deadline*` passes. Never signals. |
| `close stream &key abort` | Flushes within the write timeout (else `io-close-timeout`; the socket is closed anyway). `:abort t`, or a failed flush, resets the connection (SO_LINGER 0) so close never waits. A thread waiting on the stream is woken first (see `deadline-stream-shutdown`). |
| `deadline-stream-shutdown stream` | From any thread: `shutdown(2)` both ways and wake every waiter. A read in progress or later returns end of file once buffered octets are used up, `wait-readable` returns T, a write signals `io-socket-error`. The owner still calls `close`. Idempotent. |
| `*io-deadline*`, `with-io-deadline (seconds)`, `call-with-io-deadline`, `io-deadline-remaining` | Absolute deadline (internal real time). Nested deadlines keep the earliest. On SBCL it also binds `sb-sys:with-deadline`. |
| `with-io-cancel (token)`, `call-with-io-cancel token thunk` | An event-protocol cancel token (or NIL) for every socket call in the body: a canceled token ends the call with the token's reason. *(0.18.0)* |

### Listening *(0.5.0)*

```lisp
(stack-io-socket:with-listener (l "127.0.0.1" 0)          ; 0: the OS picks a port
  (format t "port ~a~%" (stack-io-socket:socket-listener-port l))
  (loop for s = (stack-io-socket:socket-accept l :read-timeout 30 :write-timeout 10)
        while s                                            ; NIL once the listener is closed
        do (serve s)))                                     ; S is a deadline-stream
```

Each accepted stream knows its client: `deadline-stream-peer-host` / `deadline-stream-peer-port` *(0.14.0)*. Text form through ip-protocol, for the peer and for `socket-listener-host` alike: `(ip-protocol:ip-string (ip-protocol:ip-from-octets (stack-io-socket:deadline-stream-peer-host s)))` → `"127.0.0.1"`, `"::1"` (RFC 5952).

| API | |
|-----|--|
| `socket-listen host port &key (backlog 128) (reuse-address t)` | → `socket-listener`. HOST is an IPv4 or IPv6 address or a name: the first of its addresses *(0.18.1 on CCL too)*. `0.0.0.0` takes IPv4 connections only *(0.18.1 on ABCL too, needs Java 15)*. A failure signals `io-socket-error` (`io-socket-error-cause` holds the underlying condition). On Windows REUSE-ADDRESS is ignored (SO_REUSEADDR there lets another socket take a bound port), and TCP sockets are not inherited by child processes *(0.16.1; before, a child kept the port bound)*. |
| `socket-accept listener &key timeout read-timeout write-timeout (nodelay t)` | → a `deadline-stream`, or NIL once the listener is closed. TIMEOUT and `*io-deadline*` bound the wait: `io-accept-timeout` (operation `:accept`) with `extend-deadline`. |
| `close-listener listener` | From any thread. Every waiting `socket-accept` returns NIL within milliseconds; later ones return NIL at once. Accepted streams stay open. Idempotent. |
| `with-listener (var host port &rest keys) &body` | `socket-listen`, then `close-listener` on exit. |
| `socket-listener-port` / `-host` / `-socket` / `-fd`, `open-listener-p` | Local port and address, the usocket, the descriptor (SBCL). |
| `tls-accept listener &key certificate key password cipher-list timeout (handshake-timeout 10) read-timeout write-timeout nodelay` | In `io-socket/tls` (every Lisp that loads OpenSSL, 0.13.0; SBCL only before): accept, then the server TLS handshake bounded by HANDSHAKE-TIMEOUT and `*io-deadline*` → a `tls-stream`, or NIL once closed. A failed handshake closes that connection and signals; the listener stays open. |

**Waking a waiting accept.** On Linux a `close()` of a listening descriptor does not wake a thread waiting in `poll()` or `accept()` on it. `close-listener` marks the listener closed, then wakes the waiters before it frees the descriptor: `shutdown(2)` (wakes `poll()` on Linux), one non-blocking connect to the listener itself (macOS, BSD), and on Windows a datagram to the listener's loopback wake socket. Waits also run in slices of at most 0.5 s as a fallback.

### UDP *(0.6.0; CCL, ECL, ABCL since 0.9.0; their multicast since 0.10.0)*

```lisp
(stack-io-socket:with-udp-socket (u :host "127.0.0.1" :read-timeout 2)
  (stack-io-socket:udp-send u #(1 2 3) :host "127.0.0.1" :port 5353)
  (let ((buf (make-array 1500 :element-type '(unsigned-byte 8))))
    (multiple-value-bind (count host port size) (stack-io-socket:udp-receive u buf)
      ...)))                     ; SIZE > COUNT: the datagram did not fit in BUF
```

| API | |
|-----|--|
| `udp-open &key host (port 0) connect-host connect-port family reuse-address broadcast read-timeout write-timeout` | → `udp-socket` bound to HOST:PORT (default: the wildcard of FAMILY, `:ipv4` or `:ipv6`). With CONNECT-HOST / CONNECT-PORT it is connected. |
| `udp-send socket buffer &key host port start end` | One datagram to HOST:PORT, or to the connected peer. → octets sent. A datagram too large for the path signals `io-socket-error` (EMSGSIZE). |
| `udp-receive socket buffer &key start end` | One datagram → `(values count host port size)`, or NIL once the socket is closed. The read timeout and `*io-deadline*` bound the wait: `io-read-timeout` with `extend-deadline`. |
| `udp-connect socket host port` | Connected UDP: sends need no address, only that peer's datagrams arrive. |
| `udp-close socket` | From any thread; a waiting `udp-receive` returns NIL. Idempotent. `with-udp-socket` closes for you. |
| `udp-broadcast` (`setf`-able) | SO_BROADCAST. |
| `udp-join-group socket group &key interface` / `udp-leave-group` | Multicast membership. IPv4: INTERFACE is a local address; IPv6: an interface index (1 is loopback on Linux, macOS and Windows). |
| `udp-set-multicast socket &key loop ttl interface` | Outgoing multicast: deliver to local members, hop limit, outgoing interface. |
| `udp-socket-local-host` / `-local-port` / `-fd` / `-socket`, `udp-socket-read-timeout` / `-write-timeout` (`setf`-able), `udp-socket-open-p`, `udp-socket-connected-p` | |

Every receive goes into the socket's own 64 KiB buffer first, so the full size of a datagram is known on every OS. On macOS the kernel's default largest datagram is 9216 octets (`net.inet.udp.maxdgram`).

**Idle windows.** `read-timeout` and `write-timeout` measure time *without progress*: every octet received or sent restarts the window. A peer that drips one byte per 100 ms never trips a 0.5 s read timeout; `with-io-deadline` bounds the total.

**Conditions** (all exported):

- `io-timeout` is an `io-protocol:io-error` and a `stream-error`. Readers: `io-timeout-operation` (`:read`, `:write`, `:connect`, `:accept`, `:close` or `:wait`) and `io-timeout-seconds` (the idle window, or the seconds given to `with-io-deadline`). The stream is NIL for connect and accept timeouts and for foreign waits.
- Subclasses: `io-read-timeout`, `io-write-timeout`, `io-connect-timeout`, `io-close-timeout`, `io-accept-timeout` (0.5.0).
- `io-socket-error` (`io-error`, `stream-error`; `io-socket-error-code` is errno or the WSA code, `io-socket-error-cause` the wrapped condition or NIL) covers a reset, a refused connect and other socket failures.
- Restart **`extend-deadline (seconds)`**: keep waiting SECONDS more. For an idle timeout the window restarts; for the absolute deadline `*io-deadline*` moves. The function `(extend-deadline seconds &optional condition)` invokes it, like `cl:continue`. SECONDS must be a non-negative real: anything else is a `type-error` before the restart runs *(0.13.1)*; invoked interactively, the restart asks again until it gets one.

```lisp
(handler-bind ((stack-io-socket:io-read-timeout
                 (lambda (c) (when (still-patient-p) (stack-io-socket:extend-deadline 5 c)))))
  (read-byte s))
```

**Bind the `extend-deadline` handler outside `with-io-deadline`.** A deadline-stream's own timeouts (`io-read-timeout`, `io-write-timeout`, and those of an `io-socket/tls` stream, 0.3.0+) reach a handler bound anywhere. The `:wait` `io-timeout` does not: SBCL signals `sb-sys:deadline-timeout` for a wait io-socket bounds through `sb-sys:with-deadline` (a cl+ssl handshake or a raw cl+ssl stream over `deadline-stream-fd`, `sleep`, a mutex), and io-socket turns it into the `io-timeout` from inside its own handler, which `with-io-deadline` binds. While a handler runs, only the handlers bound outside it are active, so a handler bound inside `with-io-deadline` never sees the `:wait` timeout. Bind it outside:

```lisp
(handler-bind ((stack-io-socket:io-timeout
                 (lambda (c)               ; :read, :write and :wait alike
                   (when (still-patient-p) (stack-io-socket:extend-deadline 5 c)))))
  (stack-io-socket:with-io-deadline (10)
    (cl+ssl:make-ssl-client-stream (stack-io-socket:deadline-stream-fd s)
                                   :hostname host)))
```

**Stopping a waiting thread.** A reader blocked with no timeout (for example a read loop in its own thread) is released by `deadline-stream-shutdown`, or by `close` (prefer `:abort t` from a thread that is not the writer), called from another thread: it returns end of file within milliseconds on every OS. On Unix `shutdown(2)` wakes `poll()`; on Windows, where a local `shutdown()` does not wake `select()`, every wait also watches a per-stream loopback UDP socket that the shutdown sends one datagram to. No polling slices are needed in the caller.

**Cancel tokens** *(0.18.0)*. `with-io-cancel` puts an [event-protocol](https://github.com/egao1980/event-protocol) token (0.10.0+) in force for the calls of this thread:

```lisp
(let ((token (event-protocol:make-cancel-token)))
  ;; any thread, or an event loop: (event-protocol:request-cancel token)
  (stack-io-socket:with-io-cancel (token)
    (read-byte s)))          ; signals the token's reason (event-canceled by default)
```

- A waiting call ends within about 0.1 s, a call that starts later at once. Timeouts and `with-io-deadline` work as before; nested tokens all count.
- Read, accept, UDP receive and `wait-readable` leave the stream, listener or socket usable. Nothing read is lost, except what `read-sequence` had already stored.
- A canceled write leaves the stream open, but the peer may have a part of the octets. Close it (`:abort t`) unless you know what was sent.
- A canceled connect or TLS handshake closes its connection. `close` (without `:abort t`) under a canceled token signals the reason and still closes the socket.
- While a token is in force each wait is cut into 0.1 s steps; without one nothing changes.
- Not covered: host name lookup, a TCP connect in progress outside SBCL (looked at before and after it), and cl+ssl streams you make yourself on `deadline-stream-fd` (`tls-connect`, `tls-accept` and `with-tls-io` are covered).
- Use the token's own `:timeout` or `with-io-deadline` for a deadline; the first signals `event-timeout`, the second `io-timeout` with its restart.

**Single-threaded TLS on SBCL, CCL and ECL** *(0.12.0)*. Load `io-socket/tls`. Give cl+ssl the deadline stream itself and keep it wrapped. Each read and write then uses the stream's idle windows and any enclosing `with-io-deadline`. Use `with-tls-io` around one operation so cl+ssl's Lisp BIO passes the original `io-read-timeout` or `io-write-timeout` back to the caller.

```lisp
;; S is a connected deadline stream. HOST is the name to verify.
(stack-io-socket:with-io-deadline (10)
  (with-open-stream
      (tls (stack-io-socket:with-tls-io
             (cl+ssl:make-ssl-client-stream s :unwrap-stream-p nil
                                              :hostname host :verify :required)))
    (stack-io-socket:with-tls-io (read-byte tls))))
```

A timeout ends this TLS session. Close with `:abort t` and reconnect. The callback has already returned to OpenSSL when the caller gets the timeout, so `extend-deadline` is unavailable here. Passing the underlying usocket stream instead bypasses these bounds.

**Raw descriptor on SBCL.** A `deadline-stream` is not itself a TLS stream. Give cl+ssl (`cl-stack-ssl`) the raw descriptor, which is already non-blocking, and bound the handshake and later I/O with `with-io-deadline`. On SBCL, cl+ssl's waits respect `sb-sys:with-deadline`, and an expired deadline arrives as an `io-timeout` with operation `:wait` and the `extend-deadline` restart, never as a bare `sb-sys:deadline-timeout` (an earlier `sb-sys:with-deadline` of your own still signals its `deadline-timeout`):

```lisp
(stack-io-socket:with-io-deadline (10)
  (cl+ssl:make-ssl-client-stream (stack-io-socket:deadline-stream-fd s)
                                 :hostname host))
```

To keep waiting past the deadline, bind the `extend-deadline` handler outside `with-io-deadline` (see Conditions above).

Close the TLS stream, then the `deadline-stream` (cl+ssl does not close a descriptor it did not open).

**One TLS connection, two threads: `io-socket/tls`.** OpenSSL does not let two threads use one `SSL*` at once, and cl+ssl's stream has no lock: a reader thread and a writer thread sharing it over the non-blocking descriptor corrupt the connection (internal errors, bad record MACs, memory faults; io-protocol#12). A lock around cl+ssl's calls does not help either, since cl+ssl waits for the socket inside the call and a reader waiting for the peer would block every write. System **`io-socket/tls`** adds `wrap-tls`: every `SSL_read` / `SSL_write` runs under one lock and never waits, and the waits run outside it through io-socket, so the stream's read / write timeouts and `*io-deadline*` bound them (`io-read-timeout` / `io-write-timeout`, `extend-deadline`), and `deadline-stream-shutdown` of the raw stream ends them.

```lisp
(asdf:load-system "io-socket/tls")

(let ((tls (stack-io-socket:tls-connect host 443 :connect-timeout 5
                                                 :read-timeout 30 :write-timeout 10
                                                 :handshake-timeout 10)))
  ;; one reader thread and one writer thread may now use TLS concurrently;
  ;; (stack-io-socket:deadline-stream-shutdown (stack-io-socket:tls-stream-raw tls))
  ;; from any thread makes the reader see end of file; (close tls) frees the
  ;; SSL object and closes the raw stream.
  ...)
```

Client handshake *(0.15.0, io-protocol#78)*: `tls-connect` for TCP, `wrap-tls-client` for a raw stream you already have (`unix-connect`, `pipe-connect`, STARTTLS after plain text). Both pick the transport as `tls-accept` does, on every Lisp.

**Two transports** *(0.13.0, io-protocol#72; before, `tls-stream` and `tls-accept` existed on SBCL only)*. `wrap-tls` picks by the raw stream:

- **Descriptor** (`deadline-stream-fd` is set: SBCL sockets). The SSL object reads and writes the non-blocking descriptor; a thread that gets `WANT_READ` / `WANT_WRITE` waits for the descriptor.
- **Memory BIOs** (no descriptor: CCL, ECL, Miser; Windows named pipes on SBCL). The handshake runs through cl+ssl's Lisp BIO on the raw stream; `wrap-tls` then gives the SSL object two memory BIOs, and ciphertext moves between them and the raw stream with the raw stream's own bounded reads and writes. One thread at a time reads the transport and one writes it, neither under the SSL lock, so a reader waiting for the peer never blocks the writer. Ciphertext a timed-out write leaves is kept and sent by the next write, flush or `close`. A transport that ends or fails while the SSL object waits for input is reported as OpenSSL's socket BIO reports it: `SSL_ERROR_SYSCALL`, a ragged end of file or a `tls-io-error` whose queue holds the transport error's text.

`tls-accept` makes the handshake the same way, so server code is the same on every Lisp.

| API (`io-socket/tls`) | |
|-----|--|
| `wrap-tls ssl-stream raw` | → `tls-stream`, a binary Gray stream. SSL-STREAM is a cl+ssl client or server stream just made over `(deadline-stream-fd raw)`, or, where RAW has no descriptor, over RAW itself (`:unwrap-stream-p nil`, inside `with-tls-io`); use only the `tls-stream` afterwards. |
| `wrap-tls-client raw &key hostname verify alpn-protocols certificate key password cipher-list method (handshake-timeout 10) strict-eof` | *(0.15.0)* The client TLS handshake on RAW, a `deadline-stream`, → `tls-stream`. The cl+ssl options go to `make-ssl-client-stream`; one not given is not passed (cl+ssl's default, `:verify :required` included). HANDSHAKE-TIMEOUT and `*io-deadline*` bound it (`io-timeout`). A failed handshake signals `tls-handshake-error`. Any failure after the argument checks closes RAW. |
| `wrap-tls-server raw &key certificate key password cipher-list (handshake-timeout 10) strict-eof` | *(0.17.0)* The server TLS handshake on RAW, a `deadline-stream` from `socket-accept` or `wrap-socket`, → `tls-stream`. For a server that accepts in one thread and makes each handshake in the connection's own; `tls-accept` is `socket-accept` plus this. Errors, timeouts and closing RAW as `wrap-tls-client`. |
| `tls-connect host port &key connect-timeout read-timeout write-timeout (nodelay t)` + the keys of `wrap-tls-client` | *(0.15.0)* `socket-connect`, then `wrap-tls-client`. HOSTNAME defaults to HOST unless HOST is an IP literal or an octet vector. A failure after the connect closes the socket. |
| `tls-stream-raw` / `tls-stream-ssl-stream` | The `deadline-stream` and the wrapped cl+ssl stream. |
| `close tls &key abort` | Flush (unless ABORT), one `close_notify` without waiting for the peer's (it waits, within the close timeout, for a full send buffer), free the `SSL*`, close RAW. A waiting reader reads end of file. |
| `tls-close-notify tls` | *(0.13.0)* A TLS half close: flush, then `close_notify`, within the write timeout and `*io-deadline*`. The peer reads a clean end of file; TLS takes no more output (a write signals `tls-error`) and still reads what the peer sends. `close` frees it as before. A second call sends nothing. |
| `wrap-tls … &key strict-eof`, `tls-accept … &key strict-eof` | *(0.7.0)* How a peer that closes without `close_notify` (a ragged EOF) reads: NIL (default, `*tls-strict-eof*`) end of file; T `tls-ragged-eof-error`. |
| `tls-stream-ragged-eof-p tls` | *(0.7.0)* True once the peer closed without `close_notify`. |

At most one reader thread and one writer thread at a time. The handshake itself is cl+ssl's (single thread; on a descriptor bounded by `with-io-deadline` on Unix, on the raw stream by its timeouts and `with-io-deadline` everywhere). The SSL calls after it go through cl-stack-ssl's SSL I/O surface (3.5.9.5+; the memory BIOs 3.5.9.20), with no cl+ssl internals; an SSL failure other than end of file signals `cl-stack-ssl:ssl-io-error`.

**TLS conditions** *(0.7.0, io-protocol#27).* Every TLS failure is an `io-socket-error` (so an `io-protocol:io-error` and a `stream-error`) with the SSL condition as `io-socket-error-cause`:

- `tls-error`: the root.
- `tls-io-error`: `SSL_read` / `SSL_write` failed (a reset, a bad record). Also a `cl-stack-ssl:ssl-io-error` with its slots, so 0.6.0 handlers still match.
- `tls-ragged-eof-error` (a `tls-io-error`): the peer closed the TCP connection without `close_notify`. Many clients close this way (Python's `ssl`, curl on abort, browsers). By default this reads as end of file, as Python's `ssl` (`suppress_ragged_eofs=True`) and `http-backend-async` do; `tls-stream-ragged-eof-p` tells it apart from a clean close. With `:strict-eof t` (or `*tls-strict-eof*` true) it signals, with restart `continue`: read end of file.
- `tls-handshake-error`: a handshake failed: `tls-accept`'s (a client that does not speak TLS, trusts another CA, …) or, *(0.15.0)*, `wrap-tls-client`'s / `tls-connect`'s (a server that does not speak TLS, a certificate `:verify` refuses, …). The connection is closed, a listener stays open. Timeouts stay `io-timeout`s.

```lisp
(let ((tls (stack-io-socket:tls-accept l :certificate crt :key key :strict-eof t)))
  (handler-bind ((stack-io-socket:tls-ragged-eof-error
                   (lambda (c) (log-cut-short c) (continue c))))
    (loop for b = (read-byte tls nil) while b collect b)))
```

### Unix-domain sockets and Windows named pipes *(0.8.0; Unix sockets on CCL, ECL, ABCL since 0.9.0)*

```lisp
(stack-io-socket:with-unix-listener (l "/tmp/app.sock" :mode #o600)
  (let ((s (stack-io-socket:socket-accept l :timeout 5 :read-timeout 5)))
    (stack-io-socket:socket-peer-credentials s)   ; → (:pid 4242 :uid 501 :gid 20)
    (read-byte s)))

(with-open-stream (c (stack-io-socket:unix-connect "/tmp/app.sock" :connect-timeout 2))
  (write-byte 7 c) (force-output c))
```

| API | |
|-----|--|
| `unix-connect path &key connect-timeout read-timeout write-timeout abstract` | → `deadline-stream` over AF_UNIX. A missing path or no listener: `io-socket-error`. A full backlog (Linux) is retried until `connect-timeout` or `*io-deadline*`: `io-connect-timeout` *(0.16.0 on CCL and ABCL; ECL still waits)*. |
| `unix-listen path &key backlog mode (unlink-stale t) abstract` | → `socket-listener`; `socket-accept`, `tls-accept`, `close-listener` work as for TCP. A stale socket file (nobody answers) is replaced; a live listener or a file that is not a socket is never touched. The liveness check connects once, so a live listener sees one connection that closes at once. MODE: permission bits, set before `listen()`. `close-listener` removes the file it made. |
| `with-unix-listener (var path &rest keys) &body` | `unix-listen`, then `close-listener`. |
| `socket-listener-path` | The path, abstract name or pipe name; NIL for TCP. `socket-listener-port` / `-host` are NIL on those listeners. |
| `socket-peer-credentials stream` | Plist of what the OS reports: Linux `SO_PEERCRED` (`:pid :uid :gid`), macOS `getpeereid` + `LOCAL_PEERPID` (`:pid :uid :gid`), BSD `getpeereid` (`:uid :gid`), Windows `SIO_AF_UNIX_GETPEERPID` / named pipes `GetNamedPipe*ProcessId` (`:pid`). A stream that is not AF_UNIX (checked with `getsockname`) signals `io-socket-error` on every OS *(0.8.1; before, macOS gave `(:uid 0 :gid 0)` for TCP)*. |
| `pipe-listen name &key instances buffer-size (reject-remote t) message` | Windows named pipe server (`"svc"` = `\\.\pipe\svc`) → `pipe-listener` for `socket-accept`. A taken name: `io-socket-error`. MESSAGE: message-type pipe, one message per flush (Python `multiprocessing.connection` clients need it). |
| `pipe-connect name &key connect-timeout read-timeout write-timeout` | → `deadline-stream` over the pipe; waits while all instances are busy. |
| `tls-stream-info tls` | *(io-protocol#31)* `(:version "TLSv1.3" :cipher "TLS_AES_256_GCM_SHA384" :group "X25519MLKEM768")`, read under the stream's lock; NIL once closed. Needs cl-stack-ssl 3.5.9.9. |

Per OS:

- **Linux**: abstract names with `:abstract t` or a leading NUL (Python's spelling); no file, no MODE.
- **macOS / BSD**: paths up to 103 octets; `close-listener` wakes accept with one connect to the path.
- **Windows** (10 1803+): AF_UNIX through a small sb-bsd-sockets class (SBCL leaves it out there); MODE is ignored (the file takes its directory's ACL). Named pipes use overlapped `ReadFile` / `WriteFile` / `ConnectNamedPipe`, waits on the I/O event plus a wake event (`deadline-stream-shutdown`, `close-listener`) in slices of at most 1 s, `CancelIoEx` on timeout. TLS runs over a pipe through memory BIOs *(0.13.0; before, it needed a socket descriptor)*.
- Other Lisps *(0.9.0)*: CCL `make-socket :address-family :file`, ECL sb-bsd-sockets `local-socket`, ABCL java.nio `SocketChannel` / `ServerSocketChannel` on a `UnixDomainSocketAddress` (Java 16+). Same stale-file rules and MODE (CCL applies MODE right after `listen()`: its `make-socket` binds and listens in one call). No abstract names (`io-unimplemented`). Named pipes are SBCL only (Windows).

Per Lisp:

| | UDP | Unix sockets | `socket-peer-credentials` | Named pipes | Multicast |
|--|--|--|--|--|--|
| SBCL | yes | yes (+ abstract on Linux, Windows AF_UNIX) | `:pid :uid :gid` (per OS, above) | Windows | yes |
| CCL | yes | yes | Linux `SO_PEERCRED`, macOS `getpeereid` + `LOCAL_PEERPID`: `:pid :uid :gid` | no | yes *(0.10.0)*: `setsockopt` through `external-call` |
| ECL | yes, IPv4 only (sb-bsd-sockets datagram socket; IPv6 → `io-unimplemented`) | yes | Linux `SO_PEERCRED` `:pid :uid :gid`; BSD/macOS `getpeereid` `:uid :gid` | no | IPv4 *(0.10.0)*: `setsockopt` through `c-inline` |
| ABCL | yes | yes (Java 16+) | `(:user name :group name)`: Java's `SO_PEERCRED` gives names, not numbers | no | yes *(0.10.0)*: java.nio `DatagramChannel.join` → `MembershipKey`, `setOption(IP_MULTICAST_*)` |
| Miser *(0.12.1)* | yes; `SO_BROADCAST` through `miser-socket:socket-option` | no (`io-unimplemented`) | TCP: `io-socket-error`; no Unix sockets | no | no (`io-unimplemented`) |

Cross-checked against Python `socket.AF_UNIX` and `multiprocessing.connection` (AF_UNIX, AF_PIPE) in the tests, through `uv` when it is on PATH.

### Mechanism per platform

| Platform | Reads / writes | Waits |
|----------|----------------|-------|
| SBCL, Linux / macOS | non-blocking `recv` / `send` (sb-alien; `MSG_NOSIGNAL` on Linux, `SO_NOSIGPIPE` on macOS) | `sb-sys:wait-until-fd-usable` with the remaining time |
| SBCL, Windows | Winsock `recv` / `send` with an `int` result and `WSAGetLastError` | Winsock `select()` for readable, writable (connect: writable or failed) plus the stream's loopback wake socket, in slices of at most 1 s so the thread stays interruptible. `usocket:wait-for-input` is never used. |
| CCL | the usocket stream | reads: `ccl:stream-input-timeout` set to the remaining time per call; writes *(0.18.2)*: non-blocking `send(2)` and `poll(2)` on the descriptor (Windows: `stream-output-timeout`) |
| ABCL *(0.9.0)* | the socket's java.nio channel, non-blocking (`SocketChannel.read` / `write`), octets copied in bulk through a 64 KiB ByteBuffer for each direction *(0.16.2)* | a java.nio `Selector`, in slices of at most 0.2 s |
| ECL | the descriptor: non-blocking `recv` / `send` (`c-inline`) | `poll(2)` in 0.2 s slices |
| Miser *(0.12.1)* | the usocket stream | reads: `usocket:wait-for-input`; writes: `SO_SNDTIMEO` set to the remaining time per call (`miser-socket:socket-option :send-timeout`) |
| others | the usocket stream | reads: `usocket:wait-for-input`; **writes are unbounded** |
| UDP outside SBCL *(0.9.0)* | a usocket datagram socket (ECL *(0.9.1)*: non-blocking `recvfrom` through `c-inline`; CCL and ABCL *(0.10.0)*: opened by io-socket in the address's own family) | `usocket:wait-for-input` in slices of at most 0.1 s (`udp-close` is seen within one) |

### Limits

- On Lisps other than SBCL, CCL, ECL, ABCL and Miser, writes and `close`'s flush are not bounded, and `with-io-deadline` bounds only deadline-stream reads.
- On Miser (and CCL on Windows) a write that times out may have sent part of the data; the count is unknown, so `extend-deadline` can send octets twice. CCL elsewhere goes on where it stopped *(0.18.2, #109)*. On Miser `SO_SNDTIMEO` bounds each `send(2)`, so a peer that drains slowly can stretch one write past the remaining time.
- `with-io-deadline` bounds foreign waits (cl+ssl, mutexes) on SBCL only. Inside a deadline-stream wait an outer `sb-sys:with-deadline` set by someone else is not consulted; only the stream's windows and `*io-deadline*` are.
- `wrap-socket` does not see octets already buffered in the usocket's own stream.
- A handler for `extend-deadline` bound inside `with-io-deadline` does not see the `:wait` `io-timeout` (SBCL waits bounded through `sb-sys:with-deadline`); bind it outside.
- After `close` from another thread the descriptor is freed; a waiter woken by it returns end of file even if its next system call fails on the closed descriptor. Prefer `deadline-stream-shutdown` from the other thread and `close` from the owner.
- Windows: if the per-stream wake socket cannot be created, a shutdown wakes a waiter at the next 1 s `select()` slice.
- `io-socket/tls` loads on every Lisp that loads OpenSSL *(0.13.0)*, ABCL included *(0.16.0, cl-stack-ssl 3.5.9.28)*. On the memory-BIO transport a handshake timeout (`tls-accept`, or cl+ssl inside `with-tls-io`) has no `extend-deadline` restart, and a `tls-stream`'s waits are as prompt as the raw stream's on that Lisp (see Mechanism per platform; a write is bounded only where the raw stream's writes are).
- UDP outside SBCL *(0.9.0)*: `reuse-address` is set before bind (CCL and ABCL since 0.10.0, ECL since 0.16.0); on a Lisp with only usocket's datagram socket it signals `io-unimplemented` *(0.16.0)*; ABCL multicast needs an interface: with none given, `udp-join-group` takes the first one that is up and does multicast (loopback only when there is no other); ECL multicast is IPv4 only, as its UDP; `udp-connect` on an open socket re-opens it on the same local port, connected (datagrams already queued are dropped); ECL: IPv4 only for UDP, TCP connect and TCP listen; an IPv6 address signals `io-unimplemented` *(0.10.1; 0.10.0 gave `io-socket-error`)*. On SBCL a receive on a connected UDP socket outside Linux may take up to 0.5 s to notice `udp-close`.
- Outside SBCL `deadline-stream-pending-input` has no kernel count: it pulls what is readable into the stream's buffer and returns `(values buffered nil)`.
- usocket 0.8.9 gaps met on the way (worked around here): ABCL `wait-for-input` with a timeout under 1 ms waits forever; ABCL and ECL have no `:broadcast` socket option and CCL reads it back wrong; CCL and ABCL open every datagram socket as a dual-stack IPv6 one, even for an IPv4 address, so IPv4 multicast options fail on macOS (0.10.0 opens it in the address's own family); no multicast API on any Lisp; CCL's `socket-connect` tries an IPv6 socket, then an IPv4 one, so a refused `::1` came back as `ns-host-not-found-error` with no code (0.10.1 connects in the address's own family: `connection-refused-error`, code ECONNREFUSED); ECL's timed `socket-connect` fails with EINVAL, it cannot open an unconnected datagram socket, its `socket-receive` leaves the datagram queued (each receive returns the first one again), and its socket streams block on a deaf peer (writes and `close`).
- Per-call overhead: a byte-at-a-time `read-byte` goes through Gray-stream dispatch (about 3.5× usocket's fd-stream per call on SBCL), which disappears behind syscalls in request/response traffic (1.08×) and is absent from `read-sequence` (bulk ≤ 1×). On ABCL 1.9.3 (macOS arm64) bulk reads run at 168 MiB/s and bulk writes at 183 *(0.16.2; 19 and 8 before)*, as usocket's stream. Run `cl-repo test --system io-socket/bench` for numbers.

## License

MIT — see [LICENSE](LICENSE).
