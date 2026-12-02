# io-protocol

CLOS **object streams** for [cl-stack](https://github.com/egao1980/cl-stack) — Java `ObjectInput` / `ObjectOutput` shape with default **`prin1` / `read`**.

Nick: **`stack-io`**. OCI: `ghcr.io/egao1980/cl-systems/io-protocol:0.2.0`

**No serdes dependency.** Format codecs live in [`serdes-protocol`](https://github.com/egao1980/serdes-protocol).  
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

Binary streams use the same printed text via Babel UTF-8.


## io-socket: deadline-bounded socket streams

System **`io-socket`** (nick **`stack-io-socket`**), same repo, own version. Depends on io-protocol, usocket and trivial-gray-streams; no cffi (SBCL uses sb-alien). OCI: `ghcr.io/egao1980/cl-systems/io-socket:0.2.1`.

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
| `deadline-stream-read-timeout` / `-write-timeout` | `setf`-able idle windows. |
| `read-byte`, `read-sequence`, `write-byte`, `write-sequence`, `listen`, `finish-output`, `force-output`, `clear-output` | Gray methods. Large `read-sequence`/`write-sequence` on an octet vector go straight to the socket. |
| `wait-readable stream &key timeout` | T once an octet (or EOF) can be read, NIL when TIMEOUT or `*io-deadline*` passes. Never signals. |
| `close stream &key abort` | Flushes within the write timeout (else `io-close-timeout`; the socket is closed anyway). `:abort t`, or a failed flush, resets the connection (SO_LINGER 0) so close never waits. |
| `*io-deadline*`, `with-io-deadline (seconds)`, `call-with-io-deadline`, `io-deadline-remaining` | Absolute deadline (internal real time). Nested deadlines keep the earliest. On SBCL it also binds `sb-sys:with-deadline`. |

**Idle windows.** `read-timeout` and `write-timeout` measure time *without progress*: every octet received or sent restarts the window. A peer that drips one byte per 100 ms never trips a 0.5 s read timeout; `with-io-deadline` bounds the total.

**Conditions** (all exported):

- `io-timeout` is an `io-protocol:io-error` and a `stream-error`. Readers: `io-timeout-operation` (`:read`, `:write`, `:connect`, `:close` or `:wait`) and `io-timeout-seconds` (the idle window, or the seconds given to `with-io-deadline`). The stream is NIL for connect timeouts and for foreign waits.
- Subclasses: `io-read-timeout`, `io-write-timeout`, `io-connect-timeout`, `io-close-timeout`.
- `io-socket-error` (`io-error`, `stream-error`; `io-socket-error-code` is errno or the WSA code) covers a reset, a refused connect and other socket failures.
- Restart **`extend-deadline (seconds)`**: keep waiting SECONDS more. For an idle timeout the window restarts; for the absolute deadline `*io-deadline*` moves. The function `(extend-deadline seconds &optional condition)` invokes it, like `cl:continue`.

```lisp
(handler-bind ((stack-io-socket:io-read-timeout
                 (lambda (c) (when (still-patient-p) (stack-io-socket:extend-deadline 5 c)))))
  (read-byte s))
```

**TLS.** io-socket is not a TLS stream. Give cl+ssl (`cl-stack-ssl`) the raw descriptor, which is already non-blocking, and bound the handshake and later I/O with `with-io-deadline`. On SBCL, cl+ssl's waits respect `sb-sys:with-deadline`, and an expired deadline arrives as an `io-timeout` with operation `:wait` and the `extend-deadline` restart, never as a bare `sb-sys:deadline-timeout` (an earlier `sb-sys:with-deadline` of your own still signals its `deadline-timeout`):

```lisp
(stack-io-socket:with-io-deadline (10)
  (cl+ssl:make-ssl-client-stream (stack-io-socket:deadline-stream-fd s)
                                 :hostname host))
```

Close the TLS stream, then the `deadline-stream` (cl+ssl does not close a descriptor it did not open).

### Mechanism per platform

| Platform | Reads / writes | Waits |
|----------|----------------|-------|
| SBCL, Linux / macOS | non-blocking `recv` / `send` (sb-alien; `MSG_NOSIGNAL` on Linux, `SO_NOSIGPIPE` on macOS) | `sb-sys:wait-until-fd-usable` with the remaining time |
| SBCL, Windows | Winsock `recv` / `send` with an `int` result and `WSAGetLastError` | Winsock `select()` for readable, writable (connect: writable or failed), in slices of at most 1 s so the thread stays interruptible. `usocket:wait-for-input` is never used. |
| CCL | the usocket stream | `ccl:stream-input-timeout` / `stream-output-timeout` set to the remaining time per call |
| ECL, others | the usocket stream | reads: `usocket:wait-for-input`; **writes are unbounded** |

### Limits

- On ECL and other non-SBCL, non-CCL Lisps, writes and `close`'s flush are not bounded, and `with-io-deadline` bounds only deadline-stream reads.
- On CCL a write that times out may have sent part of the data; the count is unknown.
- `with-io-deadline` bounds foreign waits (cl+ssl, mutexes) on SBCL only. Inside a deadline-stream wait an outer `sb-sys:with-deadline` set by someone else is not consulted; only the stream's windows and `*io-deadline*` are.
- `wrap-socket` does not see octets already buffered in the usocket's own stream.
- Per-call overhead: a byte-at-a-time `read-byte` goes through Gray-stream dispatch (about 3.5× usocket's fd-stream per call on SBCL), which disappears behind syscalls in request/response traffic (1.08×) and is absent from `read-sequence` (bulk ≤ 1×). Run `cl-repo test --system io-socket/bench` for numbers.

## License

MIT — see [LICENSE](LICENSE).
