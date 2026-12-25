---
system: io-socket
test-system: io-socket/tests
---

# io-protocol#82: peer address of a deadline-stream

Contract tests: `tests/socket/peer-test.lisp` (5 deftests). The rest of
`io-socket/tests` must stay green.

## API (locked)

- `deadline-stream-peer-host stream` → the peer's address as an octet vector,
  4 octets for IPv4, 16 for IPv6, network order. Same shape as
  `socket-listener-host` and the HOST value of `udp-receive`.
- `deadline-stream-peer-port stream` → the peer's port, an integer.
- Both work for streams from `socket-accept` (the client's address) and from
  `socket-connect` (the server's address).
- Both return NIL for a stream without an IP peer: Unix-domain sockets
  (`unix-connect`, `socket-accept` on a `unix-listen` listener) and Windows named
  pipes.
- The address is taken when the stream is made (connect / accept) and kept, so
  both readers still answer after `close`. No `io-socket-error` from them.
- Exported from `io-socket`, with docstrings; README (API list, a line in the
  listener section) mentions them.

## Locked decisions

- No text-form function in io-socket. ip-protocol (already a dependency) has it:
  `(ip-protocol:ip-string (ip-protocol:ip-from-octets host))` gives
  `"127.0.0.1"`, `"::1"`, RFC 5952 short form. The README shows that line for
  the peer host and `socket-listener-host`.
- No combined reader returning both values; two readers, like
  `socket-listener-host` / `socket-listener-port`.
- Every Lisp io-socket supports (SBCL, CCL, ECL, ABCL, Miser). Where the
  transport is a usocket, `usocket:get-peer-name` at accept / connect time is
  enough (checked on SBCL 2.6.11: accepted stream → `#(127 0 0 1)` and the
  client's local port).
- Version: io-socket 0.14.0 (new API).

## Follow-up for the coordinator

- Demo (new public API): extend `cl-stack-demos/harness/io-socket-server` so the
  server logs each client as `ip-string` + port.
- Dependent: http-server-protocol `backend-async` sets `:remote-addr` /
  `:remote-port` from these readers and drops its `%address-string`
  (egao1980/http-server-protocol#49).
