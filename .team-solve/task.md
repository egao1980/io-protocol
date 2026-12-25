---
system: io-socket
test-system: io-socket/tests
---

# io-protocol#78: client counterpart of tls-accept

Contract tests: `tests/socket/tls-client-test.lisp` (7 deftests, not on ABCL,
which loads no OpenSSL). The rest of `io-socket/tests` must stay green.

## API (locked)

Both in `socket/tls.lisp` (system `io-socket/tls`), exported from `io-socket`.

```lisp
(wrap-tls-client raw &key hostname verify alpn-protocols certificate key password
                          cipher-list method
                          (handshake-timeout 10) (strict-eof *tls-strict-eof*))
;; → TLS-STREAM

(tls-connect host port &key connect-timeout read-timeout write-timeout (nodelay t)
                            hostname verify alpn-protocols certificate key password
                            cipher-list method
                            (handshake-timeout 10) (strict-eof *tls-strict-eof*))
;; → TLS-STREAM  (SOCKET-CONNECT, then WRAP-TLS-CLIENT)
```

- `wrap-tls-client` runs the client handshake on RAW (a `deadline-stream`) and
  picks the transport exactly as `tls-accept` does: cl+ssl over
  `(deadline-stream-fd raw)` where it is non-NIL, else cl+ssl over RAW with
  `:unwrap-stream-p nil` inside `with-tls-io`. Then `wrap-tls`. One shared
  internal for the transport choice, used by `tls-accept` too.
- cl+ssl options passed through: `hostname verify alpn-protocols certificate key
  password cipher-list method`. An option not supplied is not passed, so cl+ssl's
  own default applies (verify included). Not passed through: `unwrap-stream-p`,
  `close-callback`, `external-format`, buffer sizes (the `tls-stream` owns them).
- `handshake-timeout` (seconds or NIL) and `*io-deadline*` bound the handshake
  (`with-io-deadline`), as in `tls-accept`. RAW's read / write timeouts bound
  each wait as well. A timeout signals `io-timeout` (with `extend-deadline` where
  `tls-accept` has it).
- A failed handshake (not TLS, verify failure, …) signals `tls-handshake-error`
  with the cl+ssl condition as `io-socket-error-cause`. io-socket's own
  conditions (timeouts) pass as they are.
- Any failure after the argument checks closes RAW (`close :abort t`). Argument
  errors (`check-type raw deadline-stream`, `check-type handshake-timeout
  (or null (real 0))`) come first and leave RAW open.
- `tls-connect`: `socket-connect` with the connect / read / write timeouts and
  nodelay, then `wrap-tls-client` with the rest. `hostname` defaults to HOST
  when HOST is not an IP literal (`ip-protocol:parse-ip` fails), else NIL (SNI
  carries no IP literal).

## Locked decisions

- Two calls: `wrap-tls-client` for a raw stream the caller already has
  (`unix-connect`, `pipe-connect`, STARTTLS after plain text), `tls-connect` for
  the common TCP case. Names mirror `wrap-tls` / `tls-accept`.
- `tls-handshake-error` docstring widens to cover the client side.
- Version: io-socket 0.14.0 (new API) — if #82 ships first, the next minor.
- README / capability brief (`cl-stack/docs/capabilities/io.md`, separate docs
  PR): replace the "Client handshake: pass cl+ssl `(deadline-stream-fd raw)`…"
  line with the two calls.

## Follow-up for the coordinator

- Demo (new public API): `cl-stack-demos/harness/io-socket-tls-lisps` (or
  `tls-handshake`) moves its client to `tls-connect`; run it on SBCL and CCL.
- Dependents to move once published: cl-stack-demos `harness/io-socket-server`,
  `tls-handshake`, `unix-sockets`, `x509`; dns-backend-dot `%dial`; check
  mail-protocol, mq-backend-amqp, cache-backend-redis.
- Expected values were checked on SBCL 2.6.11 against a throwaway prototype
  (not committed): 7/7 pass, handshake bounded at 0.509 s, verify :required on
  the self-signed test cert → `X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT` cause.
