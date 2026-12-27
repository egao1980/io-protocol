(in-package #:io-socket)

;;;; Cancel tokens (io-protocol#28). An event-protocol CANCEL-TOKEN in force
;;;; ends every wait of this thread the way *IO-DEADLINE* does, but with the
;;;; token's reason. A wait looks at its tokens at least every +CANCEL-SLICE+
;;;; seconds, so nothing has to wake it from outside and the socket stays as it
;;;; was. Without a token no wait is sliced.

(defconstant +cancel-slice+ 0.1d0
  "Longest single wait while a cancel token is in force.")

(defvar *io-cancel-tokens* '()
  "The tokens of the WITH-IO-CANCEL forms around this call, innermost first.")

(defvar *tls-interrupt*) ; bound only by WITH-TLS-IO in io-socket/tls

(defun %check-io-cancel ()
  "Signal the reason of the first canceled token in force."
  (dolist (token *io-cancel-tokens*)
    (let ((reason (event-protocol:cancel-token-reason token)))
      (when reason
        (when (boundp '*tls-interrupt*) (setf *tls-interrupt* reason))
        (error reason)))))

(defun %io-cancel-p (condition)
  "True when CONDITION is the reason of a token in force: a handler that wraps
errors lets it pass, like io-socket's own."
  (loop for token in *io-cancel-tokens*
          thereis (eq condition (event-protocol:cancel-token-reason token))))

(defun %wait-end (end)
  "The absolute time one wait may last until: the earliest of END (or NIL),
*IO-DEADLINE* and, with a token in force, one slice from now."
  (let ((end (%earliest end *io-deadline*)))
    (if *io-cancel-tokens*
        (%earliest end (+ (%now) (%seconds->ticks +cancel-slice+)))
        end)))

(defun %slice-ended-p (end)
  "True when a wait that timed out only reached the end of its slice."
  (and *io-cancel-tokens*
       (let ((left (%seconds-left end)))
         (or (null left) (plusp left)))))

(defun call-with-io-cancel (token thunk)
  "Call THUNK with TOKEN (an event-protocol CANCEL-TOKEN, or NIL for none) in
force, along with the tokens of the calls around it."
  (check-type token (or null event-protocol:cancel-token))
  (if token
      (let ((*io-cancel-tokens* (cons token *io-cancel-tokens*)))
        (funcall thunk))
      (funcall thunk)))

(defmacro with-io-cancel ((token) &body body)
  "Run BODY with TOKEN, an event-protocol CANCEL-TOKEN or NIL, in force: once it
is canceled, from any thread, a socket call of this thread that waits signals
the token's reason, within about 0.1 s, and one that starts later signals it at
once. Works with WITH-IO-DEADLINE and the streams' timeouts; nested tokens all
count. What a call leaves:

- read, accept, UDP receive, WAIT-READABLE: the stream, listener or socket as it
  was. Nothing read is lost, except what READ-SEQUENCE had already stored.
- write: open, but the peer may have a part of the octets; close it unless you
  know what was sent.
- connect, TLS handshake: closed."
  `(call-with-io-cancel ,token (lambda () ,@body)))
