(in-package #:io-socket)

(defun call-with-tls-io (thunk)
  ;; cl+ssl catches errors in its Lisp BIO and returns to OpenSSL. Signal
  ;; the original timeout, or the reason of a cancel token, only after the
  ;; foreign call has unwound.
  (let ((*tls-interrupt* nil))
    (handler-bind (((or cl-stack-ssl:cl+ssl-error cl-stack-ssl:tls-error)
                     (lambda (condition)
                       (declare (ignore condition))
                       (when *tls-interrupt* (error *tls-interrupt*)))))
      (funcall thunk))))

(defmacro with-tls-io (&body body)
  "Preserve IO-TIMEOUT across one cl+ssl operation on a DEADLINE-STREAM.
Use :UNWRAP-STREAM-P NIL for the handshake. Idle timeouts and an enclosing
WITH-IO-DEADLINE both apply. Discard the TLS connection after a timeout."
  `(call-with-tls-io (lambda () ,@body)))
