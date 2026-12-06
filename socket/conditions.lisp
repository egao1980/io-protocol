(in-package #:io-socket)

;;;; Conditions. Timeouts are IO-ERRORs (io-protocol) and STREAM-ERRORs, so a
;;;; handler for either taxonomy sees them. STREAM is NIL when no stream was
;;;; involved yet (connect) or the wait was not ours (a TLS handshake bounded
;;;; by WITH-IO-DEADLINE).

(define-condition io-timeout (io-error stream-error)
  ((operation :initarg :operation :initform nil :reader io-timeout-operation
              :documentation "What was waited for: :READ, :WRITE, :CONNECT, :ACCEPT, :CLOSE or :WAIT.")
   (seconds :initarg :seconds :initform nil :reader io-timeout-seconds
            :documentation "The window that elapsed without progress: the stream's
idle timeout, or the seconds given to WITH-IO-DEADLINE."))
  (:default-initargs :stream nil)
  (:report (lambda (c s)
             (format s "IO timeout: no progress ~@[on ~(~a~) ~]~@[within ~,3f s~]~@[ (~a)~]"
                     (io-timeout-operation c)
                     (io-timeout-seconds c)
                     (stream-error-stream c)))))

(define-condition io-read-timeout (io-timeout) ()
  (:default-initargs :operation :read))

(define-condition io-write-timeout (io-timeout) ()
  (:default-initargs :operation :write))

(define-condition io-connect-timeout (io-timeout) ()
  (:default-initargs :operation :connect))

(define-condition io-close-timeout (io-timeout) ()
  (:default-initargs :operation :close))

(define-condition io-accept-timeout (io-timeout) ()
  (:default-initargs :operation :accept))

(define-condition io-socket-error (io-error stream-error)
  ((code :initarg :code :initform nil :reader io-socket-error-code
         :documentation "errno, or the WSA error code on Windows.")
   (cause :initarg :cause :initform nil :reader io-socket-error-cause
          :documentation "The underlying condition (a usocket one, say), or NIL."))
  (:default-initargs :stream nil)
  (:report (lambda (c s)
             (format s "Socket error~@[ ~a~]~@[: ~a~]"
                     (io-socket-error-code c)
                     (io-error-message c)))))

(defun extend-deadline (seconds &optional condition)
  "Invoke the EXTEND-DEADLINE restart of CONDITION (an IO-TIMEOUT): keep waiting
SECONDS more. Returns NIL when no such restart is active, like CL:CONTINUE."
  (let ((restart (find-restart 'extend-deadline condition)))
    (when restart
      (invoke-restart restart seconds))))
