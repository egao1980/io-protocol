(in-package #:io-socket)

;;;; TLS-STREAM (system io-socket/tls, SBCL): a cl+ssl connection over a
;;;; DEADLINE-STREAM's descriptor that a reader thread and a writer thread may
;;;; share (io-protocol#12).
;;;;
;;;; OpenSSL does not allow two threads in one SSL object at once. cl+ssl's own
;;;; stream calls SSL_read / SSL_write without a lock and, on a non-blocking
;;;; descriptor, waits inside its call loop; a reader and a writer sharing it
;;;; corrupt the SSL state (internal errors, bad record MACs, memory faults).
;;;; A lock around cl+ssl's calls is not enough either: a thread would hold it
;;;; while it waits, and a reader waiting for the peer would block every write.
;;;;
;;;; Here every SSL_read / SSL_write / SSL_get_error runs under one lock, and
;;;; the waits for the descriptor run outside it, through io-socket: the
;;;; stream's idle windows and *IO-DEADLINE* bound them (IO-READ-TIMEOUT /
;;;; IO-WRITE-TIMEOUT with the EXTEND-DEADLINE restart), and
;;;; DEADLINE-STREAM-SHUTDOWN of the raw stream (or CLOSE of this one) from
;;;; another thread wakes them on every OS.
;;;;
;;;; The SSL calls are cl-stack-ssl's exported SSL I/O surface (3.5.9.5+), so
;;;; no cl+ssl internal is used here (io-protocol#14).

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter *required-cl-stack-ssl-symbols*
    '("SSL-STREAM-HANDLE" "SSL-READ" "SSL-WRITE" "SSL-GET-ERROR" "SSL-SET-MODE"
      "SSL-SHUTDOWN" "SSL-FREE" "SIGNAL-SSL-IO-ERROR" "CHECK-SSL-IO-SURFACE"
      "+SSL-ERROR-WANT-READ+" "+SSL-ERROR-WANT-WRITE+" "+SSL-ERROR-ZERO-RETURN+"
      "+SSL-MODE-ENABLE-PARTIAL-WRITE+" "+SSL-MODE-ACCEPT-MOVING-WRITE-BUFFER+"
      "SSL-VERSION-NAME" "SSL-CIPHER-NAME" "SSL-GROUP-NAME")
    "What io-socket/tls uses from cl-stack-ssl.")
  (let* ((package (find-package "CL-STACK-SSL"))
         (missing (remove-if (lambda (name)
                               (and package
                                    (eq :external (nth-value 1 (find-symbol name package)))))
                             *required-cl-stack-ssl-symbols*)))
    (when missing
      (error "io-socket/tls needs cl-stack-ssl 3.5.9.9 or later; it does not export ~
~{~a~^, ~}" missing))))

;; cl+ssl's stream accessor and the OpenSSL functions are there
(cl-stack-ssl:check-ssl-io-surface)

(defconstant +tls-buffer-size+ 16384
  "One TLS record of plaintext.")

;;; Conditions (io-protocol#27). SSL failures reach the caller as
;;; IO-SOCKET-ERRORs (so IO-PROTOCOL:IO-ERROR and STREAM-ERROR handlers see
;;; them) with the SSL condition as IO-SOCKET-ERROR-CAUSE.

(defvar *tls-strict-eof* nil
  "Default for WRAP-TLS / TLS-ACCEPT's :STRICT-EOF. NIL (default, as Python's
ssl suppress_ragged_eofs and http-backend-async): a peer that closes without
close_notify gives end of file. T: TLS-RAGGED-EOF-ERROR.")

(define-condition tls-error (io-socket-error) ()
  (:report (lambda (c s)
             (format s "TLS error~@[: ~a~]~@[~%  cause: ~a~]"
                     (io-error-message c) (io-socket-error-cause c))))
  (:documentation "A TLS failure on an io-socket/tls stream or in TLS-ACCEPT.
IO-SOCKET-ERROR-CAUSE: the cl-stack-ssl or cl+ssl condition."))

(define-condition tls-io-error (tls-error cl-stack-ssl:ssl-io-error) ()
  (:report (lambda (c s)
             (format s "TLS ~a failed: return ~a, SSL_get_error ~a~@[ (~a)~]~{~%  ~a~}"
                     (or (cl-stack-ssl:ssl-io-error-operation c) "SSL call")
                     (cl-stack-ssl:ssl-io-error-ret c)
                     (cl-stack-ssl:ssl-io-error-code c)
                     (cl-stack-ssl:ssl-error-name (cl-stack-ssl:ssl-io-error-code c))
                     (cl-stack-ssl:ssl-io-error-queue c))))
  (:documentation "SSL_read / SSL_write failed on a TLS-STREAM. Also a
CL-STACK-SSL:SSL-IO-ERROR (what 0.6.0 signalled), with its slots; the CAUSE is
that SSL-IO-ERROR."))

(define-condition tls-ragged-eof-error (tls-io-error) ()
  (:report (lambda (c s)
             (format s "TLS peer closed the connection without close_notify~@[ (~a)~]"
                     (stream-error-stream c))))
  (:documentation "The peer closed the TCP connection without a TLS
close_notify (a ragged EOF), on a stream made with :STRICT-EOF T. Anyone on the
path can cut a connection this way; only close_notify proves the peer ended it.
Restart CONTINUE: read end of file, now and from then on."))

(define-condition tls-handshake-error (tls-error) ()
  (:documentation "TLS-ACCEPT's handshake failed (a client that does not speak
TLS, trusts another CA, offers no common cipher, ...). The connection is
closed; the listener stays open. CAUSE: the cl+ssl condition."))

(defclass tls-stream (trivial-gray-streams:fundamental-binary-input-stream
                      trivial-gray-streams:fundamental-binary-output-stream)
  ((raw :initarg :raw :reader tls-stream-raw
        :documentation "The DEADLINE-STREAM under the TLS connection.")
   (ssl :initarg :ssl :reader tls-stream-ssl-stream
        :documentation "The cl+ssl stream that made the handshake. Do not use it
directly once wrapped.")
   (handle :initarg :handle
           :documentation "The SSL* while open; NIL once closed. Only read or
changed under LOCK.")
   (lock :initform (bt2:make-lock :name "io-socket tls"))
   (ibuf :initform (make-array +tls-buffer-size+ :element-type '(unsigned-byte 8))
         :type octets)
   (ipos :initform 0 :type fixnum)
   (iend :initform 0 :type fixnum)
   (obuf :initform (make-array +tls-buffer-size+ :element-type '(unsigned-byte 8))
         :type octets)
   (opos :initform 0 :type fixnum)
   (strict-eof :initarg :strict-eof :initform nil)
   (failure :initform nil
            :documentation "NIL; :EOF once a ragged end was read as end of file;
else the TLS-IO-ERROR the SSL object failed with (it is not used again).")
   (ragged :initform nil :reader tls-stream-ragged-eof-p
           :documentation "True once the peer closed without close_notify.")
   (closed :initform nil))
  (:documentation "A binary TLS stream over a DEADLINE-STREAM that one reader
thread and one writer thread may use at the same time. Made by WRAP-TLS."))

(defmethod print-object ((s tls-stream) out)
  (print-unreadable-object (s out :type t :identity t)
    (format out "~:[open~;closed~] over ~a" (slot-value s 'closed)
            (slot-value s 'raw))))

(defmethod stream-element-type ((s tls-stream))
  '(unsigned-byte 8))

(defun wrap-tls (ssl-stream raw &key (strict-eof *tls-strict-eof*))
  "Wrap SSL-STREAM, a cl+ssl stream just made over (DEADLINE-STREAM-FD RAW)
with CL+SSL:MAKE-SSL-CLIENT-STREAM or MAKE-SSL-SERVER-STREAM (bound the
handshake with WITH-IO-DEADLINE), in a TLS-STREAM. From then on use only the
TLS-STREAM: it owns SSL-STREAM and RAW, and CLOSE closes both. RAW's read and
write timeouts and *IO-DEADLINE* bound its waits.
A peer that closes without close_notify reads as end of file
(TLS-STREAM-RAGGED-EOF-P is then true), or signals TLS-RAGGED-EOF-ERROR when
STRICT-EOF. Other SSL failures signal TLS-IO-ERROR."
  (check-type raw deadline-stream)
  (let ((handle (cl-stack-ssl:ssl-stream-handle ssl-stream)))
    (unless handle
      (error 'io-socket-error :stream raw :message "the TLS stream is closed"))
    ;; SSL_set_mode(PARTIAL_WRITE | ACCEPT_MOVING_WRITE_BUFFER): a write
    ;; retried after WANT_WRITE may come from a re-pinned buffer.
    (cl-stack-ssl:ssl-set-mode handle (logior cl-stack-ssl:+ssl-mode-enable-partial-write+
                                              cl-stack-ssl:+ssl-mode-accept-moving-write-buffer+))
    (make-instance 'tls-stream :raw raw :ssl ssl-stream :handle handle
                               :strict-eof strict-eof)))

(defun %tls-step (s fn buf start end)
  "One SSL call FN (CL-STACK-SSL:SSL-READ or SSL-WRITE) on BUF[START,END) under
the lock. → a positive count, 0 at a TLS end of file, :CLOSED, :WANT-READ,
:WANT-WRITE, or a TLS-IO-ERROR to signal (outside the lock). A failure is kept:
the SSL object is not called again."
  (declare (type octets buf) (type fixnum start end))
  (bt2:with-lock-held ((slot-value s 'lock))
    (let ((handle (slot-value s 'handle))
          (failure (slot-value s 'failure))
          (reading (eq fn #'cl-stack-ssl:ssl-read)))
      (cond
        ((null handle) :closed)
        ((eq failure :eof) (if reading 0 (%tls-write-after-eof s)))
        (failure failure)
        (t
         (let ((ret (funcall fn handle buf :start start :end end)))
           (if (plusp ret)
               ret
               (let ((err (cl-stack-ssl:ssl-get-error handle ret)))
                 (cond ((= err cl-stack-ssl:+ssl-error-want-read+) :want-read)
                       ((= err cl-stack-ssl:+ssl-error-want-write+) :want-write)
                       ((= err cl-stack-ssl:+ssl-error-zero-return+) 0)
                       (t (%tls-failed s ret err reading)))))))))))

(defun %tls-failed (s ret err reading)
  "Under the lock: SSL_read / SSL_write returned RET with SSL_get_error ERR.
Keep the failure → 0 (a ragged end read as end of file) or the TLS-IO-ERROR."
  (let* ((operation (if reading "SSL_read" "SSL_write"))
         (queue (cl-stack-ssl:ssl-error-queue))
         (cause (make-condition 'cl-stack-ssl:ssl-io-error
                                :operation operation :ret ret :code err :queue queue))
         ;; The transport ended without close_notify: SSL_read returns 0 with
         ;; SSL_ERROR_SSL (OpenSSL 3+, "unexpected eof while reading") or
         ;; SSL_ERROR_SYSCALL (1.1.1). Protocol failures return -1.
         (ragged (and reading (zerop ret)
                      (or (= err cl-stack-ssl:+ssl-error-ssl+)
                          (= err cl-stack-ssl:+ssl-error-syscall+)))))
    (when ragged
      (setf (slot-value s 'ragged) t))
    (if (and ragged (not (slot-value s 'strict-eof)))
        (progn (setf (slot-value s 'failure) :eof) 0)
        (setf (slot-value s 'failure)
              (make-condition (if ragged 'tls-ragged-eof-error 'tls-io-error)
                              :stream s :cause cause
                              :operation operation :ret ret :code err :queue queue)))))

(defun %tls-write-after-eof (s)
  (make-condition 'tls-error :stream s
                             :message "the peer closed the TLS connection"))

(defun %tls-signal-failure (s condition)
  "Signal CONDITION, a kept failure of S. A TLS-RAGGED-EOF-ERROR has restart
CONTINUE: → 0 (end of file, from then on)."
  (if (typep condition 'tls-ragged-eof-error)
      (restart-case (error condition)
        (continue ()
          :report "Read end of file."
          (bt2:with-lock-held ((slot-value s 'lock))
            (setf (slot-value s 'failure) :eof))
          0))
      (error condition)))

(defun %tls-transfer (s fn buf start end class timeout)
  "Run FN until it moves at least one octet. Waits for the descriptor outside
the lock, bounded by TIMEOUT (an idle window) and *IO-DEADLINE*; past them
CLASS is signalled with EXTEND-DEADLINE. → the count; 0 at end of file and,
for reads, once the raw stream is shut down or this one closed."
  (declare (type octets buf) (type fixnum start end))
  (let* ((raw (slot-value s 'raw))
         (fd (deadline-stream-fd raw))
         (wake (%wake-fd (slot-value raw 'wake)))
         (reading (eq class 'io-read-timeout))
         (idle-end (%idle-end timeout)))
    (flet ((stopped ()
             (if reading
                 (return-from %tls-transfer 0)
                 (error 'io-socket-error :stream s :message
                        (if (slot-value s 'closed)
                            "TLS stream is closed"
                            "stream is shut down")))))
      (handler-bind ((error (lambda (e)
                              (declare (ignore e))
                              ;; a failure caused by our own shutdown
                              (when (and reading (slot-value raw 'shut))
                                (return-from %tls-transfer 0)))))
        (loop
          (when (slot-value raw 'shut) (stopped))
          (let ((r (%tls-step s fn buf start end)))
            (when (typep r 'condition)
              (setf r (%tls-signal-failure s r)))
            (case r
              (:closed (stopped))
              ((:want-read :want-write)
               (let* ((deadline (%earliest idle-end *io-deadline*))
                      (left (and deadline (%ticks->seconds (- deadline (%now))))))
                 (if (and left (<= left 0))
                     (setf idle-end (%timed-out s class timeout idle-end))
                     (%counting-wait (raw) (%sys-wait fd (if (eq r :want-read) :input :output) left wake)))))
              (t (return r)))))))))

(defun %tls-check-open (s)
  (when (slot-value s 'closed)
    (error 'io-socket-error :stream s :message "TLS stream is closed")))

(defun %tls-refill (s)
  "→ octets now buffered, 0 at end of file."
  (%tls-check-open s)
  (let ((n (%tls-transfer s #'cl-stack-ssl:ssl-read (slot-value s 'ibuf) 0 +tls-buffer-size+
                          'io-read-timeout
                          (deadline-stream-read-timeout (slot-value s 'raw)))))
    (setf (slot-value s 'ipos) 0
          (slot-value s 'iend) n)
    n))

(defun %tls-flush (s &optional (class 'io-write-timeout))
  (with-slots (obuf opos raw) s
    (let ((start 0))
      (declare (type fixnum start))
      (unwind-protect
           (loop while (< start opos)
                 do (incf start (%tls-transfer s #'cl-stack-ssl:ssl-write obuf start opos class
                                               (deadline-stream-write-timeout raw))))
        ;; keep what was not sent at the front of the buffer
        (when (plusp start)
          (replace obuf obuf :start2 start :end2 opos)
          (decf opos start)))))
  nil)

(defmethod trivial-gray-streams:stream-read-byte ((s tls-stream))
  (with-slots (ibuf ipos iend) s
    (declare (type octets ibuf) (type fixnum ipos iend))
    (when (>= ipos iend)
      (when (zerop (the fixnum (%tls-refill s)))
        (return-from trivial-gray-streams:stream-read-byte :eof)))
    (prog1 (aref ibuf ipos)
      (setf ipos (1+ ipos)))))

(defmethod trivial-gray-streams:stream-read-sequence
    ((s tls-stream) seq start end &key)
  (let ((end (or end (length seq)))
        (i start))
    (declare (type fixnum end i))
    (with-slots (ibuf ipos iend) s
      (declare (type octets ibuf) (type fixnum ipos iend))
      (loop while (< i end)
            do (if (< ipos iend)
                   (let ((n (min (- end i) (- iend ipos))))
                     (declare (type fixnum n))
                     (replace seq ibuf :start1 i :end1 (+ i n) :start2 ipos)
                     (incf i n)
                     (incf ipos n))
                   (when (zerop (the fixnum (%tls-refill s)))
                     (return)))))
    i))

(defmethod trivial-gray-streams:stream-listen ((s tls-stream))
  "True when an octet can be read without waiting. Never blocks."
  (with-slots (ibuf ipos iend closed) s
    (cond ((< ipos iend) t)
          (closed nil)
          (t (let ((r (%tls-step s #'cl-stack-ssl:ssl-read ibuf 0 +tls-buffer-size+)))
               (when (and (integerp r) (plusp r))
                 (setf ipos 0 iend r)
                 t))))))

(defmethod trivial-gray-streams:stream-write-byte ((s tls-stream) byte)
  ;; io-protocol#49: a write to a closed stream fails at once
  (%tls-check-open s)
  (with-slots (obuf opos) s
    (declare (type octets obuf) (type fixnum opos))
    (when (>= opos +tls-buffer-size+)
      (%tls-check-open s)
      (%tls-flush s))
    (setf (aref obuf opos) byte
          opos (1+ opos))
    byte))

(defmethod trivial-gray-streams:stream-write-sequence
    ((s tls-stream) seq start end &key)
  (%tls-check-open s)
  (let ((end (or end (length seq)))
        (start start))
    (declare (type fixnum start end))
    (with-slots (obuf opos) s
      (declare (type octets obuf) (type fixnum opos))
      (loop while (< start end)
            do (when (>= opos +tls-buffer-size+)
                 (%tls-check-open s)
                 (%tls-flush s))
               (let ((n (min (- end start) (- +tls-buffer-size+ opos))))
                 (declare (type fixnum n))
                 (replace obuf seq :start1 opos :start2 start :end2 (+ start n))
                 (incf opos n)
                 (incf start n)))))
  seq)

(defmethod trivial-gray-streams:stream-finish-output ((s tls-stream))
  (when (plusp (slot-value s 'opos))
    (%tls-check-open s)
    (%tls-flush s)))

(defmethod trivial-gray-streams:stream-force-output ((s tls-stream))
  (trivial-gray-streams:stream-finish-output s))

(defmethod trivial-gray-streams:stream-clear-output ((s tls-stream))
  (setf (slot-value s 'opos) 0)
  nil)

(defmethod open-stream-p ((s tls-stream))
  (not (slot-value s 'closed)))

(defmethod close ((s tls-stream) &key abort)
  "Flush within the write timeout and *IO-DEADLINE* (unless ABORT), send
close_notify once without waiting for the peer's, free the SSL object and close
the raw stream (reset unless the flush finished). Safe while another thread
waits in a read: it is woken and reads end of file. From another thread, pass
ABORT (the flush would race that thread's writes)."
  (unless (slot-value s 'closed)
    (let ((raw (slot-value s 'raw))
          (flushed nil))
      (unwind-protect
           (unless (or abort (slot-value raw 'shut))
             (%tls-flush s 'io-close-timeout)
             (setf flushed t))
        (setf (slot-value s 'closed) t)
        (bt2:with-lock-held ((slot-value s 'lock))
          (let ((handle (slot-value s 'handle)))
            (when handle
              ;; no close_notify after a fatal error (OpenSSL: SSL_shutdown
              ;; must not follow SSL_ERROR_SSL / SSL_ERROR_SYSCALL)
              (when (and flushed (null (slot-value s 'failure)))
                (ignore-errors (cl-stack-ssl:ssl-shutdown handle)))
              (setf (slot-value s 'handle) nil
                    (cl-stack-ssl:ssl-stream-handle (slot-value s 'ssl)) nil)
              (cl-stack-ssl:ssl-free handle))))
        ;; waiters wake, find no handle and stop
        (deadline-stream-shutdown raw)
        (close raw :abort (not flushed)))))
  t)

(defun tls-accept (listener &key certificate key password
                                 (cipher-list cl+ssl:*default-cipher-list*)
                                 timeout (handshake-timeout 10)
                                 read-timeout write-timeout (nodelay t)
                                 (strict-eof *tls-strict-eof*))
  "Take one connection from LISTENER (SOCKET-ACCEPT with TIMEOUT, READ-TIMEOUT,
WRITE-TIMEOUT, NODELAY) and make the server side of a TLS handshake on it with
CERTIFICATE, KEY and PASSWORD (cl+ssl's MAKE-SSL-SERVER-STREAM; bind
CL+SSL:WITH-GLOBAL-CONTEXT around the call for a context of your own).
→ a TLS-STREAM, or NIL once the listener is closed. HANDSHAKE-TIMEOUT (seconds,
or NIL for none) and *IO-DEADLINE* bound the handshake: past them IO-TIMEOUT
(operation :WAIT) with EXTEND-DEADLINE. A failed handshake closes the
connection and signals TLS-HANDSHAKE-ERROR (an IO-SOCKET-ERROR, the cl+ssl
condition as its cause); the listener stays open. STRICT-EOF: as WRAP-TLS."
  (check-type handshake-timeout (or null (real 0)))
  (let ((raw (socket-accept listener :timeout timeout :read-timeout read-timeout
                                     :write-timeout write-timeout :nodelay nodelay))
        (ok nil))
    (when raw
      (unwind-protect
           (flet ((handshake ()
                    (handler-bind ((error
                                     (lambda (e)
                                       ;; io-socket's own (timeouts) pass as they are
                                       (unless (typep e 'io-error)
                                         (error 'tls-handshake-error
                                                :stream raw :cause e
                                                :message "TLS handshake failed")))))
                      (cl+ssl:make-ssl-server-stream (deadline-stream-fd raw)
                                                     :certificate certificate
                                                     :key key
                                                     :password password
                                                     :cipher-list cipher-list))))
             (prog1 (wrap-tls (if handshake-timeout
                                  (with-io-deadline (handshake-timeout) (handshake))
                                  (handshake))
                              raw :strict-eof strict-eof)
               (setf ok t)))
        (unless ok
          (close raw :abort t))))))

(defun tls-stream-info (stream)
  "What STREAM's TLS connection negotiated, read under its lock (io-protocol#31).
→ (:version \"TLSv1.3\" :cipher \"TLS_AES_256_GCM_SHA384\" :group \"X25519MLKEM768\"),
or NIL once STREAM is closed. :GROUP is NIL when the OpenSSL in use cannot say
(SSL_get0_group_name is OpenSSL 3.2+)."
  (check-type stream tls-stream)
  (bt2:with-lock-held ((slot-value stream 'lock))
    (let ((handle (slot-value stream 'handle)))
      (when handle
        (list :version (cl-stack-ssl:ssl-version-name handle)
              :cipher (cl-stack-ssl:ssl-cipher-name handle)
              :group (ignore-errors (cl-stack-ssl:ssl-group-name handle)))))))
