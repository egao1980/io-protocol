(in-package #:io-socket)

;;;; TLS-STREAM (system io-socket/tls, every Lisp with OpenSSL): a cl+ssl
;;;; connection over a DEADLINE-STREAM that a reader thread and a writer thread
;;;; may share (io-protocol#12, io-protocol#72).
;;;;
;;;; OpenSSL does not allow two threads in one SSL object at once. cl+ssl's own
;;;; stream calls SSL_read / SSL_write without a lock and waits inside its call
;;;; loop; a reader and a writer sharing it corrupt the SSL state (internal
;;;; errors, bad record MACs, memory faults). A lock around cl+ssl's calls is
;;;; not enough either: a thread would hold it while it waits, and a reader
;;;; waiting for the peer would block every write.
;;;;
;;;; Here every SSL_read / SSL_write / SSL_get_error runs under one lock and
;;;; never waits; the waits run outside it, through io-socket: the stream's
;;;; idle windows and *IO-DEADLINE* bound them (IO-READ-TIMEOUT /
;;;; IO-WRITE-TIMEOUT with the EXTEND-DEADLINE restart), and
;;;; DEADLINE-STREAM-SHUTDOWN of the raw stream (or CLOSE of this one) from
;;;; another thread ends them.
;;;;
;;;; Two transports, chosen by the raw stream:
;;;;
;;;;   descriptor  the raw stream has an OS descriptor (SBCL sockets). The SSL
;;;;               object reads and writes the non-blocking descriptor itself;
;;;;               on WANT_READ / WANT_WRITE the thread waits for it.
;;;;   memory      no descriptor (CCL, ECL, Miser, …; named pipes). The SSL
;;;;               object gets two memory BIOs. Ciphertext moves between them
;;;;               and the raw stream with the raw stream's own bounded reads
;;;;               and writes: one thread at a time reads the transport
;;;;               (FEED-LOCK), one at a time writes it (NET-LOCK), neither
;;;;               under the SSL lock.
;;;;
;;;; The SSL calls are cl-stack-ssl's exported SSL I/O surface (3.5.9.5+; the
;;;; memory BIOs 3.5.9.20), so no cl+ssl internal is used here
;;;; (io-protocol#14).

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter *required-cl-stack-ssl-symbols*
    '("SSL-STREAM-HANDLE" "SSL-READ" "SSL-WRITE" "SSL-GET-ERROR" "SSL-SET-MODE"
      "SSL-SHUTDOWN" "SSL-FREE" "SIGNAL-SSL-IO-ERROR" "CHECK-SSL-IO-SURFACE"
      "+SSL-ERROR-WANT-READ+" "+SSL-ERROR-WANT-WRITE+" "+SSL-ERROR-ZERO-RETURN+"
      "+SSL-MODE-ENABLE-PARTIAL-WRITE+" "+SSL-MODE-ACCEPT-MOVING-WRITE-BUFFER+"
      "SSL-VERSION-NAME" "SSL-CIPHER-NAME" "SSL-GROUP-NAME"
      "MAKE-MEMORY-BIO" "SSL-SET-BIO" "BIO-READ" "BIO-WRITE" "BIO-PENDING")
    "What io-socket/tls uses from cl-stack-ssl.")
  (let* ((package (find-package "CL-STACK-SSL"))
         (missing (remove-if (lambda (name)
                               (and package
                                    (eq :external (nth-value 1 (find-symbol name package)))))
                             *required-cl-stack-ssl-symbols*)))
    (when missing
      (error "io-socket/tls needs cl-stack-ssl 3.5.9.20 or later; it does not export ~
~{~a~^, ~}" missing))))

;; cl+ssl's stream accessor and the OpenSSL functions are there
(cl-stack-ssl:check-ssl-io-surface)

(defconstant +tls-buffer-size+ 16384
  "One TLS record of plaintext.")

(defconstant +tls-net-buffer-size+ 17408
  "Memory transport: ciphertext moved per step, one TLS record with its overhead.")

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
  (:documentation "A TLS handshake failed: TLS-ACCEPT's (a client that does not
speak TLS, trusts another CA, offers no common cipher, ...) or WRAP-TLS-CLIENT's
and TLS-CONNECT's (a server that does not speak TLS, a certificate that fails
VERIFY, ...). The connection is closed; a listener stays open. CAUSE: the cl+ssl
condition."))

(defclass tls-stream (buffered-octet-stream)
  ((raw :initarg :raw :reader tls-stream-raw
        :documentation "The DEADLINE-STREAM under the TLS connection.")
   (ssl :initarg :ssl :reader tls-stream-ssl-stream
        :documentation "The cl+ssl stream that made the handshake. Do not use it
directly once wrapped.")
   (handle :initarg :handle
           :documentation "The SSL* while open; NIL once closed. Only read or
changed under LOCK.")
   (lock :initform (bt2:make-lock :name "io-socket tls"))
   (ibuf :initform (make-array +tls-buffer-size+ :element-type '(unsigned-byte 8)))
   (obuf :initform (make-array +tls-buffer-size+ :element-type '(unsigned-byte 8)))
   (strict-eof :initarg :strict-eof :initform nil)
   (failure :initform nil
            :documentation "NIL; :EOF once a ragged end was read as end of file;
else the TLS-IO-ERROR the SSL object failed with (it is not used again).")
   (ragged :initform nil :reader tls-stream-ragged-eof-p
           :documentation "True once the peer closed without close_notify.")
   (notified :initform nil
             :documentation "True once our close_notify was given to the SSL object.")
   ;; Memory transport (a raw stream with no descriptor); NIL otherwise. The
   ;; BIOs belong to the SSL object: only touched under LOCK while HANDLE.
   (rbio :initform nil)
   (wbio :initform nil)
   (feed-lock :initform (bt2:make-lock :name "io-socket tls transport input")
              :documentation "Held by the thread moving ciphertext from RAW to RBIO.")
   (net-lock :initform (bt2:make-lock :name "io-socket tls transport output")
             :documentation "Held by the thread moving ciphertext from WBIO to RAW,
so records leave in order.")
   (netin :initform nil)
   ;; ciphertext taken from WBIO and not yet sent is netout[nstart, nend)
   (netout :initform nil)
   (nstart :initform 0 :type fixnum)
   (nend :initform 0 :type fixnum)
   (unsent :initform nil
           :documentation "True while WBIO or NETOUT may hold ciphertext. Set
under LOCK."))
  (:documentation "A binary TLS stream over a DEADLINE-STREAM that one reader
thread and one writer thread may use at the same time. Made by WRAP-TLS."))

(defmethod print-object ((s tls-stream) out)
  (print-unreadable-object (s out :type t :identity t)
    (format out "~:[open~;closed~] over ~a" (slot-value s 'closed)
            (slot-value s 'raw))))

(defun %wrap-tls (ssl-stream raw strict-eof memory)
  "WRAP-TLS. MEMORY: true when SSL-STREAM was made over RAW itself."
  (let ((handle (cl-stack-ssl:ssl-stream-handle ssl-stream)))
    (unless handle
      (error 'io-socket-error :stream raw :message "the TLS stream is closed"))
    ;; SSL_set_mode(PARTIAL_WRITE | ACCEPT_MOVING_WRITE_BUFFER): a write
    ;; retried after WANT_WRITE may come from a re-pinned buffer.
    (cl-stack-ssl:ssl-set-mode handle (logior cl-stack-ssl:+ssl-mode-enable-partial-write+
                                              cl-stack-ssl:+ssl-mode-accept-moving-write-buffer+))
    (let ((s (make-instance 'tls-stream :raw raw :ssl ssl-stream :handle handle
                                        :strict-eof strict-eof)))
      (when memory
        ;; Memory transport. The handshake ran through cl+ssl's Lisp BIO on
        ;; RAW, which only works inside cl+ssl's own stream calls; from here
        ;; the SSL object reads and writes two memory BIOs (it frees the Lisp
        ;; BIO, and these with SSL_free). Ciphertext RAW already buffered is
        ;; fed first (%TLS-FEED).
        (let ((rbio (cl-stack-ssl:make-memory-bio))
              (wbio (cl-stack-ssl:make-memory-bio)))
          (cl-stack-ssl:ssl-set-bio handle rbio wbio)
          (setf (slot-value s 'rbio) rbio
                (slot-value s 'wbio) wbio
                (slot-value s 'netin) (make-array +tls-net-buffer-size+
                                                  :element-type '(unsigned-byte 8))
                (slot-value s 'netout) (make-array +tls-net-buffer-size+
                                                   :element-type '(unsigned-byte 8)))))
      s)))

(defun wrap-tls (ssl-stream raw &key (strict-eof *tls-strict-eof*))
  "Wrap SSL-STREAM, a cl+ssl stream just made over RAW with
CL+SSL:MAKE-SSL-CLIENT-STREAM or MAKE-SSL-SERVER-STREAM (bound the handshake
with WITH-IO-DEADLINE), in a TLS-STREAM. Make SSL-STREAM over
(DEADLINE-STREAM-FD RAW) where RAW has a descriptor (SBCL sockets); where it
has none (other Lisps, named pipes) over RAW itself, with :UNWRAP-STREAM-P NIL
and inside WITH-TLS-IO. From then on use only the TLS-STREAM: it owns
SSL-STREAM and RAW, and CLOSE closes both. RAW's read and write timeouts and
*IO-DEADLINE* bound its waits.
A peer that closes without close_notify reads as end of file
(TLS-STREAM-RAGGED-EOF-P is then true), or signals TLS-RAGGED-EOF-ERROR when
STRICT-EOF. Other SSL failures signal TLS-IO-ERROR."
  (check-type raw deadline-stream)
  (%wrap-tls ssl-stream raw strict-eof (null (deadline-stream-fd raw))))

(defun %tls-step (s fn buf start end)
  "One SSL call FN (CL-STACK-SSL:SSL-READ, SSL-WRITE or %SSL-CLOSE-NOTIFY) on
BUF[START,END) under the lock. → a positive count, 0 at a TLS end of file,
:CLOSED, :WANT-READ, :WANT-WRITE, or a condition to signal (outside the lock).
A failure is kept: the SSL object is not called again. Second value (memory
transport): true when the call left ciphertext to send."
  (declare (type octets buf) (type fixnum start end))
  (bt2:with-lock-held ((slot-value s 'lock))
    (let ((handle (slot-value s 'handle))
          (failure (slot-value s 'failure))
          (reading (eq fn #'cl-stack-ssl:ssl-read)))
      (cond
        ((null handle) :closed)
        ((eq failure :eof) (if reading 0 (%tls-write-after-eof s)))
        (failure failure)
        ((and (slot-value s 'notified) (not reading)) (%tls-write-after-notify s))
        (t
         (let* ((wbio (slot-value s 'wbio))
                (before (if wbio (cl-stack-ssl:bio-pending wbio) 0))
                (ret (funcall fn handle buf :start start :end end))
                (r (if (plusp ret)
                       ret
                       (let ((err (cl-stack-ssl:ssl-get-error handle ret)))
                         (cond ((= err cl-stack-ssl:+ssl-error-want-read+) :want-read)
                               ((= err cl-stack-ssl:+ssl-error-want-write+) :want-write)
                               ((= err cl-stack-ssl:+ssl-error-zero-return+) 0)
                               (t (%tls-failed s ret err reading)))))))
           (if (and wbio (> (cl-stack-ssl:bio-pending wbio) before))
               (progn (setf (slot-value s 'unsent) t)
                 (values r t))
               r)))))))

(defun %tls-keep-failure (s operation ret err queue ragged)
  "Under the lock: keep a failure of the SSL object → 0 (RAGGED and not strict:
read as end of file) or the TLS-IO-ERROR to signal."
  (let ((cause (make-condition 'cl-stack-ssl:ssl-io-error
                               :operation operation :ret ret :code err :queue queue)))
    (when ragged
      (setf (slot-value s 'ragged) t))
    (if (and ragged (not (slot-value s 'strict-eof)))
        (progn (setf (slot-value s 'failure) :eof) 0)
        (setf (slot-value s 'failure)
              (make-condition (if ragged 'tls-ragged-eof-error 'tls-io-error)
                              :stream s :cause cause
                              :operation operation :ret ret :code err :queue queue)))))

(defun %tls-failed (s ret err reading)
  "Under the lock: SSL_read / SSL_write returned RET with SSL_get_error ERR.
Keep the failure → 0 (a ragged end read as end of file) or the TLS-IO-ERROR."
  (%tls-keep-failure
   s (if reading "SSL_read" "SSL_write") ret err (cl-stack-ssl:ssl-error-queue)
   ;; The transport ended without close_notify: SSL_read returns 0 with
   ;; SSL_ERROR_SSL (OpenSSL 3+, "unexpected eof while reading") or
   ;; SSL_ERROR_SYSCALL (1.1.1). Protocol failures return -1.
   (and reading (zerop ret)
        (or (= err cl-stack-ssl:+ssl-error-ssl+)
            (= err cl-stack-ssl:+ssl-error-syscall+)))))

(defun %tls-transport-failed (s reading error)
  "Memory transport: the raw stream ended (ERROR NIL: end of file) or failed
with ERROR while the SSL object waited for input. Kept as OpenSSL's socket BIO
reports the same on a descriptor: SSL_ERROR_SYSCALL, return 0 at end of file
(a ragged end for a reader) and -1 for an error, whose report is the queue."
  (bt2:with-lock-held ((slot-value s 'lock))
    (when (and (slot-value s 'handle) (null (slot-value s 'failure)))
      (%tls-keep-failure s (if reading "SSL_read" "SSL_write")
                         (if error -1 0) cl-stack-ssl:+ssl-error-syscall+
                         (if error (list (princ-to-string error)) '())
                         (and reading (null error))))))

(defun %tls-write-after-eof (s)
  (make-condition 'tls-error :stream s
                             :message "the peer closed the TLS connection"))

(defun %tls-write-after-notify (s)
  (make-condition 'tls-error :stream s
                             :message "close_notify was sent: the TLS stream takes no more output"))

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
  "Run FN until it moves at least one octet. Waits for the transport outside
the lock, bounded by TIMEOUT (an idle window) and *IO-DEADLINE*; past them
CLASS is signalled with EXTEND-DEADLINE. → the count; 0 at end of file and,
for reads, once the raw stream is shut down or this one closed.
Memory transport: ciphertext a write leaves is sent by the caller
(%TLS-SEND-PENDING), after it has counted the octets as taken."
  (declare (type octets buf) (type fixnum start end))
  (let* ((raw (slot-value s 'raw))
         (memory (slot-value s 'wbio))
         (reading (eq class 'io-read-timeout))
         (idle-end (%idle-end timeout)))
    (flet ((stopped ()
             (if reading
                 (return-from %tls-transfer 0)
                 (error 'io-socket-error :stream s :message
                        (if (slot-value s 'closed)
                            "TLS stream is closed"
                            "stream is shut down"))))
           (wait-for-descriptor (direction)
             (declare (ignorable direction))
             #+sbcl
             (with-time-left (left idle-end s class timeout)
               (%counting-wait (raw)
                 (%sys-wait (deadline-stream-fd raw) direction left
                            (%wake-fd (slot-value raw 'wake)))))))
      (handler-bind ((error (lambda (e)
                              (declare (ignore e))
                              ;; a failure caused by our own shutdown
                              (when (and reading (slot-value raw 'shut))
                                (return-from %tls-transfer 0)))))
        (loop
          (when (slot-value raw 'shut) (stopped))
          (%check-io-cancel)
          (multiple-value-bind (r unsent) (%tls-step s fn buf start end)
            (when (typep r 'condition)
              (setf r (%tls-signal-failure s r)))
            ;; what a read or a handshake step wrote goes out before any wait
            (when (and unsent (or reading (not (integerp r))))
              (%tls-send-pending s (if reading 'io-write-timeout class)))
            (case r
              (:closed (stopped))
              (:want-read
               (if memory
                   (when (eq :timeout (%tls-feed s reading (%wait-end idle-end)))
                     (setf idle-end (%timed-out s class timeout idle-end)))
                   (wait-for-descriptor :input)))
              ;; a memory BIO takes every write
              (:want-write (unless memory (wait-for-descriptor :output)))
              (t (return r)))))))))

(defun %tls-feed (s reading deadline)
  "Memory transport: move ciphertext from the raw stream to the SSL object's
read BIO; what the raw stream already buffered (the handshake read through it)
goes first. DEADLINE: the absolute time to wait until, NIL for no limit, or
:NOW to take only what is there. → true when the caller should call the SSL
object again (input arrived, the transport ended or failed: kept as the
stream's failure), :TIMEOUT once DEADLINE passed, NIL when nothing is there
(:NOW). Only one thread reads the transport; another waits a moment for it."
  (let ((raw (slot-value s 'raw))
        (feed-lock (slot-value s 'feed-lock)))
    (if (bt2:acquire-lock feed-lock :wait nil)
        (unwind-protect
             (with-slots (ibuf ipos iend shut) raw
               (declare (type octets ibuf) (type fixnum ipos iend))
               (flet ((give (octets start end)
                        (declare (type octets octets))
                        (bt2:with-lock-held ((slot-value s 'lock))
                          (when (slot-value s 'handle)
                            (cl-stack-ssl:bio-write (slot-value s 'rbio) octets
                                                    :start start :end end)))
                        t))
                 (handler-case
                     (cond ((or (< ipos iend)
                                (and (eq deadline :now) (listen raw)))
                            (give ibuf ipos iend)
                            (setf ipos iend)
                            t)
                           ((eq deadline :now) nil)
                           (t
                            (let* ((netin (slot-value s 'netin))
                                   (n (%read-some raw netin 0 (length netin) deadline)))
                              (cond ((eq n :timeout) :timeout)
                                    (shut t)
                                    ((zerop n) (%tls-transport-failed s reading nil) t)
                                    (t (give netin 0 n))))))
                   ;; as OpenSSL's socket BIO: a transport error fails the SSL
                   ;; call (a reset, …); none after our own shutdown
                   (error (e)
                     (unless shut
                       (%tls-transport-failed s reading e))
                     t))))
          (bt2:release-lock feed-lock))
        (cond ((eq deadline :now) nil)
              ((and deadline (<= deadline (%now))) :timeout)
              (t (sleep 0.01) t)))))

(defun %tls-send-pending (s class)
  "Memory transport: send the ciphertext the SSL object wrote, in order, within
the raw stream's write timeout and *IO-DEADLINE* (CLASS with EXTEND-DEADLINE).
What a call that is unwound leaves is kept and sent by the next one."
  (when (and (slot-value s 'wbio) (slot-value s 'unsent))
    (let* ((raw (slot-value s 'raw))
           (timeout (deadline-stream-write-timeout raw))
           (idle-end (%idle-end timeout)))
      (bt2:with-lock-held ((slot-value s 'net-lock))
        (with-slots (netout nstart nend) s
          (declare (type octets netout) (type fixnum nstart nend))
          (loop
            (when (= nstart nend)
              (let ((n (bt2:with-lock-held ((slot-value s 'lock))
                         (let ((n (if (slot-value s 'handle)
                                      (max 0 (cl-stack-ssl:bio-read (slot-value s 'wbio) netout))
                                      0)))
                           (when (zerop n)
                             (setf (slot-value s 'unsent) nil))
                           n))))
                (when (zerop n) (return))
                (setf nstart 0 nend n)))
            (let ((r (%write-some raw netout nstart nend (%wait-end idle-end))))
              (if (eq r :timeout)
                  (setf idle-end (%timed-out s class timeout idle-end))
                  (progn (incf nstart r)
                    (setf idle-end (%idle-end timeout))))))))))
  nil)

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
                                               (deadline-stream-write-timeout raw)))
                    (%tls-send-pending s class))
        ;; keep what was not sent at the front of the buffer
        (when (plusp start)
          (replace obuf obuf :start2 start :end2 opos)
          (decf opos start)))))
  ;; ciphertext an earlier, unwound call left
  (%tls-send-pending s class)
  nil)

(defmethod trivial-gray-streams:stream-listen ((s tls-stream))
  "True when an octet can be read without waiting. Never blocks."
  (with-slots (ibuf ipos iend closed) s
    (cond ((< ipos iend) t)
          (closed nil)
          (t (loop
               (let ((r (%tls-step s #'cl-stack-ssl:ssl-read ibuf 0 +tls-buffer-size+)))
                 (cond ((and (integerp r) (plusp r))
                        (setf ipos 0 iend r)
                        (return t))
                       ;; memory transport: take what the raw stream has now
                       ((and (eq r :want-read) (slot-value s 'rbio)
                             (%tls-feed s t :now)))
                       (t (return nil)))))))))

(defmethod %fill ((s tls-stream)) (%tls-refill s))

(defmethod %read-direct ((s tls-stream) octets start end)
  (%tls-check-open s)
  (%tls-transfer s #'cl-stack-ssl:ssl-read octets start end 'io-read-timeout
                 (deadline-stream-read-timeout (slot-value s 'raw))))

(defmethod %check-writable ((s tls-stream))
  (%tls-check-open s)
  (when (slot-value s 'notified)
    (error (%tls-write-after-notify s))))

(defmethod %drain ((s tls-stream))
  (when (or (plusp (slot-value s 'opos)) (slot-value s 'unsent))
    (%tls-check-open s)
    (%tls-flush s)))

(defmethod %write-direct ((s tls-stream) octets start end progress)
  (let ((timeout (deadline-stream-write-timeout (slot-value s 'raw))))
    (loop while (< start end)
          do (incf start (%tls-transfer s #'cl-stack-ssl:ssl-write octets start end
                                        'io-write-timeout timeout))
             (funcall progress start)
             (%tls-send-pending s 'io-write-timeout))))

(defmethod open-stream-p ((s tls-stream))
  (not (slot-value s 'closed)))

(defun %ssl-close-notify (handle buf &key start end)
  "SSL_shutdown as a step of %TLS-TRANSFER: → 1 once our close_notify is with
the SSL object's BIO, else SSL_shutdown's failure for SSL_get_error."
  (declare (ignore buf start end))
  (let ((ret (cl-stack-ssl:ssl-shutdown handle)))
    (if (zerop ret) 1 ret)))

(defun %tls-notify (s class)
  "Send close_notify, once, without waiting for the peer's. Never after a
failure of the SSL object (OpenSSL: SSL_shutdown must not follow SSL_ERROR_SSL
/ SSL_ERROR_SYSCALL)."
  (unless (or (slot-value s 'notified) (slot-value s 'failure))
    (%tls-transfer s #'%ssl-close-notify (slot-value s 'obuf) 0 0 class
                   (deadline-stream-write-timeout (slot-value s 'raw)))
    (setf (slot-value s 'notified) t)
    (%tls-send-pending s class)))

(defun tls-close-notify (stream)
  "A TLS half close: flush STREAM's buffered output and send close_notify,
within the write timeout and *IO-DEADLINE* (IO-WRITE-TIMEOUT with
EXTEND-DEADLINE). The peer then reads a clean end of file. STREAM takes no
more output (a write signals TLS-ERROR) and still reads what the peer sends;
CLOSE frees it as before. Nothing is sent a second time, or after the TLS
connection failed or ended raggedly. → NIL."
  (check-type stream tls-stream)
  (%tls-check-open stream)
  (%tls-flush stream)
  (%tls-notify stream 'io-write-timeout)
  nil)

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
             (setf flushed t)
             ;; a peer that is gone takes no close_notify; a timeout is the
             ;; caller's to see
             (handler-case (%tls-notify s 'io-close-timeout)
               ((and error (not io-timeout)) () nil)))
        (setf (slot-value s 'closed) t)
        (bt2:with-lock-held ((slot-value s 'lock))
          (let ((handle (slot-value s 'handle)))
            (when handle
              (setf (slot-value s 'handle) nil
                    (cl-stack-ssl:ssl-stream-handle (slot-value s 'ssl)) nil)
              ;; frees the memory BIOs too
              (cl-stack-ssl:ssl-free handle))))
        ;; waiters wake, find no handle and stop
        (deadline-stream-shutdown raw)
        (close raw :abort (not flushed)))))
  t)

(defun %tls-handshake (raw constructor options handshake-timeout strict-eof)
  "CONSTRUCTOR (CL+SSL:MAKE-SSL-SERVER-STREAM or MAKE-SSL-CLIENT-STREAM) with
OPTIONS over RAW's transport: (DEADLINE-STREAM-FD RAW) where it has one, else
RAW itself with :UNWRAP-STREAM-P NIL inside WITH-TLS-IO; so too with a cancel
token in force, which cl+ssl's own waits on a descriptor would not see.
HANDSHAKE-TIMEOUT and *IO-DEADLINE* bound it. → the TLS-STREAM (WRAP-TLS). A
failure other than an IO-ERROR or a token's reason signals TLS-HANDSHAKE-ERROR;
any failure closes RAW."
  (let ((ok nil)
        (start (%now))
        (fd (and (null *io-cancel-tokens*) (deadline-stream-fd raw))))
    (unwind-protect
         (flet ((handshake ()
                  (handler-bind ((error
                                   (lambda (e)
                                     ;; io-socket's own (timeouts) pass as they are
                                     (unless (or (typep e 'io-error) (%io-cancel-p e))
                                       (stack-log:debug "io-socket tls handshake failed"
                                                        :peer (%log-peer raw)
                                                        :error (princ-to-string e))
                                       (error 'tls-handshake-error
                                              :stream raw :cause e
                                              :message "TLS handshake failed")))))
                    (if fd
                        (apply constructor fd options)
                        (with-tls-io
                          (apply constructor raw :unwrap-stream-p nil options))))))
           (prog1 (%wrap-tls (if handshake-timeout
                                 (with-io-deadline (handshake-timeout) (handshake))
                                 (handshake))
                             raw strict-eof (null fd))
             (setf ok t)
             (stack-log:debug "io-socket tls handshake" :peer (%log-peer raw)
                                                        :seconds (%ticks->seconds (- (%now) start))
                                                        :server (eq constructor #'cl+ssl:make-ssl-server-stream))))
      (unless ok
        (close raw :abort t)))))

(defun wrap-tls-server (raw &key certificate key password
                              (cipher-list cl+ssl:*default-cipher-list*)
                              (handshake-timeout 10) (strict-eof *tls-strict-eof*))
  "Make the server side of a TLS handshake on RAW, a DEADLINE-STREAM already
connected (SOCKET-ACCEPT, WRAP-SOCKET, or after plain text for STARTTLS), with
CERTIFICATE, KEY and PASSWORD (cl+ssl's MAKE-SSL-SERVER-STREAM; bind
CL+SSL:WITH-GLOBAL-CONTEXT around the call for a context of your own).
→ a TLS-STREAM over RAW. HANDSHAKE-TIMEOUT (seconds, or NIL for none) and
*IO-DEADLINE* bound the handshake: past them IO-TIMEOUT with EXTEND-DEADLINE
(operation :WAIT) on a descriptor; where the connection has none (Lisps other
than SBCL, named pipes) the handshake runs through WITH-TLS-IO and the timeout
is the connection's IO-READ-TIMEOUT or IO-WRITE-TIMEOUT, with no restart. A
failed handshake signals TLS-HANDSHAKE-ERROR (an IO-SOCKET-ERROR, the cl+ssl
condition as its cause). Any failure after the argument checks closes RAW.
STRICT-EOF: as WRAP-TLS."
  (check-type raw deadline-stream)
  (check-type handshake-timeout (or null (real 0)))
  (%tls-handshake raw #'cl+ssl:make-ssl-server-stream
                  (list :certificate certificate :key key :password password
                        :cipher-list cipher-list)
                  handshake-timeout strict-eof))

(defun tls-accept (listener &key certificate key password
                              (cipher-list cl+ssl:*default-cipher-list*)
                              timeout (handshake-timeout 10)
                              read-timeout write-timeout (nodelay t)
                              (strict-eof *tls-strict-eof*))
  "Take one connection from LISTENER (SOCKET-ACCEPT with TIMEOUT, READ-TIMEOUT,
WRITE-TIMEOUT, NODELAY) and make the server side of a TLS handshake on it
(WRAP-TLS-SERVER with the rest). → a TLS-STREAM, or NIL once the listener is
closed. A failed handshake closes the connection; the listener stays open.
A slow client holds up the caller for HANDSHAKE-TIMEOUT: a server for many
clients calls SOCKET-ACCEPT, then WRAP-TLS-SERVER in the connection's thread."
  (check-type handshake-timeout (or null (real 0)))
  (let ((raw (socket-accept listener :timeout timeout :read-timeout read-timeout
                                     :write-timeout write-timeout :nodelay nodelay)))
    (when raw
      (wrap-tls-server raw :certificate certificate :key key :password password
                           :cipher-list cipher-list
                           :handshake-timeout handshake-timeout
                           :strict-eof strict-eof))))

(defun %supplied-options (&rest triples)
  "TRIPLES: keyword, value, supplied-p, ... → a plist of the supplied ones, in order."
  (loop for (key value supplied-p) on triples by #'cdddr
        when supplied-p collect key and collect value))

(defun wrap-tls-client (raw &key (hostname nil hostname-p) (verify nil verify-p)
                              (alpn-protocols nil alpn-protocols-p)
                              (certificate nil certificate-p) (key nil key-p)
                              (password nil password-p)
                              (cipher-list nil cipher-list-p) (method nil method-p)
                              (handshake-timeout 10) (strict-eof *tls-strict-eof*))
  "Make the client side of a TLS handshake on RAW, a DEADLINE-STREAM already
connected (SOCKET-CONNECT, UNIX-CONNECT, PIPE-CONNECT, or after plain text for
STARTTLS). → a TLS-STREAM over RAW. HOSTNAME (SNI and the name VERIFY checks),
VERIFY, ALPN-PROTOCOLS, CERTIFICATE, KEY, PASSWORD, CIPHER-LIST and METHOD go
to cl+ssl's MAKE-SSL-CLIENT-STREAM; one not supplied is not passed, so cl+ssl's
default applies (VERIFY :REQUIRED unless changed there). HANDSHAKE-TIMEOUT and
the timeout cases: as TLS-ACCEPT. A failed handshake (not TLS, VERIFY refused
the certificate, ...) signals TLS-HANDSHAKE-ERROR, the cl+ssl condition as its
cause. Any failure after the argument checks closes RAW. STRICT-EOF: as
WRAP-TLS."
  (check-type raw deadline-stream)
  (check-type handshake-timeout (or null (real 0)))
  (%tls-handshake raw #'cl+ssl:make-ssl-client-stream
                  (%supplied-options :hostname hostname hostname-p
                                     :verify verify verify-p
                                     :alpn-protocols alpn-protocols alpn-protocols-p
                                     :certificate certificate certificate-p
                                     :key key key-p
                                     :password password password-p
                                     :cipher-list cipher-list cipher-list-p
                                     :method method method-p)
                  handshake-timeout strict-eof))

(defun tls-connect (host port &key connect-timeout read-timeout write-timeout (nodelay t)
                                (hostname nil hostname-p) (verify nil verify-p)
                                (alpn-protocols nil alpn-protocols-p)
                                (certificate nil certificate-p) (key nil key-p)
                                (password nil password-p)
                                (cipher-list nil cipher-list-p) (method nil method-p)
                                (handshake-timeout 10) (strict-eof *tls-strict-eof*))
  "Connect to HOST:PORT over TCP (SOCKET-CONNECT with CONNECT-TIMEOUT,
READ-TIMEOUT, WRITE-TIMEOUT, NODELAY) and make the client side of a TLS
handshake on it (WRAP-TLS-CLIENT with the rest). → a TLS-STREAM. HOSTNAME
defaults to HOST unless HOST is an IP address literal or an octet vector (SNI
carries no address); pass :HOSTNAME NIL to send none. Any failure after the
connect closes the connection."
  (check-type handshake-timeout (or null (real 0)))
  (let* ((hostname (cond (hostname-p hostname)
                         ((and (stringp host) (not (%address-literal host))) host)))
         (raw (socket-connect host port :connect-timeout connect-timeout
                                        :read-timeout read-timeout
                                        :write-timeout write-timeout :nodelay nodelay))
         (ok nil))
    (unwind-protect
         (prog1 (apply #'wrap-tls-client raw
                       :handshake-timeout handshake-timeout :strict-eof strict-eof
                       (%supplied-options :hostname hostname (or hostname-p hostname)
                                          :verify verify verify-p
                                          :alpn-protocols alpn-protocols alpn-protocols-p
                                          :certificate certificate certificate-p
                                          :key key key-p
                                          :password password password-p
                                          :cipher-list cipher-list cipher-list-p
                                          :method method method-p))
           (setf ok t))
      (unless ok
        (close raw :abort t)))))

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
