(in-package #:io-socket)

;;;; DEADLINE-STREAM: a binary Gray stream with 64 KiB input and output buffers
;;;; over a non-blocking socket. Every wait ends at the earlier of the stream's
;;;; idle window (READ-TIMEOUT / WRITE-TIMEOUT seconds without progress; any
;;;; octet moved restarts it) and *IO-DEADLINE*.

(defconstant +buffer-size+ 65536)

(defclass deadline-stream (trivial-gray-streams:fundamental-binary-input-stream
                           trivial-gray-streams:fundamental-binary-output-stream)
  ((socket :initarg :socket :reader deadline-stream-socket
           :documentation "The wrapped usocket:stream-usocket.")
   (fd :initarg :fd :initform nil :reader deadline-stream-fd
       :documentation "The OS socket descriptor (SBCL), or NIL. Give it to cl+ssl
for TLS and bound the handshake with WITH-IO-DEADLINE.")
   (read-timeout :initarg :read-timeout :initform nil
                 :accessor deadline-stream-read-timeout)
   (write-timeout :initarg :write-timeout :initform nil
                  :accessor deadline-stream-write-timeout)
   (ibuf :initform (make-array +buffer-size+ :element-type '(unsigned-byte 8))
         :type octets)
   (ipos :initform 0 :type fixnum)
   (iend :initform 0 :type fixnum)
   (obuf :initform (make-array +buffer-size+ :element-type '(unsigned-byte 8))
         :type octets)
   ;; unsent output is obuf[ostart, opos)
   (ostart :initform 0 :type fixnum)
   (opos :initform 0 :type fixnum)
   (closed :initform nil)))

(defmethod print-object ((s deadline-stream) out)
  (print-unreadable-object (s out :type t :identity t)
    (format out "~:[open~;closed~]~@[ fd ~a~]" (slot-value s 'closed)
            (slot-value s 'fd))))

(defmethod stream-element-type ((s deadline-stream))
  '(unsigned-byte 8))

(defun %check-open (s)
  (when (slot-value s 'closed)
    (error 'io-socket-error :stream s :message "stream is closed")))

;;; --- timeouts ----------------------------------------------------------------

(declaim (inline %idle-end))
(defun %idle-end (seconds)
  (and seconds (+ (%now) (%seconds->ticks seconds))))

(defun %timed-out (stream class idle-seconds idle-end)
  "Signal CLASS for a wait that ended at IDLE-END or *IO-DEADLINE*, with an
EXTEND-DEADLINE restart. Returns the idle end to keep waiting for."
  (let ((by-deadline (and *io-deadline*
                          (or (null idle-end) (<= *io-deadline* idle-end)))))
    (restart-case
        (error class :stream stream
                     :seconds (if by-deadline *io-deadline-seconds* idle-seconds))
      (extend-deadline (seconds)
        :report "Keep waiting for a number of seconds."
        :interactive (lambda ()
                       (format *query-io* "Seconds: ")
                       (force-output *query-io*)
                       (list (read *query-io*)))
        (when by-deadline
          (%extend-io-deadline seconds))
        (and idle-end
             (max idle-end (+ (%now) (%seconds->ticks seconds))))))))

;;; --- one non-blocking step, bounded by an absolute END ------------------------
;;; → a count (0 at EOF for reads), or :TIMEOUT once END has passed.

(defun %read-some (s buf start end deadline)
  (declare (type octets buf) (type fixnum start end))
  #+sbcl
  (let ((fd (slot-value s 'fd)))
    (loop
      (let ((n (%sys-recv fd buf start end)))
        (when n (return n)))
      (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
        (when (and left (<= left 0))
          (return :timeout))
        (%sys-wait fd :input left))))
  #-sbcl
  (let* ((sock (deadline-stream-socket s))
         (us (usocket:socket-stream sock))
         (left (and deadline (%ticks->seconds (- deadline (%now))))))
    (when (and left (<= left 0))
      (return-from %read-some :timeout))
    #+ccl
    (setf (ccl:stream-input-timeout us) left)
    #-ccl
    (when (and left (not (usocket:wait-for-input sock :timeout left :ready-only t)))
      (return-from %read-some :timeout))
    (handler-case
        (let ((b (read-byte us nil nil)))
          (if (null b)
              0
              (let ((i start))
                (setf (aref buf i) b)
                (incf i)
                ;; LISTEN is true at EOF on some Lisps: stop at the first NIL.
                (loop while (and (< i end) (listen us))
                      do (let ((next (read-byte us nil nil)))
                           (unless next (return))
                           (setf (aref buf i) next)
                           (incf i)))
                (- i start))))
      #+ccl
      (ccl::input-timeout () :timeout))))

(defun %write-some (s buf start end deadline)
  (declare (type octets buf) (type fixnum start end))
  #+sbcl
  (let ((fd (slot-value s 'fd)))
    (loop
      (let ((n (%sys-send fd buf start end)))
        (when (and n (plusp n)) (return n)))
      (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
        (when (and left (<= left 0))
          (return :timeout))
        (%sys-wait fd :output left))))
  #-sbcl
  (let ((us (usocket:socket-stream (deadline-stream-socket s)))
        (left (and deadline (%ticks->seconds (- deadline (%now))))))
    (when (and left (<= left 0))
      (return-from %write-some :timeout))
    #+ccl
    (setf (ccl:stream-output-timeout us) left)
    ;; Elsewhere a write is not bounded (README, Limits).
    (handler-case
        (progn (write-sequence buf us :start start :end end)
               (force-output us)
               (- end start))
      #+ccl
      (ccl::output-timeout () :timeout))))

;;; --- loops with idle windows and restarts -------------------------------------

(defun %read-into (s buf start end)
  "Read at least one octet into BUF[START,END), waiting within the read timeout
and *IO-DEADLINE*. → the count, 0 at EOF."
  (declare (type octets buf) (type fixnum start end))
  (%check-open s)
  (let* ((timeout (deadline-stream-read-timeout s))
         (idle-end (%idle-end timeout)))
    (loop
      (let ((r (%read-some s buf start end (%earliest idle-end *io-deadline*))))
        (if (eq r :timeout)
            (setf idle-end (%timed-out s 'io-read-timeout timeout idle-end))
            (return r))))))

(defun %refill (s)
  "Fill the empty input buffer. → octets now buffered, 0 at EOF."
  (let ((n (%read-into s (slot-value s 'ibuf) 0 +buffer-size+)))
    (setf (slot-value s 'ipos) 0
          (slot-value s 'iend) n)
    n))

(defun %write-all (s buf start end class progress)
  "Send BUF[START,END), calling PROGRESS with the new start after every send.
Each send restarts the write timeout's idle window."
  (declare (type octets buf) (type fixnum start end) (type function progress))
  (%check-open s)
  (let* ((timeout (deadline-stream-write-timeout s))
         (idle-end (%idle-end timeout)))
    (loop while (< start end)
          do (let ((r (%write-some s buf start end (%earliest idle-end *io-deadline*))))
               (if (eq r :timeout)
                   (setf idle-end (%timed-out s class timeout idle-end))
                   (progn
                     (incf start r)
                     (funcall progress start)
                     (setf idle-end (%idle-end timeout))))))))

(defun %flush (s &optional (class 'io-write-timeout))
  (with-slots (obuf ostart opos) s
    (when (< ostart opos)
      (%write-all s obuf ostart opos class
                  (lambda (new) (setf ostart new))))
    (setf ostart 0 opos 0))
  nil)

;;; --- Gray protocol -------------------------------------------------------------

(defmethod trivial-gray-streams:stream-read-byte ((s deadline-stream))
  (with-slots (ibuf ipos iend) s
    (declare (type octets ibuf) (type fixnum ipos iend))
    (when (>= ipos iend)
      (when (zerop (the fixnum (%refill s)))
        (return-from trivial-gray-streams:stream-read-byte :eof)))
    (prog1 (aref ibuf ipos)
      (setf ipos (1+ ipos)))))

(defmethod trivial-gray-streams:stream-read-sequence
    ((s deadline-stream) seq start end &key)
  (let ((end (or end (length seq)))
        (i start))
    (declare (type fixnum end i))
    (with-slots (ibuf ipos iend) s
      (declare (type octets ibuf) (type fixnum ipos iend))
      (loop while (< i end)
            do (cond ((< ipos iend)
                      (let ((n (min (- end i) (- iend ipos))))
                        (declare (type fixnum n))
                        (if (typep seq 'octets)
                            (replace (the octets seq) ibuf
                                     :start1 i :end1 (+ i n) :start2 ipos)
                            (replace seq ibuf :start1 i :end1 (+ i n) :start2 ipos))
                        (incf i n)
                        (incf ipos n)))
                     ((and (typep seq 'octets) (>= (- end i) +buffer-size+))
                      ;; Large request: straight into the caller's vector.
                      (let ((n (%read-into s seq i end)))
                        (declare (type fixnum n))
                        (when (zerop n) (return))
                        (incf i n)))
                     ((zerop (the fixnum (%refill s)))
                      (return)))))
    i))

(defmethod trivial-gray-streams:stream-write-byte ((s deadline-stream) byte)
  (with-slots (obuf opos) s
    (declare (type octets obuf) (type fixnum opos))
    (when (>= opos +buffer-size+)
      (%flush s))
    (setf (aref obuf opos) byte
          opos (1+ opos))
    byte))

(defmethod trivial-gray-streams:stream-write-sequence
    ((s deadline-stream) seq start end &key)
  (let ((end (or end (length seq)))
        (start start))
    (declare (type fixnum start end))
    (with-slots (obuf opos) s
      (declare (type octets obuf) (type fixnum opos))
      (loop while (< start end)
            do (if (and (typep seq 'octets) (>= (- end start) +buffer-size+))
                   ;; Large write: flush what is buffered, then send in place.
                   (progn
                     (%flush s)
                     (%write-all s seq start end 'io-write-timeout
                                 (lambda (new) (setf start new))))
                   (let ((n (min (- end start) (- +buffer-size+ opos))))
                     (declare (type fixnum n))
                     (if (typep seq 'octets)
                         (replace obuf (the octets seq) :start1 opos :start2 start :end2 (+ start n))
                         (replace obuf seq :start1 opos :start2 start :end2 (+ start n)))
                     (incf opos n)
                     (incf start n)
                     (when (>= opos +buffer-size+)
                       (%flush s)))))))
  seq)

(defmethod trivial-gray-streams:stream-finish-output ((s deadline-stream))
  (%flush s))

(defmethod trivial-gray-streams:stream-force-output ((s deadline-stream))
  (%flush s))

(defmethod trivial-gray-streams:stream-clear-output ((s deadline-stream))
  (setf (slot-value s 'ostart) 0
        (slot-value s 'opos) 0)
  nil)

(defmethod trivial-gray-streams:stream-listen ((s deadline-stream))
  "True when an octet can be read without waiting. Never blocks."
  (with-slots (ibuf ipos iend closed) s
    (cond ((< ipos iend) t)
          (closed nil)
          (t
           #+sbcl
           (let ((n (%sys-recv (slot-value s 'fd) ibuf 0 +buffer-size+)))
             (when (and n (plusp n))
               (setf ipos 0 iend n)
               t))
           #-sbcl
           (listen (usocket:socket-stream (deadline-stream-socket s)))))))

(defun wait-readable (stream &key timeout)
  "Wait until STREAM has an octet (or EOF) to read, at most TIMEOUT seconds and
never past *IO-DEADLINE*. → T when readable, NIL when the time ran out. Never
signals a timeout."
  (check-type stream deadline-stream)
  (with-slots (ipos iend fd) stream
    (or (< ipos iend)
        (let* ((end (%earliest (%idle-end timeout) *io-deadline*))
               (left (and end (max 0d0 (%ticks->seconds (- end (%now)))))))
          (%check-open stream)
          #+sbcl
          (and (%sys-wait fd :input left) t)
          #+ccl
          (let ((us (usocket:socket-stream (deadline-stream-socket stream))))
            (or (listen us)
                (and (ccl::process-input-wait (ccl::stream-device us :input)
                                              (and left (round (* 1000 left))))
                     t)))
          #-(or sbcl ccl)
          (and (usocket:wait-for-input (deadline-stream-socket stream)
                                       :timeout left :ready-only t)
               t)))))

(defmethod close ((s deadline-stream) &key abort)
  "Flush buffered output within the write timeout and *IO-DEADLINE* (unless
ABORT), then close the socket. A flush that runs out of time signals
IO-CLOSE-TIMEOUT; the socket is closed regardless. ABORT, or a flush that did
not finish, resets the connection (SO_LINGER 0) so the close never waits."
  (unless (slot-value s 'closed)
    (let ((flushed nil))
      (declare (ignorable flushed))
      (unwind-protect
           (unless abort
             (%flush s 'io-close-timeout)
             (setf flushed t))
        (setf (slot-value s 'closed) t)
        #+sbcl
        (unless flushed
          (%set-linger-zero (slot-value s 'fd)))
        (usocket:socket-close (deadline-stream-socket s))
        (call-next-method))))
  t)

(defun wrap-socket (socket &key read-timeout write-timeout)
  "Wrap the connected usocket:stream-usocket SOCKET in a DEADLINE-STREAM. The
socket is made non-blocking; do no more I/O on its own stream (octets already
buffered there are not seen)."
  (check-type socket usocket:stream-usocket)
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  #+sbcl
  (let* ((impl (usocket:socket socket))
         (fd (sb-bsd-sockets:socket-file-descriptor impl)))
    (setf (sb-bsd-sockets:non-blocking-mode impl) t)
    (%prepare-fd fd)
    (make-instance 'deadline-stream :socket socket :fd fd
                                    :read-timeout read-timeout
                                    :write-timeout write-timeout))
  #-sbcl
  (make-instance 'deadline-stream :socket socket
                                  :read-timeout read-timeout
                                  :write-timeout write-timeout))
