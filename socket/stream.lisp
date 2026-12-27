(in-package #:io-socket)

;;;; DEADLINE-STREAM: a binary Gray stream with 64 KiB input and output buffers
;;;; over a non-blocking socket. Every wait ends at the earlier of the stream's
;;;; idle window (READ-TIMEOUT / WRITE-TIMEOUT seconds without progress; any
;;;; octet moved restarts it) and *IO-DEADLINE*.

(defconstant +buffer-size+ 65536)

(defclass buffered-octet-stream (trivial-gray-streams:fundamental-binary-input-stream
                                 trivial-gray-streams:fundamental-binary-output-stream)
  ((ibuf :type octets)
   (ipos :initform 0 :type fixnum)
   (iend :initform 0 :type fixnum)
   (obuf :type octets)
   (opos :initform 0 :type fixnum)
   (closed :initform nil))
  (:documentation "The buffered binary Gray stream under DEADLINE-STREAM and
TLS-STREAM (io-protocol#68): input is ibuf[ipos,iend), output obuf up to opos.
A subclass gives the buffers (their sizes are its own) and the methods of
%FILL, %READ-DIRECT, %CHECK-WRITABLE, %DRAIN and %WRITE-DIRECT."))

(defgeneric %fill (stream)
  (:documentation "Refill STREAM's empty input buffer. → octets now buffered, 0
at end of file."))

(defgeneric %read-direct (stream octets start end)
  (:documentation "Read at least one octet straight into OCTETS[START,END), past
the input buffer. → the count, 0 at end of file."))

(defgeneric %check-writable (stream)
  (:documentation "Signal IO-SOCKET-ERROR when STREAM takes no more output."))

(defgeneric %drain (stream)
  (:documentation "Send all of STREAM's buffered output (within its write
timeout and *IO-DEADLINE*)."))

(defgeneric %write-direct (stream octets start end progress)
  (:documentation "Send OCTETS[START,END) past the empty output buffer, calling
PROGRESS with the new start after every send."))

(defclass deadline-stream (buffered-octet-stream)
  ((socket :initarg :socket :reader deadline-stream-socket
           :documentation "The wrapped usocket:stream-usocket.")
   (fd :initarg :fd :initform nil :reader deadline-stream-fd
       :documentation "The OS socket descriptor (SBCL), or NIL. Give it to cl+ssl
for TLS and bound the handshake with WITH-IO-DEADLINE.")
   (read-timeout :initarg :read-timeout :initform nil
                 :accessor deadline-stream-read-timeout)
   (write-timeout :initarg :write-timeout :initform nil
                  :accessor deadline-stream-write-timeout)
   ;; peer address taken at creation (WRAP-SOCKET): 4 / 16 octets + port, or NIL
   (peer-host :initarg :peer-host :initform nil)
   (peer-port :initarg :peer-port :initform nil)
   (ibuf :initform (make-array +buffer-size+ :element-type '(unsigned-byte 8)))
   (obuf :initform (make-array +buffer-size+ :element-type '(unsigned-byte 8)))
   ;; unsent output is obuf[ostart, opos)
   (ostart :initform 0 :type fixnum)
   ;; set by DEADLINE-STREAM-SHUTDOWN (and CLOSE), from any thread
   (shut :initform nil)
   ;; Windows: a loopback UDP socket every wait also watches (%MAKE-WAKE)
   (wake :initarg :wake :initform nil)
   ;; Windows named pipe (pipe.lisp): a %PIPE-IO, or NIL for a socket
   (pipe :initarg :pipe :initform nil)
   ;; ABCL: a (ByteBuffer . octet vector over it) for each direction, made on
   ;; first use (%NIO-BUFFER)
   #+abcl (nio-in :initform nil)
   #+abcl (nio-out :initform nil)
   ;; (count): threads now inside a wait on FD; CLOSE lets them leave before
   ;; it frees the descriptor
   (waiters :initform (atomic-protocol:make-atomic-integer))))

(defmethod print-object ((s deadline-stream) out)
  (print-unreadable-object (s out :type t :identity t)
    (format out "~a~@[ fd ~a~]"
            (cond ((slot-value s 'closed) "closed")
                  ((slot-value s 'shut) "shut down")
                  (t "open"))
            (slot-value s 'fd))))

(defun %check-open (s)
  (when (slot-value s 'closed)
    (error 'io-socket-error :stream s :message "stream is closed")))

(deftype %socket-cleanup-error ()
  "What closing or shutting down a socket that is already dead signals. Clean-up
sites drop these and let anything else (a programming error) through."
  '(or usocket:socket-error stream-error
    #+(or sbcl ecl) sb-bsd-sockets:socket-error
    #+ccl ccl:socket-error
    #+abcl java:java-exception))

(defun %log-peer (s)
  "S's peer for a log line (io-protocol#96): \"host:port\", or NIL when S is not
a DEADLINE-STREAM or has no IP peer."
  (when (typep s 'deadline-stream)
    (let ((host (slot-value s 'peer-host)))
      (and host (format nil "~a:~a" (%address-text host) (slot-value s 'peer-port))))))

;;; --- timeouts ----------------------------------------------------------------

(declaim (inline %idle-end))
(defun %idle-end (seconds)
  (and seconds (+ (%now) (%seconds->ticks seconds))))

; bound only by WITH-TLS-IO in io-socket/tls

(defun %timed-out (stream class idle-seconds idle-end)
  "Signal CLASS for a wait that ended at IDLE-END or *IO-DEADLINE*, with an
EXTEND-DEADLINE restart. Returns the idle end to keep waiting for."
  (%check-io-cancel)
  (when (%slice-ended-p idle-end)
    (return-from %timed-out idle-end))
  (let ((by-deadline (and *io-deadline*
                          (or (null idle-end) (<= *io-deadline* idle-end)))))
    (with-extend-deadline-restart ((seconds)
                                   (when (boundp '*tls-interrupt*) (setf *tls-interrupt* nil))
                                   (when by-deadline
                                     (%extend-io-deadline seconds))
                                   (and idle-end
                                        (max idle-end (+ (%now) (%seconds->ticks seconds)))))
      (let* ((seconds (if by-deadline *io-deadline-seconds* idle-seconds))
             (timeout (make-condition class :stream stream :seconds seconds)))
        (stack-log:debug "io-socket timeout" :condition class :seconds seconds
                                             :deadline (and by-deadline t) :peer (%log-peer stream))
        (when (boundp '*tls-interrupt*) (setf *tls-interrupt* timeout))
        (error timeout)))))

(defmacro with-time-left ((left end stream class timeout) &body wait)
  "One step of a bounded wait (io-protocol#64). LEFT: seconds to the earlier
of END (a place: the idle end) and *IO-DEADLINE*, NIL for no limit; with a
cancel token in force at most one slice, so WAIT must be one step of a loop.
None left: signal CLASS through %TIMED-OUT, store the idle end its
EXTEND-DEADLINE restart gives in END, → NIL. Else run WAIT. A canceled token's
reason is signalled first."
  `(progn
     (%check-io-cancel)
     (let ((,left (%seconds-left ,end)))
       (if (and ,left (<= ,left 0))
           (progn (setf ,end (%timed-out ,stream ,class ,timeout ,end))
             nil)
           (let ((,left (if *io-cancel-tokens* (min (or ,left +cancel-slice+) +cancel-slice+) ,left)))
             ,@wait)))))

(defmacro returning-when-closed ((closed value) &body body)
  "Run BODY. An ERROR it signals while the form CLOSED is true (our own close or
shutdown, from another thread, caused it) returns VALUE from here. Any other
error goes on untouched: the handlers above see it at its own site, with its
restarts (io-protocol#67)."
  (let ((block (gensym "CLOSED")))
    `(block ,block
       (handler-bind ((error (lambda (e)
                               (declare (ignore e))
                               (when ,closed
                                 (return-from ,block ,value)))))
         ,@body))))

;;; --- one non-blocking step, bounded by an absolute END ------------------------
;;; → a count (0 at EOF for reads), or :TIMEOUT once END has passed.

(defmacro %counting-wait ((stream) &body body)
  "Run BODY, a wait on STREAM's descriptor, counted in its WAITERS (an
ATOMIC-PROTOCOL:ATOMIC-INTEGER: a reader and a writer thread, or several
acceptors, may enter at once on every Lisp)."
  (let ((counter (gensym "WAITERS")))
    `(let ((,counter (slot-value ,stream 'waiters)))
       (atomic-protocol:atomic-integer-incf ,counter)
       (unwind-protect (progn ,@body)
         (atomic-protocol:atomic-integer-decf ,counter)))))

(defun %waiting-p (object)
  "True while a thread is inside a wait on OBJECT's descriptor (%COUNTING-WAIT)."
  (plusp (atomic-protocol:atomic-integer-value (slot-value object 'waiters))))

(defun %await-waiters (s seconds)
  "After DEADLINE-STREAM-SHUTDOWN: give threads still inside a wait on S's
descriptor up to SECONDS to leave it, so CLOSE never frees a descriptor that a
poll() or select() still watches (Linux: a close() does not wake poll(); SBCL
re-polls a descriptor that reports only POLLNVAL; a reused number would be
watched instead)."
  (let ((end (+ (%now) (%seconds->ticks seconds))))
    (loop while (and (%waiting-p s) (< (%now) end))
          do (sleep 0.001))))

(defun %read-some (s buf start end deadline)
  "→ a count, 0 at EOF (and once the stream is shut down), or :TIMEOUT."
  (declare (type octets buf) (type fixnum start end))
  #+(and sbcl win32)
  (when (slot-value s 'pipe)
    (return-from %read-some
      (if (slot-value s 'shut) 0 (%pipe-read-some s buf start end deadline))))
  #+sbcl
  (let ((fd (slot-value s 'fd))
        (wake (%wake-fd (slot-value s 'wake))))
    ;; A shutdown from another thread may close the descriptor under us: the
    ;; failing call then means end of file, not an error.
    (handler-bind ((io-socket-error
                     (lambda (e)
                       (declare (ignore e))
                       (when (slot-value s 'shut)
                         (return-from %read-some 0)))))
      (loop
        (when (slot-value s 'shut)
          (return 0))
        (let ((n (%sys-recv fd buf start end)))
          (when n (return n)))
        (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
          (when (and left (<= left 0))
            (return :timeout))
          (%counting-wait (s) (%sys-wait fd :input left wake))))))
  #+abcl
  (when (%java-channel-p (usocket:socket (deadline-stream-socket s)))
    (return-from %read-some (%channel-read-some s buf start end deadline)))
  #+ecl
  (return-from %read-some (%ecl-io-some s buf start end deadline nil))
  #-sbcl
  (let* ((sock (deadline-stream-socket s))
         (us (usocket:socket-stream sock))
         (left (and deadline (%ticks->seconds (- deadline (%now))))))
    (when (slot-value s 'shut)
      (return-from %read-some 0))
    (when (and left (<= left 0))
      (return-from %read-some :timeout))
    #+ccl
    (setf (ccl:stream-input-timeout us) left)
    #-ccl
    (when (and left (not (%wait-input sock left)))
      (return-from %read-some :timeout))
    (returning-when-closed ((slot-value s 'shut) 0)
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
                             (ccl::input-timeout () :timeout)))))

#+ecl
(defun %ecl-io-error (s n what)
  (error 'io-socket-error :stream s :code (- n)
                          :message (format nil "~a failed: errno ~a" what (- n))))

#+ecl
(defun %ecl-io-some (s buf start end deadline output)
  "ECL: one transfer on the descriptor within DEADLINE, in slices so a
shutdown or close from another thread is seen. → a count (0: end of file, or
shut down), or :TIMEOUT."
  (let ((fd (%ecl-fd (deadline-stream-socket s))))
    (loop
      (when (slot-value s 'shut)
        (if output (%check-not-shut s) (return 0)))
      (let ((n (%ecl-io fd buf start end output)))
        (cond ((null n))
              ((minusp n)
               (if (and (not output) (slot-value s 'shut))
                   (return 0)
                   (%ecl-io-error s n (if output "send" "recv"))))
              ((or (plusp n) (not output)) (return n))))
      (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
        (when (and left (<= left 0))
          (return :timeout))
        (%counting-wait (s)
          (%ecl-poll fd output (if left (min left 0.2) 0.2)))))))

(defun %check-not-shut (s)
  (when (slot-value s 'shut)
    (error 'io-socket-error :stream s :message "stream is shut down")))

(defun %write-some (s buf start end deadline)
  (declare (type octets buf) (type fixnum start end))
  (%check-not-shut s)
  #+(and sbcl win32)
  (when (slot-value s 'pipe)
    (return-from %write-some (%pipe-write-some s buf start end deadline)))
  #+sbcl
  (let ((fd (slot-value s 'fd))
        (wake (%wake-fd (slot-value s 'wake))))
    (loop
      (let ((n (%sys-send fd buf start end)))
        (when (and n (plusp n)) (return n)))
      (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
        (when (and left (<= left 0))
          (return :timeout))
        (%counting-wait (s) (%sys-wait fd :output left wake))
        (%check-not-shut s))))
  #+abcl
  (when (%java-channel-p (usocket:socket (deadline-stream-socket s)))
    (return-from %write-some (%channel-write-some s buf start end deadline)))
  #+ecl
  (return-from %write-some (%ecl-io-some s buf start end deadline t))
  #+(and ccl (not windows))
  (return-from %write-some (%ccl-write-some s buf start end deadline))
  #-sbcl
  (let ((us (usocket:socket-stream (deadline-stream-socket s)))
        (left (and deadline (%ticks->seconds (- deadline (%now))))))
    (when (and left (<= left 0))
      (return-from %write-some :timeout))
    #+ccl
    (setf (ccl:stream-output-timeout us) left)
    ;; Miser: SO_SNDTIMEO bounds each send(2) of the stream's flush; 0 = none.
    #+miser
    (setf (miser-socket:socket-option (usocket:socket (deadline-stream-socket s))
                                      :send-timeout)
          (if left (max left 0.001) 0))
    ;; Elsewhere a write is not bounded (README, Limits).
    (handler-case
        (progn (write-sequence buf us :start start :end end)
          (force-output us)
          (- end start))
      #+ccl
      (ccl::output-timeout () :timeout)
      #+miser
      (miser-socket:socket-timeout-error () :timeout))))

;;; --- loops with idle windows and restarts -------------------------------------

(defun %read-into (s buf start end)
  "Read at least one octet into BUF[START,END), waiting within the read timeout
and *IO-DEADLINE*. → the count, 0 at EOF."
  (declare (type octets buf) (type fixnum start end))
  (%check-open s)
  (let* ((timeout (deadline-stream-read-timeout s))
         (idle-end (%idle-end timeout)))
    (loop
      (%check-io-cancel)
      (let ((r (%read-some s buf start end (%wait-end idle-end))))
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
          do (%check-io-cancel)
             (let ((r (%write-some s buf start end (%wait-end idle-end))))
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

(defmethod %fill ((s deadline-stream)) (%refill s))

(defmethod %read-direct ((s deadline-stream) octets start end)
  (%read-into s octets start end))

(defmethod %check-writable ((s deadline-stream))
  (%check-open s)
  (%check-not-shut s))

(defmethod %drain ((s deadline-stream)) (%flush s))

(defmethod %write-direct ((s deadline-stream) octets start end progress)
  (%write-all s octets start end 'io-write-timeout progress))

;;; --- Gray protocol -------------------------------------------------------------

(defmethod stream-element-type ((s buffered-octet-stream))
  '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-read-byte ((s buffered-octet-stream))
  (with-slots (ibuf ipos iend) s
    (declare (type octets ibuf) (type fixnum ipos iend))
    (when (>= ipos iend)
      (when (zerop (the fixnum (%fill s)))
        (return-from trivial-gray-streams:stream-read-byte :eof)))
    (prog1 (aref ibuf ipos)
      (setf ipos (1+ ipos)))))

(defmethod trivial-gray-streams:stream-read-sequence
    ((s buffered-octet-stream) seq start end &key)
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
                     ((and (typep seq 'octets) (>= (- end i) (length ibuf)))
                      ;; Large request: straight into the caller's vector.
                      (let ((n (%read-direct s seq i end)))
                        (declare (type fixnum n))
                        (when (zerop n) (return))
                        (incf i n)))
                     ((zerop (the fixnum (%fill s)))
                      (return)))))
    i))

(defmethod trivial-gray-streams:stream-write-byte ((s buffered-octet-stream) byte)
  ;; io-protocol#49: a write to a closed or shut stream fails at once
  (%check-writable s)
  (with-slots (obuf opos) s
    (declare (type octets obuf) (type fixnum opos))
    (when (>= opos (length obuf))
      (%drain s))
    (setf (aref obuf opos) byte
          opos (1+ opos))
    byte))

(defmethod trivial-gray-streams:stream-write-sequence
    ((s buffered-octet-stream) seq start end &key)
  (%check-writable s)
  (let ((end (or end (length seq)))
        (start start))
    (declare (type fixnum start end))
    (with-slots (obuf opos) s
      (declare (type octets obuf) (type fixnum opos))
      (loop while (< start end)
            do (if (and (typep seq 'octets) (>= (- end start) (length obuf)))
                   ;; Large write: flush what is buffered, then send in place.
                   (progn
                     (%drain s)
                     (%write-direct s seq start end (lambda (new) (setf start new))))
                   (let ((n (min (- end start) (- (length obuf) opos))))
                     (declare (type fixnum n))
                     (if (typep seq 'octets)
                         (replace obuf (the octets seq) :start1 opos :start2 start :end2 (+ start n))
                         (replace obuf seq :start1 opos :start2 start :end2 (+ start n)))
                     (incf opos n)
                     (incf start n)
                     (when (>= opos (length obuf))
                       (%drain s)))))))
  seq)

(defmethod trivial-gray-streams:stream-finish-output ((s buffered-octet-stream))
  (%drain s))

(defmethod trivial-gray-streams:stream-force-output ((s buffered-octet-stream))
  (%drain s))

(defmethod trivial-gray-streams:stream-clear-output ((s buffered-octet-stream))
  (setf (slot-value s 'opos) 0)
  nil)

(defmethod trivial-gray-streams:stream-clear-output :after ((s deadline-stream))
  (setf (slot-value s 'ostart) 0))

(defmethod trivial-gray-streams:stream-listen ((s deadline-stream))
  "True when an octet can be read without waiting. Never blocks."
  (with-slots (ibuf ipos iend closed shut) s
    (cond ((< ipos iend) t)
          ((or closed shut) nil)
          #+(and sbcl win32)
          ((slot-value s 'pipe)
           (when (plusp (%pipe-available s))
             (let ((n (%read-some s ibuf 0 +buffer-size+ nil)))
               (when (and (integerp n) (plusp n))
                 (setf ipos 0 iend n)
                 t))))
          (t
           #+sbcl
           (let ((n (%sys-recv (slot-value s 'fd) ibuf 0 +buffer-size+)))
             (when (and n (plusp n))
               (setf ipos 0 iend n)
               t))
           #-sbcl
           (let ((n (%pull-available s)))
             (and n (plusp n)))))))

#-sbcl
(defun %pull-available (s)
  "Other Lisps: move what can be read without waiting into S's input buffer
(compacting it first). → octets buffered now, or NIL at end of file with
nothing buffered."
  (with-slots (ibuf ipos iend) s
    (declare (type octets ibuf) (type fixnum ipos iend))
    (when (plusp ipos)
      (replace ibuf ibuf :start2 ipos :end2 iend)
      (setf iend (- iend ipos) ipos 0))
    (let ((sock (deadline-stream-socket s)))
      #+abcl
      (when (%java-channel-p (usocket:socket sock))
        (loop while (< iend +buffer-size+)
              do (let ((n (%channel-read s ibuf iend +buffer-size+)))
                   (cond ((null n) (return))
                         ((zerop n) (return-from %pull-available
                                      (if (plusp iend) iend nil)))
                         (t (incf iend n)))))
        (return-from %pull-available iend))
      #+ecl
      (let ((fd (%ecl-fd sock)))
        (loop while (< iend +buffer-size+)
              do (let ((n (%ecl-io fd ibuf iend +buffer-size+ nil)))
                   (cond ((null n) (return))
                         ((zerop n) (return-from %pull-available
                                      (if (plusp iend) iend nil)))
                         ((minusp n) (%ecl-io-error s n "recv"))
                         (t (incf iend n)))))
        (return-from %pull-available iend))
      (let ((us (usocket:socket-stream sock)))
        (loop while (and (< iend +buffer-size+) (listen us))
              do (let ((b (read-byte us nil nil)))
                   ;; LISTEN is true at end of file on some Lisps
                   (unless b
                     (return-from %pull-available (if (plusp iend) iend nil)))
                   (setf (aref ibuf iend) b)
                   (incf iend)))
        iend))))

(defun deadline-stream-buffered-input (stream)
  "Octets STREAM has read from its socket into its input buffer and not yet
handed out: a READ-BYTE or READ-SEQUENCE of at most this many octets does not
touch the socket. Never blocks. 0 once closed."
  (check-type stream deadline-stream)
  (with-slots (ipos iend closed) stream
    (if closed 0 (- iend ipos))))

(defun deadline-stream-pending-input (stream)
  "Octets the peer sent that STREAM holds unread: its buffered input
(DEADLINE-STREAM-BUFFERED-INPUT) plus what the kernel holds on the descriptor
(FIONREAD; macOS SO_NREAD; Windows ioctlsocket FIONREAD). Unlike the kernel
count alone, it does not drop when LISTEN or a read pulls octets into the
buffer: it only falls as octets are consumed. Never blocks. Signals
IO-SOCKET-ERROR on a closed stream or when the kernel call fails.
→ (values total kernel-count). Outside SBCL the kernel count is not known:
→ (values buffered NIL)."
  (check-type stream deadline-stream)
  (%check-open stream)
  #+sbcl
  (let ((kernel #+win32 (if (slot-value stream 'pipe)
                            (%pipe-available stream)
                            (%sys-nread (slot-value stream 'fd)))
                #-win32 (%sys-nread (slot-value stream 'fd))))
    (values (+ (deadline-stream-buffered-input stream) kernel) kernel))
  #-sbcl
  (progn
    ;; no kernel count here: pull what is readable now into the buffer
    (handler-case (%pull-available stream)
      ;; a usocket stream (CCL) or a channel (ABCL) failed: as SBCL's kernel call
      ((or usocket:socket-error stream-error #+abcl java:java-exception) (e)
        (error 'io-socket-error :stream stream :cause e
                                :message (format nil "receive failed: ~a" e))))
    (values (deadline-stream-buffered-input stream) nil)))

(defun deadline-stream-peer-host (stream)
  "The peer's address when STREAM was made (SOCKET-CONNECT: the server;
SOCKET-ACCEPT: the client): a fresh octet vector, 4 for IPv4, 16 for IPv6,
network order, as the kernel reported it (an IPv4 client of a dual-stack
\"::\" listener is 16 octets, ::ffff:a.b.c.d). NIL for a stream with no IP
peer (Unix-domain socket, named pipe) or when the lookup failed. Still
answers after CLOSE. Text: (ip-protocol:ip-string (ip-protocol:ip-from-octets
host)). For a TLS-STREAM ask its TLS-STREAM-RAW."
  (check-type stream deadline-stream)
  (let ((host (slot-value stream 'peer-host)))
    (and host (copy-seq host))))

(defun deadline-stream-peer-port (stream)
  "The peer's port when STREAM was made, an integer. NIL exactly when
DEADLINE-STREAM-PEER-HOST is NIL. Still answers after CLOSE."
  (check-type stream deadline-stream)
  (slot-value stream 'peer-port))

(defun %wait-readable (stream left)
  "One wait of at most LEFT seconds (NIL: no limit). → true when STREAM is
readable or shut down."
  (with-slots (ipos iend fd wake shut) stream
    #+(and sbcl win32)
    (when (slot-value stream 'pipe)
      ;; A pipe has no readiness wait: read into the (empty) buffer.
      (return-from %wait-readable
        (let ((n (%read-some stream (slot-value stream 'ibuf) 0 +buffer-size+
                             (%idle-end left))))
          (cond ((eq n :timeout) shut)
                (t (setf ipos 0 iend n) t)))))
    (or (returning-when-closed (shut t)
          #+sbcl
          (and (%counting-wait (stream) (%sys-wait fd :input left (%wake-fd wake))) t)
          #+ccl
          (let ((us (usocket:socket-stream (deadline-stream-socket stream))))
            (or (listen us)
                (and (ccl::process-input-wait (ccl::stream-device us :input)
                                              (and left (round (* 1000 left))))
                     t)))
          #-(or sbcl ccl)
          (%wait-input (deadline-stream-socket stream) left))
        shut)))

(defun wait-readable (stream &key timeout)
  "Wait until STREAM has an octet (or EOF) to read, at most TIMEOUT seconds and
never past *IO-DEADLINE*. → T when readable, NIL when the time ran out. Never
signals a timeout; under WITH-IO-CANCEL a canceled token's reason is signalled.
A DEADLINE-STREAM-SHUTDOWN or CLOSE from another thread ends the wait at once
with T (the next read sees end of file)."
  (check-type stream deadline-stream)
  (with-slots (ipos iend shut) stream
    (or (< ipos iend)
        shut
        (let ((end (%idle-end timeout)))
          (%check-open stream)
          (loop
            (%check-io-cancel)
            (let* ((stop (%wait-end end))
                   (left (and stop (max 0d0 (%ticks->seconds (- stop (%now)))))))
              (when (%wait-readable stream left)
                (return t))
              (unless (%slice-ended-p end)
                (return nil))))))))

(defun deadline-stream-shutdown (stream)
  "End STREAM's traffic from any thread, without freeing its descriptor:
shutdown(2) both ways, and wake every thread waiting on STREAM. A read in
progress or started later returns end of file (READ-BYTE's EOF value,
READ-SEQUENCE's short count) once the buffered octets are consumed;
WAIT-READABLE returns T; a write signals IO-SOCKET-ERROR. The thread that owns
the stream still calls CLOSE. Idempotent. → NIL.

On Unix shutdown(2) itself wakes poll(); on Windows, where it does not wake
select(), every wait also watches a per-stream loopback UDP socket that gets a
datagram here."
  (check-type stream deadline-stream)
  (unless (slot-value stream 'shut)
    (setf (slot-value stream 'shut) t)
    (if (slot-value stream 'pipe)
        #+(and sbcl win32) (%pipe-wake stream) #-(and sbcl win32) nil
        (handler-case (%usocket-shutdown (deadline-stream-socket stream))
          ;; the socket is already dead: nothing left to shut down
          (%socket-cleanup-error () nil)))
    #+sbcl
    (%wake (slot-value stream 'wake)))
  nil)

(defmethod close ((s deadline-stream) &key abort)
  "Flush buffered output within the write timeout and *IO-DEADLINE* (unless
ABORT or the stream is shut down), then close the socket. A flush that runs out
of time signals IO-CLOSE-TIMEOUT; the socket is closed regardless. ABORT, or a
flush that did not finish, resets the connection (SO_LINGER 0) so the close
never waits. A thread waiting on S is woken first, as by
DEADLINE-STREAM-SHUTDOWN, and given up to a second to leave its wait before the
descriptor is freed. From another thread, prefer ABORT (the flush would race
that thread's writes) or DEADLINE-STREAM-SHUTDOWN."
  (unless (slot-value s 'closed)
    (let ((flushed (and (not abort) (slot-value s 'shut))))
      (declare (ignorable flushed))
      (unwind-protect
           (unless (or abort flushed)
             (%flush s 'io-close-timeout)
             (setf flushed t))
        (progn
          (setf (slot-value s 'closed) t)
          (let ((dropped (- (slot-value s 'opos) (slot-value s 'ostart))))
            (cond (flushed (stack-log:debug "io-socket closed" :peer (%log-peer s)))
                  ((plusp dropped)
                   (stack-log:warn "io-socket close reset the connection" :peer (%log-peer s)
                                                                          :dropped dropped))
                  (t (stack-log:debug "io-socket closed" :peer (%log-peer s) :reset t)))))
        (deadline-stream-shutdown s)
        (%await-waiters s 1)
        #+(and sbcl win32)
        (when (slot-value s 'pipe)
          (%pipe-close s))
        #+sbcl
        (unless (or flushed (slot-value s 'pipe))
          (%set-linger-zero (slot-value s 'fd)))
        (unwind-protect
             (unless (slot-value s 'pipe)
               #+sbcl (usocket:socket-close (deadline-stream-socket s))
               ;; other Lisps: the usocket stream may still hold unsent octets
               ;; (a timed-out flush); drop them, never wait
               #-sbcl (%usocket-close (deadline-stream-socket s) (not flushed)))
          #+sbcl
          (%close-wake (slot-value s 'wake))
          (call-next-method)))))
  t)

#+ccl
(defmethod open-stream-p ((s deadline-stream))
  ;; CCL's own method does not see a Gray stream's CLOSE
  (not (slot-value s 'closed)))

(defun %usocket-shutdown (usock)
  "shutdown(2) both ways on USOCK."
  #+abcl
  (let ((ch (usocket:socket usock)))
    (when (%java-channel-p ch)
      ;; each direction may already be shut, or the channel closed
      (handler-case (java:jcall "shutdownInput" ch) (java:java-exception () nil))
      (handler-case (java:jcall "shutdownOutput" ch) (java:java-exception () nil))
      (return-from %usocket-shutdown nil)))
  (usocket:socket-shutdown usock :io))

(defun %usocket-close (usock &optional abort)
  "Close USOCK (a stream or server usocket). ABORT: drop unsent output, and a
socket or stream error from the close is not signalled."
  (declare (ignorable abort))
  #+abcl
  (let ((ch (usocket:socket usock)))
    (when (%java-channel-p ch)
      (java:jcall "close" ch)
      (return-from %usocket-close nil)))
  (if abort
      (handler-case
          (progn
            #-sbcl
            (when (typep usock 'usocket:stream-usocket)
              (close (usocket:socket-stream usock) :abort t))
            (usocket:socket-close usock))
        ((or usocket:socket-error stream-error) () nil))
      (usocket:socket-close usock)))

(defun %ip-peer (host port)
  "HOST and PORT as usocket reported them → (values octets port), or (values
NIL NIL) unless they are an IP address (4 / 16 octets, or a CCL integer) and a
port."
  (if (and (typep port '(integer 0 65535))
           (or (typep host '(integer 0 #xFFFFFFFF))
               (and (vectorp host) (not (stringp host))
                    (member (length host) '(4 16))
                    (every (lambda (o) (typep o '(unsigned-byte 8))) host))))
      (values (%octets-host host) port)
      (values nil nil)))

(defun %peer-name (usock)
  "USOCK's peer → (values octets port), or (values NIL NIL) for a socket with
no IP peer or a failed lookup (a peer that already left must not fail
connect / accept)."
  (handler-case
      (let ((impl (usocket:socket usock)))
        (declare (ignorable impl))
        (cond #+abcl ((%java-channel-p impl) (%abcl-channel-peer impl))
              #+(and (or sbcl ecl) (not win32))
              ((typep impl 'sb-bsd-sockets:local-socket) (values nil nil))
              #+ccl
              ((not (member (ccl:socket-address-family impl) '(:internet :internet6)))
               (values nil nil))
              (t (multiple-value-bind (host port) (usocket:get-peer-name usock)
                   ;; Bound, not passed with multiple-value-call: a Windows AF_UNIX socket
                   ;; answers one NIL (#93).
                   (%ip-peer host port)))))
    ((or usocket:socket-error usocket:ns-error
         #+(or sbcl ecl) sb-bsd-sockets:socket-error
         #+ccl ccl:socket-error
         #+abcl java:java-exception)
        (e)
      (stack-log:debug "io-socket peer lookup failed" :error (princ-to-string e))
      (values nil nil))))

(defun wrap-socket (socket &key read-timeout write-timeout)
  "Wrap the connected usocket:stream-usocket SOCKET in a DEADLINE-STREAM. The
socket is made non-blocking; do no more I/O on its own stream (octets already
buffered there are not seen). The peer address is read here, once
(DEADLINE-STREAM-PEER-HOST)."
  (check-type socket usocket:stream-usocket)
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  #+sbcl
  (let* ((impl (usocket:socket socket))
         (fd (sb-bsd-sockets:socket-file-descriptor impl)))
    (setf (sb-bsd-sockets:non-blocking-mode impl) t)
    (%prepare-fd fd)
    (multiple-value-bind (peer-host peer-port) (%peer-name socket)
      (make-instance 'deadline-stream :socket socket :fd fd
                                      :wake (%make-wake)
                                      :read-timeout read-timeout
                                      :write-timeout write-timeout
                                      :peer-host peer-host
                                      :peer-port peer-port)))
  #+ecl
  (setf (sb-bsd-sockets:non-blocking-mode (usocket:socket socket)) t)
  #-sbcl
  (let ((socket #+abcl (%abcl-channel-usocket socket) #-abcl socket))
    (multiple-value-bind (peer-host peer-port) (%peer-name socket)
      (make-instance 'deadline-stream :socket socket
                                      :read-timeout read-timeout
                                      :write-timeout write-timeout
                                      :peer-host peer-host
                                      :peer-port peer-port))))
