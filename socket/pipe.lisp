(in-package #:io-socket)

;;;; Windows named pipes (io-protocol#21): PIPE-CONNECT and PIPE-LISTEN give a
;;;; DEADLINE-STREAM and a SOCKET-LISTENER (PIPE-LISTENER), so SOCKET-ACCEPT,
;;;; CLOSE-LISTENER, timeouts, *IO-DEADLINE* and DEADLINE-STREAM-SHUTDOWN work
;;;; as for sockets. Byte-mode pipes, overlapped I/O: every ReadFile /
;;;; WriteFile / ConnectNamedPipe waits on its event and on the stream's wake
;;;; event (WaitForMultipleObjects, slices of at most one second), and is
;;;; cancelled (CancelIoEx) when the time runs out or another thread shuts the
;;;; stream down. Each direction has its own OVERLAPPED and foreign buffer, so
;;;; one reader and one writer thread may share a stream.
;;;;
;;;; Other OSes: PIPE-CONNECT / PIPE-LISTEN signal IO-PROTOCOL:IO-UNIMPLEMENTED
;;;; (use UNIX-CONNECT / UNIX-LISTEN there).

(defun %pipe-name (name)
  "NAME as a full pipe path: \"foo\" → \"\\\\.\\pipe\\foo\"."
  (check-type name string)
  (if (and (>= (length name) 2) (string= "\\\\" name :end2 2))
      name
      (concatenate 'string "\\\\.\\pipe\\" name)))

#+(and sbcl win32)
(progn
  (defconstant +invalid-handle+ #xFFFFFFFFFFFFFFFF)
  (defconstant +pipe-buffer-size+ 65536)
  (defconstant +error-file-not-found+ 2)
  (defconstant +error-access-denied+ 5)
  (defconstant +error-broken-pipe+ 109)
  (defconstant +error-pipe-busy+ 231)
  (defconstant +error-no-data+ 232)
  (defconstant +error-pipe-not-connected+ 233)
  (defconstant +error-more-data+ 234)
  (defconstant +error-pipe-connected+ 535)
  (defconstant +error-operation-aborted+ 995)
  (defconstant +error-io-pending+ 997)
  (defconstant +wait-timeout+ #x102)

  (sb-alien:define-alien-routine ("GetLastError" %get-last-error) (sb-alien:unsigned 32))
  (sb-alien:define-alien-routine ("CreateNamedPipeW" %create-named-pipe) (sb-alien:unsigned 64)
    (name (sb-alien:c-string :external-format :ucs-2))
    (open-mode (sb-alien:unsigned 32)) (pipe-mode (sb-alien:unsigned 32))
    (max-instances (sb-alien:unsigned 32)) (out-size (sb-alien:unsigned 32))
    (in-size (sb-alien:unsigned 32)) (default-timeout (sb-alien:unsigned 32))
    (security sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("CreateFileW" %create-file) (sb-alien:unsigned 64)
    (name (sb-alien:c-string :external-format :ucs-2))
    (access (sb-alien:unsigned 32)) (share (sb-alien:unsigned 32))
    (security sb-sys:system-area-pointer) (disposition (sb-alien:unsigned 32))
    (flags (sb-alien:unsigned 32)) (template (sb-alien:unsigned 64)))
  (sb-alien:define-alien-routine ("WaitNamedPipeW" %wait-named-pipe) sb-alien:int
    (name (sb-alien:c-string :external-format :ucs-2)) (ms (sb-alien:unsigned 32)))
  (sb-alien:define-alien-routine ("ConnectNamedPipe" %connect-named-pipe) sb-alien:int
    (h (sb-alien:unsigned 64)) (overlapped sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("ReadFile" %read-file) sb-alien:int
    (h (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer) (n (sb-alien:unsigned 32))
    (done sb-sys:system-area-pointer) (overlapped sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("WriteFile" %write-file) sb-alien:int
    (h (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer) (n (sb-alien:unsigned 32))
    (done sb-sys:system-area-pointer) (overlapped sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("GetOverlappedResult" %get-overlapped-result) sb-alien:int
    (h (sb-alien:unsigned 64)) (overlapped sb-sys:system-area-pointer)
    (n sb-sys:system-area-pointer) (wait sb-alien:int))
  (sb-alien:define-alien-routine ("CancelIoEx" %cancel-io-ex) sb-alien:int
    (h (sb-alien:unsigned 64)) (overlapped sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("CreateEventW" %create-event) (sb-alien:unsigned 64)
    (security sb-sys:system-area-pointer) (manual-reset sb-alien:int)
    (initial sb-alien:int) (name sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("SetEvent" %set-event) sb-alien:int (h (sb-alien:unsigned 64)))
  (sb-alien:define-alien-routine ("ResetEvent" %reset-event) sb-alien:int (h (sb-alien:unsigned 64)))
  (sb-alien:define-alien-routine ("CloseHandle" %close-handle) sb-alien:int (h (sb-alien:unsigned 64)))
  (sb-alien:define-alien-routine ("WaitForMultipleObjects" %wait-for-multiple-objects)
      (sb-alien:unsigned 32)
    (count (sb-alien:unsigned 32)) (handles sb-sys:system-area-pointer)
    (wait-all sb-alien:int) (ms (sb-alien:unsigned 32)))
  (sb-alien:define-alien-routine ("PeekNamedPipe" %peek-named-pipe) sb-alien:int
    (h (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer) (size (sb-alien:unsigned 32))
    (read sb-sys:system-area-pointer) (avail sb-sys:system-area-pointer)
    (left sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("GetNamedPipeClientProcessId" %pipe-client-pid) sb-alien:int
    (h (sb-alien:unsigned 64)) (pid sb-sys:system-area-pointer))
  (sb-alien:define-alien-routine ("GetNamedPipeServerProcessId" %pipe-server-pid) sb-alien:int
    (h (sb-alien:unsigned 64)) (pid sb-sys:system-area-pointer))

  (defmacro %win-call (form)
    "FORM, one Win32 call; GetLastError() read in the very next form.
→ (values result last-error)."
    (let ((rv (gensym "RV")))
      `(let ((,rv ,form))
         (values ,rv (%get-last-error)))))

  (defun %win-error-text (code)
    (case code
      (2 "ERROR_FILE_NOT_FOUND (no such pipe)") (5 "ERROR_ACCESS_DENIED")
      (109 "ERROR_BROKEN_PIPE") (231 "ERROR_PIPE_BUSY") (232 "ERROR_NO_DATA")
      (233 "ERROR_PIPE_NOT_CONNECTED") (995 "ERROR_OPERATION_ABORTED")
      (t (format nil "Win32 error ~d" code))))

  (defun %pipe-error (operation name code &optional stream)
    (error 'io-socket-error
           :stream stream :code code
           :message (format nil "~a ~a failed: ~a" operation name (%win-error-text code))))

  (defun %null () (sb-sys:int-sap 0))

  (defun %make-event ()
    (let ((h (%create-event (%null) 1 0 (%null))))
      (when (zerop h)
        (%pipe-error "CreateEvent" "" (%get-last-error)))
      h))

  ;; One direction of a pipe: OVERLAPPED (32 octets on x64, hEvent at 24),
  ;; its event, a foreign buffer and a DWORD for the count.
  (defstruct (%pipe-op (:constructor %%make-pipe-op))
    (overlapped nil) (event 0) (buffer nil) (count nil))

  (defun %make-pipe-op (size)
    (let ((op (%%make-pipe-op :overlapped (sb-alien:make-alien (sb-alien:unsigned 8) 32)
                              :event (%make-event)
                              :buffer (and (plusp size)
                                           (sb-alien:make-alien (sb-alien:unsigned 8) size))
                              :count (sb-alien:make-alien (sb-alien:unsigned 32) 1))))
      op))

  (defun %pipe-op-sap (op slot)
    (sb-alien:alien-sap (slot-value op slot)))

  (defun %pipe-op-reset (op)
    (let ((sap (%pipe-op-sap op 'overlapped)))
      (dotimes (i 24) (setf (sb-sys:sap-ref-8 sap i) 0))
      (setf (sb-sys:sap-ref-64 sap 24) (%pipe-op-event op))
      (%reset-event (%pipe-op-event op))
      sap))

  (defun %free-pipe-op (op)
    (when op
      (%close-handle (%pipe-op-event op))
      (sb-alien:free-alien (%pipe-op-overlapped op))
      (when (%pipe-op-buffer op) (sb-alien:free-alien (%pipe-op-buffer op)))
      (sb-alien:free-alien (%pipe-op-count op))))

  ;; The pipe state of a DEADLINE-STREAM (its PIPE slot).
  (defstruct (%pipe-io (:constructor %make-pipe-io (handle name server)))
    handle name server
    (wake (%make-event))
    (reader (%make-pipe-op +pipe-buffer-size+))
    (writer (%make-pipe-op +pipe-buffer-size+)))

  (defun %wait-op (handle op wake end)
    "Wait for OP's pending I/O on HANDLE, until END (ticks, or NIL) or WAKE.
→ (values count error): COUNT octets done, or NIL with :TIMEOUT, :WOKEN or a
Win32 error code."
    (let ((handles (make-array 2 :element-type '(unsigned-byte 64)
                                 :initial-contents (list (%pipe-op-event op) wake)))
          (osap (%pipe-op-sap op 'overlapped))
          (nsap (%pipe-op-sap op 'count)))
      (flet ((result (wait)
               (multiple-value-bind (ok err) (%win-call (%get-overlapped-result handle osap nsap wait))
                 ;; ERROR_MORE_DATA: part of a longer message, the rest comes next
                 (if (and (zerop ok) (/= err +error-more-data+))
                     (values nil err)
                     (values (sb-sys:sap-ref-32 nsap 0) nil))))
             (cancel (why)
               (%cancel-io-ex handle osap)
               (multiple-value-bind (n err) (%win-call (%get-overlapped-result handle osap nsap 1))
                 ;; It may have finished before the cancel took.
                 (if (and (/= 0 n) (plusp (sb-sys:sap-ref-32 nsap 0)))
                     (values (sb-sys:sap-ref-32 nsap 0) nil)
                     (values nil (if (and (zerop n) (/= err +error-operation-aborted+)) err why))))))
        (loop
          (let* ((left (and end (%ticks->seconds (- end (%now)))))
                 (ms (if left (max 0 (min 1000 (ceiling (* 1000 left)))) 1000))
                 (r (sb-sys:with-pinned-objects (handles)
                      (%wait-for-multiple-objects 2 (sb-sys:vector-sap handles) 0 ms))))
            (cond ((= r 0) (return (result 0)))
                  ((= r 1) (return (cancel :woken)))
                  ((and (= r +wait-timeout+) left (<= left 1d-3))
                   (return (cancel :timeout)))
                  ((= r +wait-timeout+))
                  (t (return (cancel (%get-last-error))))))))))

  (defun %pipe-transfer (s op-key buf start end deadline)
    "One ReadFile (OP-KEY READER) or WriteFile (WRITER) of at most 64 KiB.
→ a count, 0 at end of file (reads) or once shut down, or :TIMEOUT."
    (declare (type octets buf) (type fixnum start end))
    (let* ((io (slot-value s 'pipe))
           (handle (%pipe-io-handle io))
           (op (slot-value io op-key))
           (reading (eq op-key 'reader))
           (n (min (- end start) +pipe-buffer-size+))
           (fbuf (%pipe-op-sap op 'buffer)))
      (unless reading
        (sb-sys:with-pinned-objects (buf)
          (sb-kernel:system-area-ub8-copy (sb-sys:vector-sap buf) start fbuf 0 n)))
      (flet ((done (count)
               (when (and reading count (plusp count))
                 (sb-sys:with-pinned-objects (buf)
                   (sb-kernel:system-area-ub8-copy fbuf 0 (sb-sys:vector-sap buf) start count)))
               count)
             (fail (code)
               (cond ((member code (list +error-broken-pipe+ +error-no-data+
                                         +error-pipe-not-connected+))
                      (if reading 0 (%pipe-error "WriteFile on" (%pipe-io-name io) code s)))
                     ((slot-value s 'shut) 0)
                     (t (%pipe-error (if reading "ReadFile on" "WriteFile on")
                                     (%pipe-io-name io) code s)))))
        (loop
          (let ((osap (%pipe-op-reset op)))
            (multiple-value-bind (ok err)
                (%win-call (if reading
                               (%read-file handle fbuf n (%null) osap)
                               (%write-file handle fbuf n (%null) osap)))
              (multiple-value-bind (count why)
                  (if (or (/= ok 0) (= err +error-io-pending+) (= err +error-more-data+))
                      (%counting-wait (s) (%wait-op handle op (%pipe-io-wake io) deadline))
                      (values nil err))
                (cond ((and count (plusp count)) (return (done count)))
                      (count)            ; 0 octets: a zero-length message, go on
                      ((eq why :timeout) (return :timeout))
                      ((eq why :woken)
                       (if reading (return 0) (%check-not-shut s)))
                      (t (return (fail why)))))))))))

  (defun %pipe-read-some (s buf start end deadline)
    (%pipe-transfer s 'reader buf start end deadline))

  (defun %pipe-write-some (s buf start end deadline)
    (%pipe-transfer s 'writer buf start end deadline))

  (defun %pipe-available (s)
    "Octets waiting in the pipe (PeekNamedPipe); 0 at end of file."
    (let ((avail (make-array 1 :element-type '(unsigned-byte 32) :initial-element 0)))
      (sb-sys:with-pinned-objects (avail)
        (if (zerop (%peek-named-pipe (%pipe-io-handle (slot-value s 'pipe)) (%null) 0 (%null)
                                     (sb-sys:vector-sap avail) (%null)))
            0
            (aref avail 0)))))

  (defun %pipe-wake (s)
    (%set-event (%pipe-io-wake (slot-value s 'pipe))))

  (defun %pipe-close (s)
    (let ((io (slot-value s 'pipe)))
      (%close-handle (%pipe-io-handle io))
      (%close-handle (%pipe-io-wake io))
      (%free-pipe-op (%pipe-io-reader io))
      (%free-pipe-op (%pipe-io-writer io))))

  (defun %pipe-peer-pid (s)
    (let ((io (slot-value s 'pipe))
          (pid (make-array 1 :element-type '(unsigned-byte 32) :initial-element 0)))
      (multiple-value-bind (ok err)
          (sb-sys:with-pinned-objects (pid)
            (%win-call (if (%pipe-io-server io)
                           (%pipe-client-pid (%pipe-io-handle io) (sb-sys:vector-sap pid))
                           (%pipe-server-pid (%pipe-io-handle io) (sb-sys:vector-sap pid)))))
        (when (zerop ok)
          (%pipe-error "GetNamedPipe*ProcessId on" (%pipe-io-name io) err s))
        (aref pid 0))))

  (defun %wrap-pipe (handle name server read-timeout write-timeout)
    (make-instance 'deadline-stream :socket nil :fd nil
                                    :pipe (%make-pipe-io handle name server)
                                    :read-timeout read-timeout
                                    :write-timeout write-timeout))

  ;; --- server -------------------------------------------------------------------

  (defun %create-pipe-instance (l first)
    "A new server end of L's pipe. FIRST: fail when the name is taken."
    (with-slots (path instances buffer-size reject-remote message) l
      (multiple-value-bind (h err)
          (%win-call (%create-named-pipe
                      path
                      ;; PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
                      ;; [| FILE_FLAG_FIRST_PIPE_INSTANCE]
                      (logior #x3 #x40000000 (if first #x80000 0))
                      ;; PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, or
                      ;; PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE;
                      ;; [| PIPE_REJECT_REMOTE_CLIENTS]
                      (logior (if message #x6 0) (if reject-remote #x8 0))
                      instances buffer-size buffer-size 0 (%null)))
        (when (= h +invalid-handle+)
          (%pipe-error "CreateNamedPipe" path err))
        h)))

  (defun %pipe-accept (l timeout read-timeout write-timeout)
    (with-slots (pending accept-op path closed) l
      (let ((end (%idle-end timeout)))
        (loop
          (when closed (return nil))
          (%check-io-cancel)
          (let ((osap (%pipe-op-reset accept-op)))
            (multiple-value-bind (ok err) (%win-call (%connect-named-pipe pending osap))
              (let ((connected
                      (cond ((/= ok 0) t)
                            ((= err +error-pipe-connected+) t)
                            ((/= err +error-io-pending+) (%pipe-error "ConnectNamedPipe" path err))
                            (t
                             (let ((stop (%wait-end end)))
                               (multiple-value-bind (n why)
                                   (%counting-wait (l)
                                     (%wait-op pending accept-op (slot-value l 'wake-event) stop))
                                 (cond (n t)
                                       ((eq why :woken) (return nil))
                                       ((eq why :timeout)
                                        (setf end (%timed-out nil 'io-accept-timeout timeout end))
                                        nil)
                                       ;; the client left before we took it
                                       ((member why (list +error-no-data+ +error-broken-pipe+))
                                        (ignore-errors (%close-handle pending))
                                        (setf pending (%create-pipe-instance l nil))
                                        nil)
                                       (t (%pipe-error "ConnectNamedPipe" path why)))))))))
                (when connected
                  (let ((h pending))
                    (setf pending (%create-pipe-instance l nil))
                    (return (%wrap-pipe h path t read-timeout write-timeout))))))))))))

;;; --- listener class and public API ----------------------------------------------

(defclass pipe-listener (socket-listener)
  ((instances :initarg :instances :initform 255)
   (buffer-size :initarg :buffer-size :initform 65536)
   (reject-remote :initarg :reject-remote :initform t)
   (message :initarg :message :initform nil)
   ;; the server end waiting for the next client
   (pending :initform nil)
   (accept-op :initform nil)
   (wake-event :initform nil))
  (:documentation "A Windows named pipe server. Made by PIPE-LISTEN;
SOCKET-ACCEPT and CLOSE-LISTENER work on it. SOCKET-LISTENER-PATH is the full
pipe name."))

(defun pipe-listen (name &key (instances 255) (buffer-size 65536) (reject-remote t) message)
  "Serve the Windows named pipe NAME (\"svc\" means \"\\\\.\\pipe\\svc\").
→ a PIPE-LISTENER for SOCKET-ACCEPT, which gives DEADLINE-STREAMs. A name
another server holds signals IO-SOCKET-ERROR. INSTANCES caps the connections
open at once (1-255); REJECT-REMOTE (default T) refuses clients on other
machines. MESSAGE: a message-type pipe, where every flush of a stream
is one message (what Python's multiprocessing.connection Client expects); reads
still see a byte stream. Windows only; elsewhere IO-PROTOCOL:IO-UNIMPLEMENTED."
  (declare (ignorable name reject-remote message))
  (check-type instances (integer 1 255))
  (check-type buffer-size (integer 0))
  #-(and sbcl win32)
  (error 'io-protocol:io-unimplemented :message "named pipes are Windows only")
  #+(and sbcl win32)
  (let ((l (make-instance 'pipe-listener :socket nil :fd nil :path (%pipe-name name)
                                         :instances instances :buffer-size buffer-size
                                         :reject-remote reject-remote :message message)))
    (setf (slot-value l 'wake-event) (%make-event)
          (slot-value l 'accept-op) (%make-pipe-op 0))
    (handler-bind ((error (lambda (e)
                            (declare (ignore e))
                            (%close-handle (slot-value l 'wake-event))
                            (%free-pipe-op (slot-value l 'accept-op))
                            (setf (slot-value l 'accept-op) nil))))
      (setf (slot-value l 'pending) (%create-pipe-instance l t)))
    l))

(defun %close-pipe-listener (l)
  "CLOSE-LISTENER of a PIPE-LISTENER (the closed flag is already set)."
  #-(and sbcl win32) (declare (ignore l))
  #+(and sbcl win32)
  (progn
    (%set-event (slot-value l 'wake-event))
    (%await-waiters l 1)
    (with-slots (pending accept-op wake-event) l
      (when pending (%close-handle pending) (setf pending nil))
      (%free-pipe-op accept-op)
      (setf accept-op nil)
      (%close-handle wake-event))))

(defmethod %listener-host ((listener pipe-listener))
  nil)

(defmethod %listener-port ((listener pipe-listener))
  nil)

(defmethod %accept ((listener pipe-listener) timeout read-timeout write-timeout nodelay)
  (declare (ignore nodelay) (ignorable timeout read-timeout write-timeout))
  #+(and sbcl win32) (%pipe-accept listener timeout read-timeout write-timeout)
  #-(and sbcl win32) (error 'io-protocol:io-unimplemented :message "named pipes are Windows only"))

(defmethod %release-listener ((listener pipe-listener))
  (%close-pipe-listener listener))

(defun pipe-connect (name &key connect-timeout read-timeout write-timeout)
  "Connect to the Windows named pipe NAME (\"svc\" means \"\\\\.\\pipe\\svc\").
→ a DEADLINE-STREAM. While every instance is busy the connect waits, bounded
by CONNECT-TIMEOUT and *IO-DEADLINE* (IO-CONNECT-TIMEOUT); no such pipe signals
IO-SOCKET-ERROR. Windows only; elsewhere IO-PROTOCOL:IO-UNIMPLEMENTED."
  (declare (ignorable name))
  (check-type connect-timeout (or null (real 0)))
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  #-(and sbcl win32)
  (error 'io-protocol:io-unimplemented :message "named pipes are Windows only")
  #+(and sbcl win32)
  (let ((path (%pipe-name name))
        (end (%idle-end connect-timeout)))
    (loop
      (multiple-value-bind (h err)
          ;; GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, FILE_FLAG_OVERLAPPED
          (%win-call (%create-file path #xC0000000 0 (%null) 3 #x40000000 0))
        (cond ((/= h +invalid-handle+)
               (return (%wrap-pipe h path nil read-timeout write-timeout)))
              ((/= err +error-pipe-busy+)
               (%pipe-error "connect to" path err))
              (t
               (with-time-left (left end nil 'io-connect-timeout connect-timeout)
                 (%wait-named-pipe path (if left
                                            (max 1 (min 1000 (ceiling (* 1000 left))))
                                            1000)))))))))
