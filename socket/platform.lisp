(in-package #:io-socket)

;;;; Non-blocking socket primitives on the OS descriptor (SBCL, sb-alien; no
;;;; cffi). Every function takes the descriptor FD and a
;;;; (SIMPLE-ARRAY (UNSIGNED-BYTE 8) (*)).
;;;;
;;;;   %SYS-RECV fd buf start end → count, 0 at EOF, NIL when it would block
;;;;   %SYS-SEND fd buf start end → count, NIL when it would block
;;;;   %SYS-WAIT fd direction seconds → T when usable, NIL after SECONDS
;;;;            (NIL seconds: no limit). DIRECTION :INPUT, :OUTPUT or :CONNECT.
;;;;   %SYS-NREAD fd → octets the kernel holds unread on FD (FIONREAD)
;;;;
;;;; Unix: recv/send + SB-SYS:WAIT-UNTIL-FD-USABLE (poll). Windows: Winsock
;;;; recv/send/select, never usocket:wait-for-input (WSAEventSelect side
;;;; effects, no write readiness).

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defconstant +sol-socket+ #+linux 1 #-linux #xffff)
(defconstant +so-linger+ #+linux 13 #-linux #x80)

#+(or sbcl ecl)
(defun %stream-usocket (sock)
  "A usocket:stream-usocket over the connected SB-BSD-SOCKETS socket SOCK, with a
fully buffered binary stream (SBCL, and ECL's sockets module)."
  (usocket:make-stream-socket
   :socket sock
   :stream (sb-bsd-sockets:socket-make-stream sock :input t :output t :buffering :full
                                                   :element-type '(unsigned-byte 8))))

;;; --- errno and Winsock codes (io-protocol#84) -----------------------------------

(defmacro define-errnos (&rest rows)
  "Each row (NAME &key linux bsd windows) defines +NAME+, the code on this
platform (NIL where it has none), and a row of *ERRNO-TABLE*."
  (let ((pairs '()))
    `(progn
       ,@(loop for (name . codes) in rows
               for code = (getf codes #+win32 :windows #+(and linux (not win32)) :linux
                                #-(or win32 linux) :bsd)
               for constant = (intern (format nil "+~a+" (symbol-name name)))
               do (when code (push (cons (symbol-name name) code) pairs))
               collect `(defconstant ,constant ,code))
       (defparameter *errno-table* ',(reverse pairs)
         "(name . code) for every code DEFINE-ERRNOS knows on this platform, in
row order: the first name of a code is the one %ERRNO-NAME gives."))))

(define-errnos
    (eintr :linux 4 :bsd 4 :windows 10004)
    (ewouldblock :linux 11 :bsd 35 :windows 10035)
  (eagain :linux 11 :bsd 35)
  (einprogress :linux 115 :bsd 36 :windows 10036)
  (ealready :linux 114 :bsd 37 :windows 10037)
  (enotsock :linux 88 :bsd 38 :windows 10038)
  (emsgsize :linux 90 :bsd 40 :windows 10040)
  (einval :linux 22 :bsd 22 :windows 10022)
  (eaddrinuse :linux 98 :bsd 48 :windows 10048)
  (eaddrnotavail :linux 99 :bsd 49 :windows 10049)
  (enetdown :linux 100 :bsd 50 :windows 10050)
  (enetunreach :linux 101 :bsd 51 :windows 10051)
  (enetreset :linux 102 :bsd 52 :windows 10052)
  (econnaborted :linux 103 :bsd 53 :windows 10053)
  (econnreset :linux 104 :bsd 54 :windows 10054)
  (eisconn :linux 106 :bsd 56 :windows 10056)
  (enotconn :linux 107 :bsd 57 :windows 10057)
  (eshutdown :linux 108 :bsd 58 :windows 10058)
  (etimedout :linux 110 :bsd 60 :windows 10060)
  (econnrefused :linux 111 :bsd 61 :windows 10061)
  (ehostunreach :linux 113 :bsd 65 :windows 10065)
  (eproto :linux 71))

(defun %errno-name (code)
  "CODE's name from *ERRNO-TABLE* (\"ECONNRESET\"; on Windows \"WSAECONNRESET\"), or
NIL. Windows: 0 is a lost code (%WS-CALL), and an unknown one \"WSA error\"."
  (let ((name (car (rassoc code *errno-table*))))
    #+win32 (cond ((eql code 0) "WSA error code lost")
                  (name (format nil "WSA~a" name))
                  (t "WSA error"))
    #-win32 name))

(defun %errno-text (code)
  "The text of the OS error CODE, for messages, on every Lisp."
  #+(and sbcl (not win32)) (sb-int:strerror code)
  #+(and sbcl win32) (%errno-name code)
  #+ccl (ccl::%strerror code)
  #+ecl (%ecl-strerror code)
  #-(or sbcl ccl ecl) (or (%errno-name code) code))

#+sbcl
(defun %socket-errno (condition)
  "The errno (Windows: WSA code) of an SB-BSD-SOCKETS:SOCKET-ERROR. The one use
of that SBCL internal reader (internals.lisp)."
  (sb-bsd-sockets::socket-error-errno condition))

#+sbcl
(progn
  (defun %socket-error (operation code)
    (error 'io-socket-error
           :code code
           :message (format nil "~(~a~) failed: ~a" operation (%errno-text code))))

  #-win32
  (progn
    (sb-alien:define-alien-routine ("recv" %unix-recv) sb-alien:long
      (fd sb-alien:int) (buf sb-sys:system-area-pointer)
      (len sb-alien:unsigned-long) (flags sb-alien:int))
    (sb-alien:define-alien-routine ("send" %unix-send) sb-alien:long
      (fd sb-alien:int) (buf sb-sys:system-area-pointer)
      (len sb-alien:unsigned-long) (flags sb-alien:int))
    (sb-alien:define-alien-routine ("setsockopt" %unix-setsockopt) sb-alien:int
      (fd sb-alien:int) (level sb-alien:int) (name sb-alien:int)
      (value sb-sys:system-area-pointer) (len sb-alien:unsigned-int))
    (sb-alien:define-alien-routine ("getsockopt" %unix-getsockopt) sb-alien:int
      (fd sb-alien:int) (level sb-alien:int) (name sb-alien:int)
      (value sb-sys:system-area-pointer) (len sb-sys:system-area-pointer))
    #-darwin
    (sb-alien:define-alien-routine ("ioctl" %unix-ioctl-ptr) sb-alien:int
      (fd sb-alien:int) (request sb-alien:unsigned-long)
      (arg sb-sys:system-area-pointer))

    ;; Linux MSG_NOSIGNAL: a send to a reset socket returns EPIPE instead of
    ;; raising SIGPIPE. macOS has no such flag: SO_NOSIGPIPE (%PREPARE-FD).
    (defconstant +send-flags+ #+linux #x4000 #-linux 0)

    (declaim (inline %retry-errno-p))
    (defun %retry-errno-p (errno)
      (or (= errno +eagain+)
          (= errno +ewouldblock+)
          (= errno +eintr+)))

    (defun %sys-recv (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (let ((n (sb-sys:with-pinned-objects (buf)
                 (%unix-recv fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                             (- end start) 0))))
        (if (minusp n)
            (let ((errno (sb-alien:get-errno)))
              (if (%retry-errno-p errno) nil (%socket-error :recv errno)))
            n)))

    (defun %sys-send (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (let ((n (sb-sys:with-pinned-objects (buf)
                 (%unix-send fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                             (- end start) +send-flags+))))
        (if (minusp n)
            (let ((errno (sb-alien:get-errno)))
              (if (%retry-errno-p errno) nil (%socket-error :send errno)))
            n)))

    (defun %sys-wait (fd direction seconds &optional wake)
      ;; Our own windows already include *IO-DEADLINE*; SBCL's deadline must
      ;; not fire inside this wait (it would surface as a :WAIT timeout).
      ;; WAKE is for Windows: here shutdown(2) itself wakes poll().
      (declare (ignore wake))
      (let ((sb-impl::*deadline* nil))
        (sb-sys:wait-until-fd-usable fd (if (eq direction :input) :input :output)
                                     (and seconds (max 0 seconds))
                                     nil)))

    (defun %setsockopt-ints (fd level name &rest ints)
      (let ((v (make-array (length ints) :element-type '(signed-byte 32)
                                         :initial-contents ints)))
        (sb-sys:with-pinned-objects (v)
          (%unix-setsockopt fd level name (sb-sys:vector-sap v) (* 4 (length ints))))))

    (defun %sys-nread (fd)
      "Octets the kernel holds unread on socket FD. macOS: getsockopt SO_NREAD,
since ioctl's variadic third argument goes on the stack on arm64, which a plain
foreign call does not do. Elsewhere ioctl FIONREAD (Linux SIOCINQ #x541B, BSD
#x4004667F), whose variadic argument is passed like any other there."
      (let ((v (make-array 1 :element-type '(signed-byte 32) :initial-element 0)))
        (sb-sys:with-pinned-objects (v)
          (let ((rv #+darwin
                    (let ((len (make-array 1 :element-type '(unsigned-byte 32)
                                             :initial-element 4)))
                      (sb-sys:with-pinned-objects (len)
                        ;; SOL_SOCKET, SO_NREAD #x1020
                        (%unix-getsockopt fd +sol-socket+ #x1020 (sb-sys:vector-sap v)
                                          (sb-sys:vector-sap len))))
                    #-darwin
                    (%unix-ioctl-ptr fd #+linux #x541B #-linux #x4004667F
                                     (sb-sys:vector-sap v))))
            (if (minusp rv)
                (%socket-error :fionread (sb-alien:get-errno))
                (max 0 (aref v 0)))))))

    (defun %set-linger-zero (fd)
      ;; struct linger { int l_onoff; int l_linger; }
      (%setsockopt-ints fd +sol-socket+ +so-linger+ 1 0))

    ;; shutdown(2) wakes poll() here: no wake socket.
    (defun %make-wake () nil)
    (defun %wake-fd (wake) (declare (ignore wake)) nil)
    (defun %wake (wake) (declare (ignore wake)) nil)
    (defun %close-wake (wake) (declare (ignore wake)) nil)
    (defun %prepare-fd (fd)
      #+darwin (%setsockopt-ints fd +sol-socket+ #x1022 1) ; SO_NOSIGPIPE
      #-darwin (declare (ignore fd))
      nil))

  #+win32
  (progn
    (sb-alien:define-alien-type nil
        (sb-alien:struct %ws-fd-set
                         ;; u_int fd_count, padded to the SOCKET size on Win64
                         (count (sb-alien:unsigned 64))
                         (array (array (sb-alien:unsigned 64) 64))))
    (sb-alien:define-alien-type nil
        (sb-alien:struct %ws-timeval
                         (sec (sb-alien:signed 32))
                         (usec (sb-alien:signed 32))))
    (sb-alien:define-alien-routine ("select" %ws-select) sb-alien:int
      (nfds sb-alien:int) (readfds (* t)) (writefds (* t)) (exceptfds (* t))
      (timeout (* t)))
    (sb-alien:define-alien-routine ("recv" %ws-recv) sb-alien:int
      (s (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer)
      (len sb-alien:int) (flags sb-alien:int))
    (sb-alien:define-alien-routine ("send" %ws-send) sb-alien:int
      (s (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer)
      (len sb-alien:int) (flags sb-alien:int))
    (sb-alien:define-alien-routine ("setsockopt" %ws-setsockopt) sb-alien:int
      (s (sb-alien:unsigned 64)) (level sb-alien:int) (name sb-alien:int)
      (value sb-sys:system-area-pointer) (len sb-alien:int))
    (sb-alien:define-alien-routine ("ioctlsocket" %ws-ioctlsocket) sb-alien:int
      (s (sb-alien:unsigned 64)) (cmd (sb-alien:signed 32))
      (argp sb-sys:system-area-pointer))
    (sb-alien:define-alien-routine ("SetHandleInformation" %set-handle-information) (sb-alien:signed 32)
      (handle (sb-alien:unsigned 64)) (mask (sb-alien:unsigned 32)) (flags (sb-alien:unsigned 32)))
    (sb-alien:define-alien-routine ("WSAGetLastError" %wsa-last-error) sb-alien:int)

    (declaim (inline %retry-wsa-p))
    (defun %retry-wsa-p (code)
      (or (= code +ewouldblock+) (= code +eintr+) (= code +einprogress+)))

    (defmacro %ws-call (form)
      "Evaluate FORM, one Winsock call returning an integer, and read
WSAGetLastError() in the very next form. → (values result code), CODE 0
unless RESULT is negative (SOCKET_ERROR). The thread's last error can still
be cleared in between (SBCL's foreign-call return and safepoint work), so
CODE can come back 0 after a failure (io-protocol#15): callers read 0 as
\"lost\", never as success. (SB-SYS:WITHOUT-GCING here starved the GC of an
allocating thread on Windows: heap exhausted.)"
      (let ((rv (gensym "RV")))
        `(let ((,rv ,form))
           (values ,rv (if (minusp ,rv) (%wsa-last-error) 0)))))

    (defun %sys-recv (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (multiple-value-bind (n code)
          (sb-sys:with-pinned-objects (buf)
            (%ws-call (%ws-recv fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                                (- end start) 0)))
        (cond ((not (minusp n)) n)
              ;; 0: the code was lost (%WS-CALL); the caller waits and retries,
              ;; and a real error shows again.
              ((or (zerop code) (%retry-wsa-p code)) nil)
              (t (%socket-error :recv code)))))

    (defun %sys-send (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (multiple-value-bind (n code)
          (sb-sys:with-pinned-objects (buf)
            (%ws-call (%ws-send fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                                (- end start) 0)))
        (cond ((not (minusp n)) n)
              ;; 0: lost code, as in %SYS-RECV
              ((or (zerop code) (%retry-wsa-p code)) nil)
              (t (%socket-error :send code)))))

    (defun %ws-select-once (fd direction seconds &optional wake)
      "One select() of at most SECONDS. A failed non-blocking connect shows in
exceptfds on Windows, not writefds, so :CONNECT watches both. WAKE, a socket
or NIL, is watched for reading as well: a datagram on it ends the wait
(DEADLINE-STREAM-SHUTDOWN; a local shutdown() does not wake select())."
      (sb-alien:with-alien ((rset (sb-alien:struct %ws-fd-set))
                            (wset (sb-alien:struct %ws-fd-set))
                            (eset (sb-alien:struct %ws-fd-set))
                            (tv (sb-alien:struct %ws-timeval)))
        (flet ((select (seconds)
                 ;; select() rewrites the sets: fill them for every call
                 (let ((nr 0))
                   (flet ((add-read (s)
                            (setf (sb-alien:deref (sb-alien:slot rset 'array) nr) s)
                            (incf nr)))
                     (when (eq direction :input) (add-read fd))
                     (when wake (add-read wake)))
                   (setf (sb-alien:slot rset 'count) nr
                         (sb-alien:slot wset 'count) 1
                         (sb-alien:deref (sb-alien:slot wset 'array) 0) fd
                         (sb-alien:slot eset 'count) 1
                         (sb-alien:deref (sb-alien:slot eset 'array) 0) fd)
                   (multiple-value-bind (sec frac) (floor (max 0 seconds))
                     (setf (sb-alien:slot tv 'sec) sec
                           (sb-alien:slot tv 'usec) (min 999999 (floor (* frac 1000000)))))
                   (%ws-select 0
                               (if (plusp nr) (sb-alien:addr rset) nil)
                               (if (eq direction :input) nil (sb-alien:addr wset))
                               (if (eq direction :connect) (sb-alien:addr eset) nil)
                               (sb-alien:addr tv)))))
          ;; A lost code (0, %WS-CALL): poll once more without blocking; a real
          ;; failure shows again, with its code this time.
          (multiple-value-bind (rv code) (%ws-call (select seconds))
            (when (and (minusp rv) (zerop code))
              (multiple-value-setq (rv code) (%ws-call (select 0))))
            (when (minusp rv)
              (%socket-error :select code))
            (plusp rv)))))

    (defun %sys-wait (fd direction seconds &optional wake)
      ;; Slices of at most one second: a thread blocked in select() is not
      ;; interruptible (INTERRUPT-THREAD, TERMINATE-THREAD) on Windows. WAKE:
      ;; see %WS-SELECT-ONCE.
      (let ((end (and seconds (+ (%now) (%seconds->ticks seconds)))))
        (loop
          (let ((left (if end (%ticks->seconds (- end (%now))) 1d0)))
            (when (%ws-select-once fd direction (min 1d0 (max 0d0 left)) wake)
              (return t))
            (when (and end (<= left 1d0))
              (return nil))))))

    (defun %sys-nread (fd)
      "Octets the kernel holds unread on socket FD: ioctlsocket FIONREAD
(#x4004667F, a u_long)."
      (let ((v (make-array 1 :element-type '(unsigned-byte 32) :initial-element 0)))
        (multiple-value-bind (rv code)
            (sb-sys:with-pinned-objects (v)
              (%ws-call (%ws-ioctlsocket fd #x4004667F (sb-sys:vector-sap v))))
          (if (minusp rv)
              (%socket-error :ioctlsocket code)
              (aref v 0)))))

    (defun %set-linger-zero (fd)
      ;; struct linger { u_short l_onoff; u_short l_linger; }
      (let ((v (make-array 2 :element-type '(unsigned-byte 16)
                             :initial-contents '(1 0))))
        (sb-sys:with-pinned-objects (v)
          (%ws-setsockopt fd +sol-socket+ +so-linger+ (sb-sys:vector-sap v) 4))))

    (defun %prepare-fd (fd)
      "io-protocol#101: SOCKETs are inheritable handles, and a child process gets a
copy of each: the port stays bound, and the peer sees no close, while it lives.
Clear HANDLE_FLAG_INHERIT (1)."
      (%set-handle-information fd 1 0)
      nil)
    (defun %make-wake ()
      "A loopback UDP socket (an SB-BSD-SOCKETS socket) that a wait watches next
to the stream's descriptor, or NIL when none can be made (waits then use
0.1 s slices). It is connected to itself, so the kernel drops datagrams from
any other sender: no other process can make it readable (io-protocol#49)."
      (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :datagram
                                                          :protocol :udp)))
        (handler-case
            (progn
              (sb-bsd-sockets:socket-bind s #(127 0 0 1) 0)
              (multiple-value-bind (address port) (sb-bsd-sockets:socket-name s)
                (sb-bsd-sockets:socket-connect s address port))
              s)
          (error ()
            (ignore-errors (sb-bsd-sockets:socket-close s))
            nil))))

    (defun %wake-fd (wake)
      (and wake (sb-bsd-sockets:socket-file-descriptor wake)))

    (defun %wake (wake)
      "Make WAKE readable for good: one datagram to itself (it is connected to
itself), never read."
      (when wake
        (ignore-errors
          (sb-bsd-sockets:socket-send wake (make-array 1 :element-type '(unsigned-byte 8)
                                                         :initial-element 0)
                                      1))))

    (defun %close-wake (wake)
      (when wake
        (ignore-errors (sb-bsd-sockets:socket-close wake))))))
