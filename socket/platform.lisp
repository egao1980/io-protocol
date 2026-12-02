(in-package #:io-socket)

;;;; Non-blocking socket primitives on the OS descriptor (SBCL, sb-alien; no
;;;; cffi). Every function takes the descriptor FD and a
;;;; (SIMPLE-ARRAY (UNSIGNED-BYTE 8) (*)).
;;;;
;;;;   %SYS-RECV fd buf start end → count, 0 at EOF, NIL when it would block
;;;;   %SYS-SEND fd buf start end → count, NIL when it would block
;;;;   %SYS-WAIT fd direction seconds → T when usable, NIL after SECONDS
;;;;            (NIL seconds: no limit). DIRECTION :INPUT, :OUTPUT or :CONNECT.
;;;;
;;;; Unix: recv/send + SB-SYS:WAIT-UNTIL-FD-USABLE (poll). Windows: Winsock
;;;; recv/send/select, never usocket:wait-for-input (WSAEventSelect side
;;;; effects, no write readiness).

(deftype octets () '(simple-array (unsigned-byte 8) (*)))

(defconstant +sol-socket+ #+linux 1 #-linux #xffff)
(defconstant +so-linger+ #+linux 13 #-linux #x80)

#+sbcl
(progn
  (defun %socket-error (operation code)
    (error 'io-socket-error
           :code code
           :message (format nil "~(~a~) failed: ~a" operation
                            #-win32 (sb-int:strerror code)
                            #+win32 (%wsa-error-name code))))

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

    ;; Linux MSG_NOSIGNAL: a send to a reset socket returns EPIPE instead of
    ;; raising SIGPIPE. macOS has no such flag: SO_NOSIGPIPE (%PREPARE-FD).
    (defconstant +send-flags+ #+linux #x4000 #-linux 0)

    (declaim (inline %retry-errno-p))
    (defun %retry-errno-p (errno)
      (or (= errno sb-unix:eagain)
          (= errno sb-unix:ewouldblock)
          (= errno sb-unix:eintr)))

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

    (defun %sys-wait (fd direction seconds)
      ;; Our own windows already include *IO-DEADLINE*; SBCL's deadline must
      ;; not fire inside this wait (it would surface as a :WAIT timeout).
      (let ((sb-impl::*deadline* nil))
        (sb-sys:wait-until-fd-usable fd (if (eq direction :input) :input :output)
                                     (and seconds (max 0 seconds))
                                     nil)))

    (defun %setsockopt-ints (fd level name &rest ints)
      (let ((v (make-array (length ints) :element-type '(signed-byte 32)
                                         :initial-contents ints)))
        (sb-sys:with-pinned-objects (v)
          (%unix-setsockopt fd level name (sb-sys:vector-sap v) (* 4 (length ints))))))

    (defun %set-linger-zero (fd)
      ;; struct linger { int l_onoff; int l_linger; }
      (%setsockopt-ints fd +sol-socket+ +so-linger+ 1 0))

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
    (sb-alien:define-alien-routine ("WSAGetLastError" %wsa-last-error) sb-alien:int)

    (defconstant +wsaeintr+ 10004)
    (defconstant +wsaewouldblock+ 10035)
    (defconstant +wsaeinprogress+ 10036)

    (defun %wsa-error-name (code)
      (case code
        (10004 "WSAEINTR") (10035 "WSAEWOULDBLOCK") (10036 "WSAEINPROGRESS")
        (10038 "WSAENOTSOCK") (10050 "WSAENETDOWN") (10051 "WSAENETUNREACH")
        (10052 "WSAENETRESET") (10053 "WSAECONNABORTED") (10054 "WSAECONNRESET")
        (10057 "WSAENOTCONN") (10058 "WSAESHUTDOWN") (10060 "WSAETIMEDOUT")
        (10061 "WSAECONNREFUSED") (10065 "WSAEHOSTUNREACH")
        (t "WSA error")))

    (declaim (inline %retry-wsa-p))
    (defun %retry-wsa-p (code)
      (or (= code +wsaewouldblock+) (= code +wsaeintr+) (= code +wsaeinprogress+)))

    (defun %sys-recv (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (let ((n (sb-sys:with-pinned-objects (buf)
                 (%ws-recv fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                           (- end start) 0))))
        (if (minusp n)
            (let ((code (%wsa-last-error)))
              (if (%retry-wsa-p code) nil (%socket-error :recv code)))
            n)))

    (defun %sys-send (fd buf start end)
      (declare (type octets buf) (type fixnum start end))
      (let ((n (sb-sys:with-pinned-objects (buf)
                 (%ws-send fd (sb-sys:sap+ (sb-sys:vector-sap buf) start)
                           (- end start) 0))))
        (if (minusp n)
            (let ((code (%wsa-last-error)))
              (if (%retry-wsa-p code) nil (%socket-error :send code)))
            n)))

    (defun %ws-select-once (fd direction seconds)
      "One select() of at most SECONDS. A failed non-blocking connect shows in
exceptfds on Windows, not writefds, so :CONNECT watches both."
      (sb-alien:with-alien ((set (sb-alien:struct %ws-fd-set))
                            (eset (sb-alien:struct %ws-fd-set))
                            (tv (sb-alien:struct %ws-timeval)))
        (setf (sb-alien:slot set 'count) 1
              (sb-alien:deref (sb-alien:slot set 'array) 0) fd
              (sb-alien:slot eset 'count) 1
              (sb-alien:deref (sb-alien:slot eset 'array) 0) fd)
        (multiple-value-bind (sec frac) (floor (max 0 seconds))
          (setf (sb-alien:slot tv 'sec) sec
                (sb-alien:slot tv 'usec) (min 999999 (floor (* frac 1000000)))))
        (let ((rv (%ws-select 0
                              (if (eq direction :input) (sb-alien:addr set) nil)
                              (if (eq direction :input) nil (sb-alien:addr set))
                              (if (eq direction :connect) (sb-alien:addr eset) nil)
                              (sb-alien:addr tv))))
          (when (minusp rv)
            (%socket-error :select (%wsa-last-error)))
          (plusp rv))))

    (defun %sys-wait (fd direction seconds)
      ;; Slices of at most one second: a thread blocked in select() is not
      ;; interruptible (INTERRUPT-THREAD, TERMINATE-THREAD) on Windows.
      (let ((end (and seconds (+ (%now) (%seconds->ticks seconds)))))
        (loop
          (let ((left (if end (%ticks->seconds (- end (%now))) 1d0)))
            (when (%ws-select-once fd direction (min 1d0 (max 0d0 left)))
              (return t))
            (when (and end (<= left 1d0))
              (return nil))))))

    (defun %set-linger-zero (fd)
      ;; struct linger { u_short l_onoff; u_short l_linger; }
      (let ((v (make-array 2 :element-type '(unsigned-byte 16)
                             :initial-contents '(1 0))))
        (sb-sys:with-pinned-objects (v)
          (%ws-setsockopt fd +sol-socket+ +so-linger+ (sb-sys:vector-sap v) 4))))

    (defun %prepare-fd (fd)
      (declare (ignore fd))
      nil)))
