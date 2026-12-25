(in-package #:io-socket)

;;;; Unix-domain stream sockets (io-protocol#21): UNIX-CONNECT and UNIX-LISTEN
;;;; give the same DEADLINE-STREAM and SOCKET-LISTENER as TCP, so timeouts,
;;;; *IO-DEADLINE*, shutdown from another thread and TLS work unchanged.
;;;;
;;;; Unix: SB-BSD-SOCKETS' LOCAL-SOCKET (LOCAL-ABSTRACT-SOCKET for Linux's
;;;; abstract namespace). Windows 10 1803+ has AF_UNIX too, but SBCL's
;;;; sb-bsd-sockets leaves it out there: %WIN-LOCAL-SOCKET below supplies the
;;;; family and struct sockaddr_un, and the rest of sb-bsd-sockets works as is.
;;;;
;;;; Socket files: UNIX-LISTEN replaces a stale one (a socket file nobody
;;;; listens on) unless :UNLINK-STALE NIL, never a live one or a file that is
;;;; not a socket. CLOSE-LISTENER removes the file it made, if it is still
;;;; that file. :MODE sets the file's permission bits between bind() and
;;;; listen(), before anyone can connect.

#-sbcl
(defun %leave-stale-socket-file (path)
  "Tests: bind a socket at PATH and close it without unlinking."
  #+ccl
  (let ((s (ccl:make-socket :address-family :file :connect :passive :local-filename path)))
    ;; CCL's CLOSE unlinks the file: close the descriptor only
    (ccl::fd-close (ccl:socket-os-fd s)))
  #+ecl
  (let ((sock (make-instance 'sb-bsd-sockets:local-socket :type :stream)))
    (unwind-protect (sb-bsd-sockets:socket-bind sock path)
      (sb-bsd-sockets:socket-close sock)))
  #+abcl
  (let ((ch (java:jstatic "open" "java.nio.channels.ServerSocketChannel"
                          (java:jfield "java.net.StandardProtocolFamily" "UNIX"))))
    (unwind-protect (java:jcall "bind" ch (java:jstatic "of" "java.net.UnixDomainSocketAddress" path))
      (java:jcall "close" ch)))
  path)

(defun %check-portable-name-length (name)
  "sun_path holds 104 octets on macOS and BSD, 108 on Linux, with the NUL."
  (let ((max #+linux 107 #-linux 103)
        (n (length (babel:string-to-octets name :encoding :utf-8))))
    (when (> n max)
      (error 'io-socket-error
             :message (format nil "Unix-domain socket path too long (~d octets, at most ~d): ~s"
                              n max name)))))

(defun %local-name (path abstract)
  "→ (values name abstractp) for PATH, a string or pathname. A leading NUL
character means the abstract namespace (Python's spelling)."
  (let ((name (etypecase path
                (string path)
                (pathname #+sbcl (sb-ext:native-namestring path)
                          #-sbcl (namestring path)))))
    (when (and (plusp (length name)) (char= (char name 0) (code-char 0)))
      (setf name (subseq name 1)
            abstract t))
    (when (zerop (length name))
      (error 'io-socket-error :message "empty Unix-domain socket path"))
    #-linux
    (when abstract
      (error 'io-socket-error
             :message (format nil "abstract socket names are Linux only: ~s" name)))
    (values name abstract)))

#+sbcl
(progn
  ;; --- Windows: AF_UNIX for sb-bsd-sockets ------------------------------------
  #+win32
  (progn
    (defconstant +af-unix+ 1)
    (defconstant +sockaddr-un-size+ 110
      "struct sockaddr_un { ADDRESS_FAMILY sun_family; char sun_path[108]; }")

    (defclass %win-local-socket (sb-bsd-sockets:socket)
      ((sb-bsd-sockets::family :initform +af-unix+))
      (:documentation "An AF_UNIX socket on Windows (10 1803 and later)."))

    (defmethod sb-bsd-sockets::make-sockaddr-for ((socket %win-local-socket)
                                                  &optional sockaddr &rest address)
      (let ((sa (or sockaddr (sb-alien:make-alien (sb-alien:unsigned 8) +sockaddr-un-size+)))
            (path (first address)))
        (dotimes (i +sockaddr-un-size+)
          (setf (sb-alien:deref sa i) 0))
        (setf (sb-alien:deref sa 0) +af-unix+)
        (when path
          (loop for octet across (sb-ext:string-to-octets path :external-format :utf-8)
                for i from 2
                do (setf (sb-alien:deref sa i) octet)))
        (values sa +sockaddr-un-size+)))

    (defmethod sb-bsd-sockets::free-sockaddr-for ((socket %win-local-socket) sockaddr)
      (sb-alien:free-alien sockaddr))

    (defmethod sb-bsd-sockets::size-of-sockaddr ((socket %win-local-socket))
      +sockaddr-un-size+)

    (defmethod sb-bsd-sockets::bits-of-sockaddr ((socket %win-local-socket) sockaddr
                                                 &optional size)
      (declare (ignore size))
      (let ((octets (loop for i from 2 below +sockaddr-un-size+
                          for b = (sb-alien:deref sockaddr i)
                          until (zerop b) collect b)))
        (and octets
             (sb-ext:octets-to-string (coerce octets '(vector (unsigned-byte 8)))
                                      :external-format :utf-8))))

    (defmethod sb-bsd-sockets::socket-namestring ((socket %win-local-socket))
      (ignore-errors (sb-bsd-sockets:socket-name socket)))

    (defmethod sb-bsd-sockets::socket-peerstring ((socket %win-local-socket))
      (ignore-errors (sb-bsd-sockets:socket-peername socket)))

    (sb-alien:define-alien-routine ("GetFileAttributesW" %get-file-attributes)
        (sb-alien:unsigned 32)
      (path (sb-alien:c-string :external-format :ucs-2)))
    (sb-alien:define-alien-routine ("DeleteFileW" %delete-file-w) sb-alien:int
      (path (sb-alien:c-string :external-format :ucs-2)))
    (sb-alien:define-alien-routine ("WSAIoctl" %wsa-ioctl) sb-alien:int
      (s (sb-alien:unsigned 64)) (code (sb-alien:unsigned 32))
      (in sb-sys:system-area-pointer) (in-len (sb-alien:unsigned 32))
      (out sb-sys:system-area-pointer) (out-len (sb-alien:unsigned 32))
      (returned sb-sys:system-area-pointer)
      (overlapped sb-sys:system-area-pointer) (routine sb-sys:system-area-pointer))

    (defun %win-path-exists-p (path)
      (/= #xFFFFFFFF (%get-file-attributes path))))

  #-win32
  (progn
    (sb-alien:define-alien-routine ("chmod" %unix-chmod) sb-alien:int
      (path sb-alien:c-string) (mode sb-alien:unsigned-int))
    #-linux
    (sb-alien:define-alien-routine ("getpeereid" %unix-getpeereid) sb-alien:int
      (fd sb-alien:int) (uid sb-sys:system-area-pointer) (gid sb-sys:system-area-pointer)))

  #-win32
  (sb-alien:define-alien-routine ("getsockname" %unix-getsockname) sb-alien:int
    (fd sb-alien:int) (addr sb-sys:system-area-pointer) (len sb-sys:system-area-pointer))
  #+win32
  (sb-alien:define-alien-routine ("getsockname" %ws-getsockname) sb-alien:int
    (s (sb-alien:unsigned 64)) (addr sb-sys:system-area-pointer) (len sb-sys:system-area-pointer))

  (defun %sys-socket-family (fd)
    "FD's address family from getsockname(): an integer (AF_UNIX is 1 on every
OS), or NIL when getsockname() fails. BSD/macOS keep sa_len in octet 0 and
sa_family in octet 1; Linux and Windows a 16-bit sa_family (little-endian)."
    (let ((addr (make-array 128 :element-type '(unsigned-byte 8) :initial-element 0))
          (len (make-array 1 :element-type '(unsigned-byte 32) :initial-element 128)))
      (sb-sys:with-pinned-objects (addr len)
        (let ((rv #-win32 (%unix-getsockname fd (sb-sys:vector-sap addr) (sb-sys:vector-sap len))
                  #+win32 (%ws-getsockname fd (sb-sys:vector-sap addr) (sb-sys:vector-sap len))))
          (and (zerop rv)
               #+(or darwin bsd) (aref addr 1)
               #-(or darwin bsd) (+ (aref addr 0) (* 256 (aref addr 1))))))))

  (defun %local-socket-p (stream)
    "True when STREAM's socket is AF_UNIX, as both the kernel (getsockname)
and the Lisp socket object say."
    (let ((sock (usocket:socket (deadline-stream-socket stream))))
      (and #+win32 (typep sock '%win-local-socket)
           #-win32 (typep sock 'sb-bsd-sockets:local-socket)
           (eql 1 (%sys-socket-family (deadline-stream-fd stream))))))

  ;; --- sockets and errors -----------------------------------------------------

  (defun %local-error (operation name code &optional cause)
    (error 'io-socket-error
           :code code :cause cause
           :message (format nil "~a ~s failed~@[: ~a~]" operation name
                            (cond (cause (princ-to-string cause))
                                  ((integerp code) (%errno-text code))))))

  (defun %make-local-socket (abstract)
    #+win32 (declare (ignore abstract))
    #+win32 (make-instance '%win-local-socket :type :stream :protocol 0)
    #-win32 (make-instance (if abstract
                               'sb-bsd-sockets:local-abstract-socket
                               'sb-bsd-sockets:local-socket)
                           :type :stream))

  (defun %check-local-name-length (name abstract)
    (declare (ignorable abstract))
    (let ((max #+win32 107
               #-win32 (- sockint::size-of-sockaddr-un 3))
          (n (length (sb-ext:string-to-octets name :external-format :utf-8))))
      (when (> n max)
        (error 'io-socket-error
               :message (format nil "Unix-domain socket path too long (~d octets, at most ~d): ~s"
                                n max name)))))

  (defun %addr-in-use-p (errno)
    #+win32 (or (zerop errno) (= errno +eaddrinuse+))  ; or a lost code
    #-win32 (= errno +eaddrinuse+))

  (defun %local-file-kind (name)
    "→ :SOCKET, :OTHER, or NIL when nothing is at NAME."
    #+win32
    (let ((attributes (%get-file-attributes name)))
      (cond ((= attributes #xFFFFFFFF) nil)
            ;; an AF_UNIX socket file is a reparse point
            ((logtest attributes #x400) :socket)
            (t :other)))
    #-win32
    (multiple-value-bind (ok dev ino mode) (sb-unix:unix-lstat name)
      (declare (ignore dev ino))
      (cond ((not ok) nil)
            ((= #o140000 (logand mode #o170000)) :socket)
            (t :other))))

  (defun %local-file-id (name)
    #+win32 (declare (ignore name))
    #+win32 t
    #-win32 (multiple-value-bind (ok dev ino) (sb-unix:unix-lstat name)
              (and ok (cons dev ino))))

  (defun %unlink (name)
    #+win32 (%delete-file-w name)
    #-win32 (sb-unix:unix-unlink name))

  (defun %start-local-connect (sock name)
    "One connect of SOCK to NAME. → :CONNECTED, :IN-PROGRESS, :AGAIN, or the
socket-error condition."
    (handler-case (progn (sb-bsd-sockets:socket-connect sock name) :connected)
      (sb-bsd-sockets:socket-error (e)
        (cond ((eql (%socket-errno e) +eagain+) :again) ; Linux: backlog full
              ;; SB-BSD-SOCKETS signals INTERRUPTED-ERROR for EAGAIN too: test it
              ;; first, or a full backlog passes as a connect in progress (#89)
              ((%connect-in-progress-p e) :in-progress)
              ((typep e 'sb-bsd-sockets:try-again-error) :again)
              (t e)))))

  (defun %local-live-p (name abstract)
    "True when a listener answers at NAME."
    (let ((probe (%make-local-socket abstract)))
      (unwind-protect
           (progn
             #-win32 (setf (sb-bsd-sockets:non-blocking-mode probe) t)
             (not (typep (%start-local-connect probe name) 'condition)))
        (sb-bsd-sockets:socket-close probe))))

  (defun %bind-local (sock name abstract unlink-stale)
    "bind() SOCK to NAME; a stale socket file there is removed first when
UNLINK-STALE. → the file's identity for CLOSE-LISTENER, or NIL (abstract)."
    (handler-case (sb-bsd-sockets:socket-bind sock name)
      (sb-bsd-sockets:socket-error (e)
        (let ((errno (%socket-errno e)))
          (unless (and (not abstract) (%addr-in-use-p errno))
            (%local-error "bind" name errno e))
          (ecase (%local-file-kind name)
            (:other
             (%local-error "bind" name errno
                           "a file that is not a socket is in the way"))
            (:socket
             (cond ((%local-live-p name abstract)
                    (%local-error "bind" name errno "address in use: a listener answers there"))
                   ((not unlink-stale)
                    (%local-error "bind" name errno
                                  "a stale socket file is in the way (:unlink-stale nil)"))
                   (t (%unlink name))))
            ((nil)))
          ;; one more try; a second failure is the answer
          (handler-case (sb-bsd-sockets:socket-bind sock name)
            (sb-bsd-sockets:socket-error (e)
              (%local-error "bind" name (%socket-errno e) e))))))
    (and (not abstract) (%local-file-id name)))

  (defun %leave-stale-socket-file (path)
    "Tests: bind a socket at PATH and close it without unlinking."
    (let ((sock (%make-local-socket nil)))
      (unwind-protect (sb-bsd-sockets:socket-bind sock path)
        (sb-bsd-sockets:socket-close sock))
      path))

  (defun %unlink-listener-file (listener)
    "CLOSE-LISTENER: remove the socket file LISTENER made, if it is still there."
    (let ((id (slot-value listener 'file-id))
          (name (socket-listener-path listener)))
      (when id
        (setf (slot-value listener 'file-id) nil)
        (ignore-errors
          (when #+win32 t
                #-win32 (equal id (%local-file-id name))
            (%unlink name))))))

  #-win32
  (defun %poke-local-listener (l)
    "Start one non-blocking connect to the Unix-domain listener L, so a poll()
on it returns (macOS; Linux wakes on shutdown). → the socket, or NIL."
    (ignore-errors
      (let ((poke (%make-local-socket (slot-value l 'abstract))))
        (setf (sb-bsd-sockets:non-blocking-mode poke) t)
        (%start-local-connect poke (socket-listener-path l))
        poke)))
  #-win32
  (defmethod %poke ((listener unix-listener))
    (%poke-local-listener listener))

  (defun %local-connect (name abstract connect-timeout)
    "→ a connected SB-BSD-SOCKETS socket. Unix: a non-blocking connect bounded
by CONNECT-TIMEOUT and *IO-DEADLINE* (a full backlog is retried). Windows: a
blocking connect (a local AF_UNIX connect does not wait), then non-blocking."
    (let ((sock (%make-local-socket abstract))
          (end (%idle-end connect-timeout))
          (ok nil))
      (declare (ignorable end))
      (unwind-protect
           (progn
             #-win32
             (progn
               (setf (sb-bsd-sockets:non-blocking-mode sock) t)
               (loop
                 (let ((state (%start-local-connect sock name)))
                   (case state
                     (:connected (return))
                     (:in-progress
                      (multiple-value-bind (ready code)
                          (%finish-connect sock connect-timeout end)
                        (if ready (return) (%local-error "connect to" name code))))
                     (:again
                      (with-time-left (left end nil 'io-connect-timeout connect-timeout)
                        (sleep (min 0.01d0 (or left 0.01d0)))))
                     (t (%local-error "connect to" name (%socket-errno state) state))))))
             #+win32
             (let ((state (%start-local-connect sock name)))
               (unless (eq state :connected)
                 (%local-error "connect to" name
                               (if (typep state 'condition) (%socket-errno state) nil)
                               (and (typep state 'condition) state))))
             (setf ok t)
             sock)
        (unless ok
          (sb-bsd-sockets:socket-close sock))))))

;;; --- public API ----------------------------------------------------------------

(defun unix-connect (path &key connect-timeout read-timeout write-timeout abstract)
  "Connect to the Unix-domain stream socket at PATH (a string or pathname).
→ a DEADLINE-STREAM, the same as SOCKET-CONNECT gives for TCP. ABSTRACT (or a
PATH that starts with a NUL character): a name in Linux's abstract namespace.
CONNECT-TIMEOUT, READ-TIMEOUT, WRITE-TIMEOUT and *IO-DEADLINE* work as in
SOCKET-CONNECT. A missing path or nobody listening signals IO-SOCKET-ERROR.
Windows: AF_UNIX (Windows 10 1803 and later)."
  (declare (ignorable path abstract))
  (check-type connect-timeout (or null (real 0)))
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  #-sbcl
  (multiple-value-bind (name abstract) (%local-name path abstract)
    (when abstract
      (error 'io-protocol:io-unimplemented
             :message "io-socket abstract Unix-domain names need SBCL"))
    (%check-portable-name-length name)
    (wrap-socket (%portable-local-connect name connect-timeout)
                 :read-timeout read-timeout :write-timeout write-timeout))
  #+sbcl
  (multiple-value-bind (name abstract) (%local-name path abstract)
    (%check-local-name-length name abstract)
    (let* ((sock (%local-connect name abstract connect-timeout))
           (usock (%stream-usocket sock)))
      (wrap-socket usock :read-timeout read-timeout :write-timeout write-timeout))))

(defun unix-listen (path &key (backlog 128) mode (unlink-stale t) abstract)
  "Listen on the Unix-domain stream socket PATH (a string or pathname). → a
SOCKET-LISTENER: SOCKET-ACCEPT, TLS-ACCEPT, CLOSE-LISTENER and WITH-LISTENER's
rules apply; SOCKET-LISTENER-PATH gives the path.

UNLINK-STALE (default T): a socket file at PATH that no listener answers is
removed first. A live listener or a file that is not a socket is never
touched: IO-SOCKET-ERROR. MODE (an integer such as #o600) sets the socket
file's permission bits before the first connection can arrive (Unix; ignored
on Windows, where the file's ACL comes from its directory). CLOSE-LISTENER
removes the socket file it made.

ABSTRACT (or a PATH that starts with a NUL character): a name in Linux's
abstract namespace; no file, so no MODE and nothing to remove."
  (declare (ignorable path unlink-stale abstract))
  (check-type backlog (integer 1))
  (check-type mode (or null (integer 0 #o7777)))
  #-sbcl
  (multiple-value-bind (name abstract) (%local-name path abstract)
    (when abstract
      (error 'io-protocol:io-unimplemented
             :message "io-socket abstract Unix-domain names need SBCL"))
    (%check-portable-name-length name)
    (make-instance 'unix-listener
                   :socket (%portable-local-listen name backlog mode unlink-stale)
                   :path name
                   :file-id t))
  #+sbcl
  (multiple-value-bind (name abstract) (%local-name path abstract)
    (%check-local-name-length name abstract)
    (let ((sock (%make-local-socket abstract))
          (file-id nil)
          (ok nil))
      (unwind-protect
           (progn
             (setf file-id (%bind-local sock name abstract unlink-stale))
             #-win32
             (when (and mode (not abstract))
               (when (minusp (%unix-chmod name mode))
                 (%local-error "chmod" name (sb-alien:get-errno))))
             (handler-case
                 (progn
                   (sb-bsd-sockets:socket-listen sock backlog)
                   (setf (sb-bsd-sockets:non-blocking-mode sock) t))
               (sb-bsd-sockets:socket-error (e)
                 (%local-error "listen on" name (%socket-errno e) e)))
             (prog1 (make-instance 'unix-listener
                                   :socket (usocket:make-stream-server-socket
                                            sock :element-type '(unsigned-byte 8))
                                   :fd (sb-bsd-sockets:socket-file-descriptor sock)
                                   :wake (%make-wake)
                                   :path name
                                   :abstract abstract
                                   :file-id file-id)
               (setf ok t)))
        (unless ok
          (sb-bsd-sockets:socket-close sock)
          (when file-id
            (%unlink name)))))))

(defmacro with-unix-listener ((var path &rest keys) &body body)
  "Run BODY with VAR bound to (UNIX-LISTEN PATH . KEYS), closed after (which
removes the socket file)."
  `(let ((,var (unix-listen ,path ,@keys)))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))

(defmethod %release-listener ((listener unix-listener))
  ;; then remove the socket file this listener made
  (unwind-protect (call-next-method)
    #+sbcl (%unlink-listener-file listener)
    #-sbcl
    (when (slot-value listener 'file-id)
      ;; CCL removes it on close itself
      (setf (slot-value listener 'file-id) nil)
      (when (eq (%portable-file-kind (socket-listener-path listener)) :socket)
        (%portable-unlink (socket-listener-path listener))))))

;; Peer-credential options (socket-peer-credentials, SBCL)
(defconstant +so-peercred+ 17 "Linux SOL_SOCKET option: struct ucred.")
(defconstant +sol-local+ 0 "macOS SOL_LOCAL.")
(defconstant +local-peerpid+ 2 "macOS SOL_LOCAL option: the peer's pid.")
(defconstant +sio-af-unix-getpeerpid+ #x58000100
  "Windows WSAIoctl code _WSAIOR(IOC_VENDOR, 256): the AF_UNIX peer's pid.")

(defun socket-peer-credentials (stream)
  "The process at the other end of the Unix-domain STREAM (a DEADLINE-STREAM, or
a TLS-STREAM's raw stream), as the kernel saw it at connect time. → a plist
(:pid pid :uid uid :gid gid) with only the keys the OS reports:
  Linux    SO_PEERCRED                  :pid :uid :gid
  macOS    getpeereid + LOCAL_PEERPID   :pid :uid :gid
  BSD      getpeereid                   :uid :gid
  Windows  SIO_AF_UNIX_GETPEERPID       :pid
  Windows named pipe (PIPE-CONNECT / PIPE-LISTEN): GetNamedPipe*ProcessId :pid
Signals IO-SOCKET-ERROR when STREAM is not a Unix-domain socket."
  (check-type stream deadline-stream)
  (%check-open stream)
  #-sbcl
  (return-from socket-peer-credentials (%portable-peer-credentials stream))
  #+(and sbcl win32)
  (when (slot-value stream 'pipe)
    (return-from socket-peer-credentials (list :pid (%pipe-peer-pid stream))))
  #+sbcl
  (unless (%local-socket-p stream)
    ;; io-protocol#35: macOS getpeereid() succeeds on TCP with uid 0 / gid 0
    (error 'io-socket-error
           :stream stream
           :message "peer credentials: not a Unix-domain socket"))
  #+sbcl
  (let ((fd (deadline-stream-fd stream)))
    (flet ((fail (operation code)
             (error 'io-socket-error
                    :stream stream :code code
                    :message (format nil "~a failed (not a Unix-domain socket?): ~a"
                                     operation (%errno-text code)))))
      #+linux
      (let ((v (make-array 3 :element-type '(signed-byte 32) :initial-element 0))
            (len (make-array 1 :element-type '(unsigned-byte 32) :initial-element 12)))
        (sb-sys:with-pinned-objects (v len)
          ;; struct ucred { pid_t; uid_t; gid_t; }
          (when (minusp (%unix-getsockopt fd +sol-socket+ +so-peercred+
                                          (sb-sys:vector-sap v) (sb-sys:vector-sap len)))
            (fail "getsockopt SO_PEERCRED" (sb-alien:get-errno))))
        (list :pid (aref v 0) :uid (ldb (byte 32 0) (aref v 1)) :gid (ldb (byte 32 0) (aref v 2))))
      #+(and (not linux) (not win32))
      (let ((ids (make-array 2 :element-type '(unsigned-byte 32) :initial-element 0)))
        (sb-sys:with-pinned-objects (ids)
          (when (minusp (%unix-getpeereid fd (sb-sys:vector-sap ids)
                                          (sb-sys:sap+ (sb-sys:vector-sap ids) 4)))
            (fail "getpeereid" (sb-alien:get-errno))))
        (append
         #+darwin
         (let ((pid (make-array 1 :element-type '(signed-byte 32) :initial-element 0))
               (len (make-array 1 :element-type '(unsigned-byte 32) :initial-element 4)))
           (sb-sys:with-pinned-objects (pid len)
             (and (zerop (%unix-getsockopt fd +sol-local+ +local-peerpid+
                                           (sb-sys:vector-sap pid) (sb-sys:vector-sap len)))
                  (list :pid (aref pid 0)))))
         (list :uid (aref ids 0) :gid (aref ids 1))))
      #+win32
      (let ((pid (make-array 1 :element-type '(unsigned-byte 32) :initial-element 0))
            (n (make-array 1 :element-type '(unsigned-byte 32) :initial-element 0)))
        (multiple-value-bind (rv code)
            (sb-sys:with-pinned-objects (pid n)
              (%ws-call (%wsa-ioctl fd +sio-af-unix-getpeerpid+ (sb-sys:int-sap 0) 0
                                    (sb-sys:vector-sap pid) 4 (sb-sys:vector-sap n)
                                    (sb-sys:int-sap 0) (sb-sys:int-sap 0))))
          (when (minusp rv)
            (fail "WSAIoctl SIO_AF_UNIX_GETPEERPID" code)))
        (list :pid (aref pid 0))))))
