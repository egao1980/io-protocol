(in-package #:io-socket)

;;;; CCL, ECL and ABCL (io-protocol#34): input waits and Unix-domain stream
;;;; sockets on each Lisp's own socket layer. SBCL never uses this file's
;;;; Unix-domain code (unix.lisp).
;;;;
;;;;   CCL   CCL:MAKE-SOCKET :ADDRESS-FAMILY :FILE; the result is its own stream
;;;;   ECL   SB-BSD-SOCKETS:LOCAL-SOCKET (ECL's sockets module, as usocket uses)
;;;;   ABCL  java.nio SocketChannel / ServerSocketChannel on a
;;;;         UnixDomainSocketAddress (Java 16+), kept non-blocking; waits go
;;;;         through a java.nio Selector
;;;;
;;;; Every one ends in the same DEADLINE-STREAM and SOCKET-LISTENER as TCP.

#+ecl
(eval-when (:compile-toplevel :load-toplevel :execute)
  (require :sockets))

#+ecl
(ffi:clines "#include <sys/types.h>"
            "#include <sys/stat.h>"
            "#include <sys/socket.h>"
            "#include <unistd.h>"
            "#include <errno.h>"
            "#include <poll.h>"
            "#include <string.h>"
            "#include <arpa/inet.h>"
            "#include <netinet/in.h>"
            "#include <netinet/tcp.h>")

;;; --- ECL: octets straight on the descriptor -----------------------------------------
;;; usocket's ECL streams block on a deaf peer and on close, and its timed
;;; connect and unconnected UDP sockets fail: io-socket does these on the fd.

#+ecl
(progn
  (defun %ecl-fd (usock)
    (sb-bsd-sockets:socket-file-descriptor (usocket:socket usock)))

  (defun %ecl-poll (fd output seconds)
    "Wait at most SECONDS (NIL: no limit) for FD to be readable (or writable,
OUTPUT true). → true when it is."
    (let ((ms (if seconds (max 0 (min 2000000000 (ceiling (* seconds 1000)))) -1)))
      (plusp (ffi:c-inline (fd output ms) (:int :bool :int) :int
                           "{ struct pollfd p; int r;
  p.fd = #0; p.events = #1 ? POLLOUT : POLLIN; p.revents = 0;
  do { r = poll(&p, 1, #2); } while (r < 0 && errno == EINTR);
  @(return) = r; }"))))

  (defun %ecl-io (fd buf start end output)
    "One non-blocking recv (send, OUTPUT true) on FD. → the count (0: end of file
on input), NIL when it would block, or a negative errno."
    (declare (type octets buf) (type fixnum start end))
    (let ((n (ffi:c-inline (fd buf start end output) (:int :object :fixnum :fixnum :bool) :long
                           "{ unsigned char *b = (#1)->vector.self.b8 + #2; size_t n = #3 - #2; long r;
  int f = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
  f |= MSG_NOSIGNAL;
#endif
  do { r = #4 ? send(#0, b, n, f) : recv(#0, b, n, f); } while (r < 0 && errno == EINTR);
  @(return) = r >= 0 ? r : (errno == EAGAIN || errno == EWOULDBLOCK) ? -1 : -1000 - errno; }")))
      (cond ((>= n 0) n)
            ((= n -1) nil)
            (t (- (+ n 1000))))))

  (defun %ecl-recvfrom (fd buf)
    "One non-blocking recvfrom(2) of an IPv4 datagram into BUF. → the size, the
sender's address octets and port; NIL when nothing is queued; a negative errno.
(ECL's sb-bsd-sockets SOCKET-RECEIVE leaves the datagram queued.)"
    (declare (type octets buf))
    (multiple-value-bind (n a b c d port)
        (ffi:c-inline (fd buf) (:int :object) (values :long :int :int :int :int :int)
                      "{ struct sockaddr_in sa; socklen_t sl = sizeof sa; long r;
  memset(&sa, 0, sizeof sa);
  do { r = recvfrom(#0, (#1)->vector.self.b8, (#1)->vector.dim, MSG_DONTWAIT,
                    (struct sockaddr *)&sa, &sl); } while (r < 0 && errno == EINTR);
  { unsigned char *ip = (unsigned char *)&sa.sin_addr.s_addr;
    @(return 0) = r >= 0 ? r : (errno == EAGAIN || errno == EWOULDBLOCK) ? -1 : -1000 - errno;
    @(return 1) = ip[0]; @(return 2) = ip[1]; @(return 3) = ip[2]; @(return 4) = ip[3];
    @(return 5) = ntohs(sa.sin_port); } }")
      (cond ((>= n 0)
             (values n (make-array 4 :element-type '(unsigned-byte 8)
                                     :initial-contents (list a b c d))
                     port))
            ((= n -1) nil)
            (t (- (+ n 1000))))))

  (defun %ecl-sockopt-int (fd level name value)
    "getsockopt (VALUE NIL) or setsockopt of an int option. → the value."
    (let ((rv (if value
                  (ffi:c-inline (fd level name value) (:int :int :int :int) :int
                                "{ int v = #3; @(return) = setsockopt(#0, #1, #2, &v, sizeof v) < 0 ? -1 : v; }")
                  (ffi:c-inline (fd level name) (:int :int :int) :int
                                "{ int v = 0; socklen_t n = sizeof v; @(return) = getsockopt(#0, #1, #2, &v, &n) < 0 ? -1 : v; }"))))
      (when (minusp rv)
        (error 'io-socket-error :message "a socket option call failed"))
      rv))

  (defun %ecl-setsockopt (fd level name v)
    "setsockopt with the octets V as the value (io-protocol#39). → (values rv errno)."
    (declare (type octets v))
    (let ((err (ffi:c-inline (fd level name v) (:int :int :int :object) :int
                             "{ @(return) = setsockopt(#0, #1, #2, (#3)->vector.self.b8,
                           (socklen_t)(#3)->vector.dim) < 0 ? errno : 0; }")))
      (values (if (zerop err) 0 -1) err)))

  (defun %ecl-strerror (code)
    (ffi:c-inline (code) (:int) :cstring "strerror(#0)" :one-liner t))

  (defun %ecl-so-error (fd)
    (ffi:c-inline (fd) (:int) :int "{ int v = 0; socklen_t n = sizeof v;
  @(return) = getsockopt(#0, SOL_SOCKET, SO_ERROR, &v, &n) < 0 ? errno : v; }"))

  (defun %ecl-einprogress-p (e)
    (member (ignore-errors (sb-bsd-sockets::socket-error-errno e))
            '(#+linux 115 #-linux 36 #+linux 11 #-linux 35 4)))

  (defun %ecl-connect (address port seconds nodelay)
    "TCP connect to the IPv4 ADDRESS within SECONDS (NIL: no limit). → a
usocket:stream-usocket, or NIL when the time ran out."
    (unless (= 4 (length address))
      (error 'io-protocol:io-unimplemented :message "io-socket IPv6 connect on ECL"))
    (let ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
          (ok nil))
      (unwind-protect
           (let ((fd (sb-bsd-sockets:socket-file-descriptor sock)))
             (when nodelay
               (ffi:c-inline (fd) (:int) :void
                             "{ int v = 1; setsockopt(#0, IPPROTO_TCP, TCP_NODELAY, &v, sizeof v); }"))
             (setf (sb-bsd-sockets:non-blocking-mode sock) t)
             (handler-case (sb-bsd-sockets:socket-connect sock address port)
               (sb-bsd-sockets:socket-error (e)
                 (unless (%ecl-einprogress-p e)
                   (error 'io-socket-error
                          :code (ignore-errors (sb-bsd-sockets::socket-error-errno e))
                          :cause e
                          :message (format nil "connect to ~a:~a failed: ~a"
                                          (%address-text address) port e)))
                 (unless (%ecl-poll fd t seconds)
                   (return-from %ecl-connect nil))))
             (let ((err (%ecl-so-error fd)))
               (unless (zerop err)
                 (error 'io-socket-error
                        :code err
                        :message (format nil "connect to ~a:~a failed: ~a"
                                         (%address-text address) port (%ecl-strerror err)))))
             (setf (sb-bsd-sockets:non-blocking-mode sock) nil)
             (prog1 (%stream-usocket sock)
               (setf ok t)))
        (unless ok
          (ignore-errors (sb-bsd-sockets:socket-close sock)))))))

;;; --- CCL: output straight on the descriptor (io-protocol#109) ---------------

#+(and ccl (not windows))
(progn
  (defconstant +ccl-send-flags+ #+linux #x4000 #-linux 0
    "MSG_NOSIGNAL on Linux.")

  (defconstant +ccl-output-slice+ 1
    "Longest single poll, so a shutdown from another thread is seen.")

  (defun %ccl-non-blocking (fd)
    "Make FD non-blocking: macOS ignores MSG_DONTWAIT in send(2). CCL's own
reads on FD wait on EAGAIN."
    (let ((flag #+linux #x800 #-linux 4)) ; O_NONBLOCK
      (unless (logtest flag (ccl::fd-get-flags fd))
        (ccl::fd-set-flag fd flag))))
  (defun %ccl-send (fd buf start end)
    "One non-blocking send(2) on FD. → the count, or NIL when the kernel takes
nothing now. A second value is errno for any other failure."
    (declare (type octets buf) (type fixnum fd start end))
    (multiple-value-bind (n errno)
        (ccl:with-pointer-to-ivector (p buf)
          (let ((n (ccl:external-call "send" :int fd :address (ccl:%inc-ptr p start)
                                             :size_t (- end start)
                                             :int +ccl-send-flags+ :ssize_t)))
            (values n (if (minusp n) (- (ccl::%get-errno)) 0))))
      (cond ((>= n 0) n)
            ;; EAGAIN (Linux 11, macOS and the BSDs 35), EINTR
            ((member errno '(#+linux 11 #-linux 35 4)) nil)
            (t (values nil errno)))))

  (defun %ccl-poll-output (fd seconds)
    "Wait at most SECONDS for FD to take output, or for its end."
    (ccl:%stack-block ((pfd 8))
                      (setf (ccl:%get-signed-long pfd 0) fd
                            (ccl:%get-signed-word pfd 4) 4 ; POLLOUT
                            (ccl:%get-signed-word pfd 6) 0)
                      (ccl:external-call "poll" :address pfd :unsigned-long 1
                                                :int (max 1 (ceiling (* 1000 seconds))) :int)))

  (defun %ccl-write-some (s buf start end deadline)
    "%WRITE-SOME on CCL: its own stream does not say how much of a write that
timed out has gone."
    (let ((fd (or (ccl:socket-os-fd (usocket:socket (deadline-stream-socket s)))
                  (error 'io-socket-error :stream s :message "write on a closed socket"))))
      (%ccl-non-blocking fd)
      (loop
        (multiple-value-bind (n errno) (%ccl-send fd buf start end)
          (when errno
            (%check-not-shut s)
            (error 'io-socket-error :stream s :code errno
                                    :message (format nil "send failed: ~a"
                                                     (ccl::%strerror errno))))
          (when (and n (plusp n))
            (return n)))
        (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
          (when (and left (<= left 0))
            (return :timeout))
          (%counting-wait (s)
            (%ccl-poll-output fd (if left (min left +ccl-output-slice+) +ccl-output-slice+)))
          (%check-not-shut s))))))

;;; --- waits ---------------------------------------------------------------------

#+abcl
(progn
  (defun %java-channel-p (x)
    (and (java:java-object-p x)
         (java:jinstance-of-p x "java.nio.channels.SelectableChannel")))

  (defun %abcl-select (channel ops seconds)
    "Wait at most SECONDS (NIL: no limit) until CHANNEL (non-blocking) is ready
for OPS (java.nio SelectionKey bits). → T when ready."
    (let ((selector (java:jstatic "open" "java.nio.channels.Selector")))
      (unwind-protect
           (progn
             (java:jcall "register" channel selector
                         (logand ops (java:jcall "validOps" channel)))
             (plusp (cond ((null seconds) (java:jcall "select" selector))
                          ((<= seconds 0) (java:jcall "selectNow" selector))
                          (t (java:jcall "select" selector
                                         (max 1 (ceiling (* seconds 1000))))))))
        (java:jcall "close" selector)))))

(defconstant +op-read+ 1)
(defconstant +op-write+ 4)
(defconstant +op-accept+ 16)

(defun %wait-input (usock seconds)
  "Wait at most SECONDS (NIL: no limit) for USOCK (a usocket) to have input, or
a connection to accept. → true when it has."
  #+abcl
  (let ((ch (usocket:socket usock)))
    (when (%java-channel-p ch)
      (return-from %wait-input (%abcl-select ch (logior +op-read+ +op-accept+) seconds))))
  ;; usocket 0.8.9 on ABCL: Selector.select(0) waits forever, and a timeout
  ;; under 1 ms truncates to 0: never pass less than a millisecond
  #+abcl
  (when (and seconds (< seconds 0.001))
    (setf seconds 0.001))
  #+ecl
  (return-from %wait-input (%ecl-poll (%ecl-fd usock) nil seconds))
  (and (usocket:wait-for-input usock :timeout seconds :ready-only t) t))

;;; --- ABCL: octets through a non-blocking SocketChannel ------------------------------

#+abcl
(progn
  (defun %nio-buffer (s slot)
    "S's 64 KiB ByteBuffer in SLOT, cleared, and the octet vector that shares its
memory (ABCL's MAKE-ARRAY :NIO-BUFFER): REPLACE on the vector copies in bulk (#99)."
    (destructuring-bind (buffer . view)
        (or (slot-value s slot)
            (setf (slot-value s slot)
                  (let ((b (java:jstatic "allocate" "java.nio.ByteBuffer" +buffer-size+)))
                    (cons b (make-array +buffer-size+ :element-type '(unsigned-byte 8)
                                                      :nio-buffer b)))))
      (java:jcall "clear" buffer)
      (values buffer view)))
  (defun %channel-read (s buf start end)
    "One non-blocking read. → a count, 0 at end of file, NIL when nothing is there."
    (declare (type octets buf))
    (multiple-value-bind (buffer view) (%nio-buffer s 'nio-in)
      (java:jcall "limit" buffer (min (- end start) +buffer-size+))
      (let ((got (java:jcall "read" (usocket:socket (deadline-stream-socket s)) buffer)))
        (cond ((minusp got) 0)
              ((zerop got) nil)
              (t (replace buf view :start1 start :end2 got)
                 got)))))

  (defun %channel-write (s buf start end)
    "One non-blocking write. → the count (0 when the kernel buffer is full)."
    (multiple-value-bind (buffer view) (%nio-buffer s 'nio-out)
      (let ((n (min (- end start) +buffer-size+)))
        (java:jcall "limit" buffer n)
        (replace view buf :start2 start :end2 (+ start n))
        (java:jcall "write" (usocket:socket (deadline-stream-socket s)) buffer)))))

#+abcl
(progn
  (defconstant +channel-slice+ 0.2d0
    "ABCL: longest single selector wait, so a shutdown from another thread is seen.")

  (defun %channel-step (s buf start end deadline op io)
    (let ((ch (usocket:socket (deadline-stream-socket s))))
      (loop
        (when (slot-value s 'shut)
          (return (if (= op +op-read+) 0 (%check-not-shut s))))
        (let ((n (handler-case (funcall io s buf start end)
                   (error (e)
                     (if (slot-value s 'shut)
                         (return (if (= op +op-read+) 0 (%check-not-shut s)))
                         (error 'io-socket-error :stream s :cause e
                                                 :message (format nil "~a" e)))))))
          (when (and n (or (= op +op-read+) (plusp n)))
            (return n)))
        (let ((left (and deadline (%ticks->seconds (- deadline (%now))))))
          (when (and left (<= left 0))
            (return :timeout))
          (%counting-wait (s)
            (ignore-errors
              (%abcl-select ch op (if left (min left +channel-slice+) +channel-slice+))))))))

  (defun %channel-read-some (s buf start end deadline)
    (%channel-step s buf start end deadline +op-read+ #'%channel-read))

  (defun %channel-write-some (s buf start end deadline)
    (%channel-step s buf start end deadline +op-write+ #'%channel-write)))

;;; ABCL TCP: usocket makes its sockets from java.nio channels; a deadline-stream
;;; and a listener use the channel itself, non-blocking, so writes are bounded
;;; and several threads can wait on one listener (usocket's WAIT-FOR-INPUT
;;; switches the channel between blocking modes, which races).

#+abcl
(progn
  (defun %abcl-channel-usocket (usock)
    "USOCK, or a usocket over its java.nio channel (made non-blocking)."
    (let ((impl (usocket:socket usock)))
      (if (%java-channel-p impl)
          usock
          (let ((ch (and (java:jinstance-of-p impl "java.net.Socket")
                         (java:jcall "getChannel" impl))))
            (if ch
                (progn (java:jcall "configureBlocking" ch java:+false+)
                       (make-instance 'usocket:stream-usocket :socket ch :stream nil))
                usock)))))

  (defun %abcl-listen (address port backlog reuse-address)
    "A non-blocking server channel in ADDRESS's own family: usocket opens an IPv6
one, which takes connections of both families for 0.0.0.0 (#107). → a usocket."
    (let ((ch (java:jstatic "open" "java.nio.channels.ServerSocketChannel"
                            (java:jfield "java.net.StandardProtocolFamily"
                                         (if (= 16 (length address)) "INET6" "INET"))))
          (ok nil))
      (unwind-protect
           (progn
             (java:jcall "setOption" ch
                         (java:jfield "java.net.StandardSocketOptions" "SO_REUSEADDR")
                         (if reuse-address java:+true+ java:+false+))
             (java:jcall "bind" ch
                         (java:jnew "java.net.InetSocketAddress"
                                    (java:jstatic "getByName" "java.net.InetAddress"
                                                  (usocket:host-to-hostname address))
                                    port)
                         backlog)
             (java:jcall "configureBlocking" ch java:+false+)
             (prog1 (usocket:make-stream-server-socket ch :element-type '(unsigned-byte 8))
               (setf ok t)))
        (unless ok (java:jcall "close" ch)))))

  (defun %abcl-channel-local (ch)
    "→ (values address-octets port) of CH's local InetSocketAddress."
    (let ((a (java:jcall "getLocalAddress" ch)))
      (values (let ((bytes (java:jcall "getAddress" (java:jcall "getAddress" a))))
                (coerce (loop for i below (java:jarray-length bytes)
                              collect (logand 255 (java:jarray-ref bytes i)))
                        '(simple-array (unsigned-byte 8) (*))))
              (java:jcall "getPort" a))))
  (defun %abcl-channel-peer (ch)
    "→ (values address-octets port) of CH's remote InetSocketAddress, or
(values NIL NIL) when it has none (Unix-domain channel, not connected)."
    (let ((a (java:jcall "getRemoteAddress" ch)))
      (if (and a (java:jinstance-of-p a "java.net.InetSocketAddress"))
          (values (let ((bytes (java:jcall "getAddress" (java:jcall "getAddress" a))))
                    (coerce (loop for i below (java:jarray-length bytes)
                                  collect (logand 255 (java:jarray-ref bytes i)))
                            '(simple-array (unsigned-byte 8) (*))))
                  (java:jcall "getPort" a))
          (values nil nil)))))

;;; --- Unix-domain files ---------------------------------------------------------------

#-sbcl
(progn
  (defun %portable-file-kind (name)
    "→ :SOCKET, :OTHER, or NIL when nothing is at NAME (no symlink following)."
    #+ccl
    (let ((kind (ccl::%unix-file-kind name t)))
      (case kind ((nil) nil) (:socket :socket) (t :other)))
    #+ecl
    (let ((kind (ignore-errors (si::file-kind name nil))))
      ;; ECL calls a socket file :SPECIAL (as it does a FIFO or a device)
      (case kind ((nil) nil) (:special :socket) (t :other)))
    #+abcl
    (handler-case
        (let ((attrs (java:jstatic "readAttributes" "java.nio.file.Files"
                                   (java:jcall "toPath" (java:jnew "java.io.File" name))
                                   (java:jclass "java.nio.file.attribute.BasicFileAttributes")
                                   (let ((o (java:jnew-array "java.nio.file.LinkOption" 1)))
                                     (setf (java:jarray-ref o 0)
                                           (java:jfield "java.nio.file.LinkOption" "NOFOLLOW_LINKS"))
                                     o))))
          (if (java:jcall "isOther" attrs) :socket :other))
      (error () nil))
    #-(or ccl ecl abcl)
    (and (probe-file name) :other))

  (defun %portable-unlink (name)
    (ignore-errors
      #+abcl (java:jcall "delete" (java:jnew "java.io.File" name))
      #-abcl (delete-file name)))

  (defun %portable-chmod (name mode)
    "chmod(2). → T, or NIL when it failed."
    #+ccl
    (ccl:with-cstrs ((p name))
      (zerop (ccl:external-call "chmod" :address p :unsigned-fullword mode :signed-fullword)))
    #+ecl
    (zerop (ffi:c-inline (name mode) (:cstring :int) :int "chmod(#0, #1)" :one-liner t))
    #+abcl
    (handler-case
        (let ((rwx (with-output-to-string (o)
                     (loop for shift in '(6 3 0)
                           do (let ((bits (ldb (byte 3 shift) mode)))
                                (write-char (if (logbitp 2 bits) #\r #\-) o)
                                (write-char (if (logbitp 1 bits) #\w #\-) o)
                                (write-char (if (logbitp 0 bits) #\x #\-) o))))))
          (java:jstatic "setPosixFilePermissions" "java.nio.file.Files"
                        (java:jcall "toPath" (java:jnew "java.io.File" name))
                        (java:jstatic "fromString"
                                      "java.nio.file.attribute.PosixFilePermissions" rwx))
          t)
      (error () nil))
    #-(or ccl ecl abcl)
    (progn name mode nil)))

;;; --- connect and listen --------------------------------------------------------------

#-sbcl
(progn
  (defun %portable-local-error (operation name cause)
    (error 'io-socket-error
           :cause cause
           :message (format nil "~a ~s failed: ~a" operation name cause)))

  #+abcl
  (defun %abcl-unix-address (name)
    (java:jstatic "of" "java.net.UnixDomainSocketAddress" name))

  #+abcl
  (defun %abcl-unix-family ()
    (java:jfield "java.net.StandardProtocolFamily" "UNIX"))

  (defun %portable-local-again-p (e)
    "True when E is the EAGAIN of a non-blocking AF_UNIX connect: the
listener's backlog is full (Linux; io-protocol#89). Retried."
    (declare (ignorable e))
    #+ccl
    (and (typep e 'ccl:socket-creation-error)
         (eql (ccl:socket-creation-error-code e) +eagain+))
    #+abcl
    (and (typep e 'java:java-exception)
         (let ((message (java:jcall "getMessage" (java:java-exception-cause e))))
           (and message (search "temporarily unavailable" message) t)))
    #-(or ccl abcl) nil)
  (defun %portable-local-try (name end connect-timeout)
    "One connect to the Unix-domain socket NAME. → a usocket:stream-usocket,
or :AGAIN when the listener's backlog is full. ABCL: non-blocking, a connect in
progress waits up to END and *IO-DEADLINE* (IO-CONNECT-TIMEOUT)."
    (declare (ignorable end connect-timeout))
    (block try
      ;; HANDLER-BIND: an IO-CONNECT-TIMEOUT passes with its EXTEND-DEADLINE
      ;; restart; other errors end this try
      (handler-bind ((error (lambda (e)
                              (unless (or (typep e 'io-protocol:io-error) (%io-cancel-p e))
                                (return-from try
                                  (if (%portable-local-again-p e)
                                      :again
                                      (%portable-local-error "connect to" name e)))))))
        #+ccl
        ;; CCL connects non-blocking: a full backlog fails at once with EAGAIN
        (let ((s (ccl:make-socket :address-family :file :type :stream :connect :active
                                  :remote-filename name :format :binary)))
          (usocket:make-stream-socket :socket s :stream s))
        #+ecl
        ;; ECL is postponed: a blocking connect, a full Linux backlog waits
        (let ((sock (make-instance 'sb-bsd-sockets:local-socket :type :stream))
              (ok nil))
          (unwind-protect
               (progn
                 (sb-bsd-sockets:socket-connect sock name)
                 (prog1 (%stream-usocket sock)
                   (setf ok t)))
            (unless ok (ignore-errors (sb-bsd-sockets:socket-close sock)))))
        #+abcl
        (let ((ch (java:jstatic "open" "java.nio.channels.SocketChannel" (%abcl-unix-family)))
              (ok nil))
          (unwind-protect
               (progn
                 (java:jcall "configureBlocking" ch java:+false+)
                 (unless (java:jcall "connect" ch (%abcl-unix-address name))
                   (loop until (java:jcall "finishConnect" ch)
                         do (with-time-left (left end nil 'io-connect-timeout connect-timeout)
                              (%abcl-select ch 8 (min (or left +channel-slice+)
                                                      +channel-slice+)))))
                 (prog1 (make-instance 'usocket:stream-usocket :socket ch :stream nil)
                   (setf ok t)))
            (unless ok (java:jcall "close" ch))))
        #-(or ccl ecl abcl)
        (error 'io-protocol:io-unimplemented
               :message "io-socket Unix-domain sockets: not on this Lisp"))))
  (defun %portable-local-connect (name connect-timeout)
    "→ a connected usocket:stream-usocket over the Unix-domain socket NAME.
A full backlog is retried until CONNECT-TIMEOUT or *IO-DEADLINE*:
IO-CONNECT-TIMEOUT with EXTEND-DEADLINE, as SBCL's %LOCAL-CONNECT."
    (let ((end (%idle-end connect-timeout)))
      (loop
        (let ((r (%portable-local-try name end connect-timeout)))
          (unless (eq r :again)
            (return r))
          (with-time-left (left end nil 'io-connect-timeout connect-timeout)
            (sleep (min 0.01d0 (or left 0.01d0))))))))

  (defun %portable-live-p (name)
    "True when a listener answers at NAME (a full backlog counts: one is there)."
    (handler-case
        (let ((u (%portable-local-try name nil nil)))
          (unless (eq u :again)
            (handler-case (%usocket-close u t)
              (%socket-cleanup-error () nil)))
          t)
      (io-socket-error () nil)))

  (defun %portable-bind-listen (name backlog mode)
    "bind() + listen() on NAME, MODE applied as soon as the file exists (between
the two on ECL and ABCL; right after both on CCL, whose MAKE-SOCKET does both).
→ a usocket:stream-server-usocket."
    (flet ((apply-mode ()
             (when (and mode (not (%portable-chmod name mode)))
               (error 'io-socket-error
                      :message (format nil "chmod ~s to ~o failed" name mode)))))
      #+ccl
      (let ((s (ccl:make-socket :address-family :file :type :stream :connect :passive
                                :local-filename name :backlog backlog :format :binary)))
        (handler-bind ((error (lambda (e) (declare (ignore e)) (ignore-errors (close s)))))
          (apply-mode))
        (usocket:make-stream-server-socket s :element-type '(unsigned-byte 8)))
      #+ecl
      (let ((sock (make-instance 'sb-bsd-sockets:local-socket :type :stream))
            (ok nil))
        (unwind-protect
             (progn
               (sb-bsd-sockets:socket-bind sock name)
               (apply-mode)
               (sb-bsd-sockets:socket-listen sock backlog)
               (prog1 (usocket:make-stream-server-socket sock :element-type '(unsigned-byte 8))
                 (setf ok t)))
          (unless ok (ignore-errors (sb-bsd-sockets:socket-close sock)))))
      #+abcl
      (let ((ch (java:jstatic "open" "java.nio.channels.ServerSocketChannel" (%abcl-unix-family)))
            (ok nil))
        (unwind-protect
             (progn
               (java:jcall "bind" ch (%abcl-unix-address name) backlog)
               (apply-mode)
               (java:jcall "configureBlocking" ch java:+false+)
               (prog1 (usocket:make-stream-server-socket ch :element-type '(unsigned-byte 8))
                 (setf ok t)))
          (unless ok (ignore-errors (java:jcall "close" ch)))))
      #-(or ccl ecl abcl)
      (progn name backlog #'apply-mode
        (error 'io-protocol:io-unimplemented
               :message "io-socket Unix-domain sockets: not on this Lisp"))))

  (defun %portable-local-listen (name backlog mode unlink-stale)
    "UNIX-LISTEN outside SBCL: the same stale-file rules. → a usocket server socket."
    (flet ((try ()
             (handler-case (values (%portable-bind-listen name backlog mode) nil)
               (io-protocol:io-error (e) (error e))
               (error (e) (values nil e)))))
      (multiple-value-bind (server failure) (try)
        (or server
            (ecase (%portable-file-kind name)
              (:other
               (%portable-local-error "bind" name "a file that is not a socket is in the way"))
              (:socket
               (cond ((%portable-live-p name)
                      (%portable-local-error "bind" name
                                             "address in use: a listener answers there"))
                     ((not unlink-stale)
                      (%portable-local-error "bind" name
                                             "a stale socket file is in the way (:unlink-stale nil)"))
                     (t (%portable-unlink name)
                        (multiple-value-bind (server2 failure2) (try)
                          (or server2 (%portable-local-error "bind" name failure2))))))
              ((nil) (%portable-local-error "bind" name failure)))))))

  (defun %portable-accept (listener)
    "Take one pending connection from LISTENER (after a wait said one is
there). → a usocket:stream-usocket, or NIL."
    (let ((server (socket-listener-socket listener)))
      #+abcl
      (let ((ch (usocket:socket server)))
        (when (%java-channel-p ch)
          (return-from %portable-accept
            (let ((conn (java:jcall "accept" ch)))
              (when conn
                (java:jcall "configureBlocking" conn java:+false+)
                (make-instance 'usocket:stream-usocket :socket conn :stream nil))))))
      (usocket:socket-accept server :element-type '(unsigned-byte 8)))))

;;; --- peer credentials -------------------------------------------------------------

#+ccl
(defun %ccl-peer-credentials (fd)
  "Linux SO_PEERCRED, macOS / BSD getpeereid (+ LOCAL_PEERPID on macOS)."
  #+linux
  (ccl:%stack-block ((cred 12) (len 4))
    (setf (ccl:%get-unsigned-long len) 12)
    ;; SOL_SOCKET 1, SO_PEERCRED 17: struct ucred { pid_t; uid_t; gid_t; }
    (unless (zerop (ccl:external-call "getsockopt" :int fd :int 1 :int 17
                                      :address cred :address len :int))
      (error 'io-socket-error :message "getsockopt SO_PEERCRED failed"))
    (list :pid (ccl:%get-signed-long cred 0)
          :uid (ccl:%get-unsigned-long cred 4)
          :gid (ccl:%get-unsigned-long cred 8)))
  #-linux
  (ccl:%stack-block ((ids 8) (pid 4) (len 4))
    (unless (zerop (ccl:external-call "getpeereid" :int fd :address ids
                                      :address (ccl:%inc-ptr ids 4) :int))
      (error 'io-socket-error :message "getpeereid failed"))
    (setf (ccl:%get-unsigned-long len) 4)
    (append
     #+darwin
     ;; SOL_LOCAL 0, LOCAL_PEERPID 2
     (and (zerop (ccl:external-call "getsockopt" :int fd :int 0 :int 2
                                    :address pid :address len :int))
          (list :pid (ccl:%get-signed-long pid 0)))
     (list :uid (ccl:%get-unsigned-long ids 0)
           :gid (ccl:%get-unsigned-long ids 4)))))

#+ecl
(defun %ecl-peer-credentials (fd)
  (multiple-value-bind (rv pid uid gid)
      (ffi:c-inline (fd) (:int) (values :int :int :int :int)
                    "{
#if defined(__linux__)
  struct { int pid; unsigned int uid; unsigned int gid; } c;
  socklen_t n = sizeof c;
  int r = getsockopt(#0, SOL_SOCKET, 17, &c, &n);
  @(return 0) = r; @(return 1) = c.pid; @(return 2) = c.uid; @(return 3) = c.gid;
#else
  uid_t u; gid_t g;
  int r = getpeereid(#0, &u, &g);
  @(return 0) = r; @(return 1) = -1; @(return 2) = u; @(return 3) = g;
#endif
}")
    (unless (zerop rv)
      (error 'io-socket-error :message "peer credentials: the kernel call failed"))
    (append (and (>= pid 0) (list :pid pid))
            (list :uid (ldb (byte 32 0) uid) :gid (ldb (byte 32 0) gid)))))

#-sbcl
(defun %portable-peer-credentials (stream)
  "socket-peer-credentials outside SBCL. ABCL: java's SO_PEERCRED gives user
and group names, not numbers: (:user name :group name)."
  (let* ((usock (deadline-stream-socket stream))
         (sock (usocket:socket usock)))
    (declare (ignorable sock))
    (flet ((not-local ()
             (error 'io-socket-error
                    :stream stream
                    :message "peer credentials: not a Unix-domain socket")))
      #+ccl
      (progn
        (unless (eq (ccl::socket-address-family sock) :file)
          (not-local))
        (%ccl-peer-credentials (ccl:socket-os-fd sock)))
      #+ecl
      (progn
        (unless (typep sock 'sb-bsd-sockets:local-socket)
          (not-local))
        (%ecl-peer-credentials (sb-bsd-sockets:socket-file-descriptor sock)))
      #+abcl
      (progn
        (unless (and (%java-channel-p sock)
                     (java:jinstance-of-p (java:jcall "getLocalAddress" sock)
                                          "java.net.UnixDomainSocketAddress"))
          (not-local))
        (let ((p (handler-case
                     (java:jcall "getOption" sock
                                 (java:jfield "jdk.net.ExtendedSocketOptions" "SO_PEERCRED"))
                   (error (e)
                     (error 'io-socket-error :stream stream :cause e
                                             :message (format nil "SO_PEERCRED failed: ~a" e))))))
          (list :user (java:jcall "getName" (java:jcall "user" p))
                :group (java:jcall "getName" (java:jcall "group" p)))))
      #-(or ccl ecl abcl)
      (progn
        ;; Miser: io-socket makes no Unix-domain sockets there, so a stream is TCP
        #+miser (when (typep sock 'miser-socket:tcp-socket) (not-local))
        (error 'io-protocol:io-unimplemented
               :message "io-socket peer credentials: not on this Lisp")))))
