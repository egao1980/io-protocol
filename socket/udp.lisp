(in-package #:io-socket)

;;;; UDP-SOCKET (io-protocol#20): datagrams with the same deadlines and
;;;; conditions as DEADLINE-STREAM. SBCL: sb-bsd-sockets plus recvfrom() and
;;;; setsockopt() through sb-alien. CCL, ECL, ABCL (io-protocol#34): a usocket
;;;; datagram socket, waits through USOCKET:WAIT-FOR-INPUT in short slices;
;;;; multicast (io-protocol#39) through setsockopt() on the descriptor (CCL,
;;;; ECL) or java.nio (ABCL).
;;;;
;;;; Every receive goes into a 64 KiB buffer of the socket's own (the largest
;;;; UDP payload fits), so the datagram's full size is known on every OS and a
;;;; short caller buffer means truncation, reported as the fourth value.
;;;;
;;;; UDP-CLOSE from another thread wakes a waiting receive: shutdown(2) (Linux
;;;; wakes poll()), and for an unconnected socket one empty datagram to itself
;;;; (macOS, Windows). Waits run in slices of at most 0.5 s as a fallback.

(defconstant +udp-buffer-size+ 65536)

(defconstant +udp-slice+ 0.5d0
  "Longest single wait of UDP-RECEIVE / UDP-SEND before it looks at the closed flag.")

(defclass udp-socket ()
  ((socket :initarg :socket :reader udp-socket-socket
           :documentation "The SB-BSD-SOCKETS datagram socket.")
   (fd :initarg :fd :initform nil :reader udp-socket-fd
       :documentation "The OS descriptor (SBCL), or NIL.")
   (family :initarg :family :initform :ipv4
           :documentation ":IPV4 or :IPV6.")
   ;; other Lisps: the local address and port, for UDP-CONNECT's re-open
   (local :initarg :local :initform nil)
   (read-timeout :initarg :read-timeout :initform nil :accessor udp-socket-read-timeout)
   (write-timeout :initarg :write-timeout :initform nil :accessor udp-socket-write-timeout)
   (connected :initform nil :reader udp-socket-connected-p)
   (rbuf :initform (make-array +udp-buffer-size+ :element-type '(unsigned-byte 8))
         :type octets)
   ;; (count) of threads inside a wait on FD, as in DEADLINE-STREAM
   (waiters :initform (atomic-protocol:make-atomic-integer))
   ;; ABCL: ((group interface) . MembershipKey) for UDP-LEAVE-GROUP
   (memberships :initform nil)
   (closed :initform nil))
  (:documentation "A UDP socket. Made by UDP-OPEN; closed by UDP-CLOSE from any thread."))

(defmethod print-object ((s udp-socket) out)
  (print-unreadable-object (s out :type t :identity t)
    (if (slot-value s 'closed)
        (format out "closed")
        (format out "~a port ~a~:[~; connected~]" (udp-socket-local-host s)
                (udp-socket-local-port s) (slot-value s 'connected)))))

(defun udp-socket-open-p (socket)
  "True until UDP-CLOSE."
  (not (slot-value socket 'closed)))

(defun %udp-check-open (s)
  (when (slot-value s 'closed)
    (error 'io-socket-error :message "UDP socket is closed")))

(defun %unsupported-udp (&optional (what "this UDP option"))
  (error 'io-protocol:io-unimplemented
         :message (format nil "io-socket: ~a needs SBCL" what)))

(defun %v6-socket-p (s)
  (eq (slot-value s 'family) :ipv6))

(defun %check-datagram-size (s n)
  (let ((max (if (%v6-socket-p s) 65527 65507)))
    (when (> n max)
      (error 'io-socket-error
             :code +emsgsize+
             :message (format nil "UDP send of ~d octets failed: message too long (at most ~d)"
                              n max)))))

#+sbcl
(defun %udp-retry-errno-p (errno connected)
  "A send or receive failure that only means: nothing to do now. On Windows an
unconnected socket also sees WSAECONNRESET after one of its datagrams drew an
ICMP port unreachable; it says nothing about later datagrams."
  #-win32
  (declare (ignore connected))
  #-win32
  (%retry-errno-p errno)
  #+win32
  (or (zerop errno) (%retry-wsa-p errno)
      (and (not connected) (= errno +econnreset+))))

;;; recvfrom() through sb-alien: SB-BSD-SOCKETS:SOCKET-RECEIVE on Windows
;;; returned a datagram from a socket with nothing pending (no
;;; WSAEWOULDBLOCK seen), and it copies octet by octet through a fresh alien
;;; buffer on every call.

#+(and sbcl (not win32))
(sb-alien:define-alien-routine ("recvfrom" %unix-recvfrom) sb-alien:long
  (fd sb-alien:int) (buf sb-sys:system-area-pointer) (len sb-alien:unsigned-long)
  (flags sb-alien:int) (addr sb-sys:system-area-pointer) (addrlen sb-sys:system-area-pointer))

#+(and sbcl win32)
(sb-alien:define-alien-routine ("recvfrom" %ws-recvfrom) sb-alien:int
  (s (sb-alien:unsigned 64)) (buf sb-sys:system-area-pointer) (len sb-alien:int)
  (flags sb-alien:int) (addr sb-sys:system-area-pointer) (addrlen sb-sys:system-area-pointer))

#+sbcl
(defun %sys-recvfrom (fd buf v6 connected)
  "One non-blocking recvfrom() into BUF. → (values count host port), or NIL
when nothing is pending. Port at offset 2 of the sockaddr (network order), the
IPv4 address at 4, the IPv6 address at 8, on every OS."
  (declare (type octets buf))
  (let ((addr (make-array 128 :element-type '(unsigned-byte 8) :initial-element 0))
        (addrlen (make-array 1 :element-type '(unsigned-byte 32) :initial-element 128)))
    (multiple-value-bind (n code)
        (sb-sys:with-pinned-objects (buf addr addrlen)
          #-win32
          (let ((n (%unix-recvfrom fd (sb-sys:vector-sap buf) (length buf) 0
                                   (sb-sys:vector-sap addr) (sb-sys:vector-sap addrlen))))
            (values n (if (minusp n) (sb-alien:get-errno) 0)))
          #+win32
          (%ws-call (%ws-recvfrom fd (sb-sys:vector-sap buf) (length buf) 0
                                  (sb-sys:vector-sap addr) (sb-sys:vector-sap addrlen))))
      (cond ((not (minusp n))
             (values n
                     (if v6 (subseq addr 8 24) (subseq addr 4 8))
                     (+ (* 256 (aref addr 2)) (aref addr 3))))
            ((%udp-retry-errno-p code connected) nil)
            (t (%socket-error :recvfrom code))))))

(defun %udp-address (s host)
  "HOST resolved to an address of S's family (an IPv4 socket cannot send to IPv6)."
  (let* ((v6 (%v6-socket-p s))
         (addresses (handler-case (%resolve host)
                      ((or usocket:socket-error usocket:ns-error) (e)
                        (error 'io-socket-error :cause e
                                                :message (format nil "cannot resolve ~a: ~a" host e)))))
         (match (find (if v6 16 4) addresses :key #'length)))
    (or match
        (error 'io-socket-error
               :message (format nil "~a has no ~:[IPv4~;IPv6~] address for this socket" host v6)))))

(defun %octets-host (address)
  "ADDRESS (a usocket host: octet vector, or an integer on some backends) as
an octet vector of 4 or 16."
  (etypecase address
    (vector (coerce address '(simple-array (unsigned-byte 8) (*))))
    (integer (let ((v (make-array 4 :element-type '(unsigned-byte 8))))
               (dotimes (i 4 v)
                 (setf (aref v i) (ldb (byte 8 (* 8 (- 3 i))) address)))))))

(defun udp-socket-local-host (socket)
  "The local address, an octet vector (4 or 16)."
  #+sbcl (values (sb-bsd-sockets:socket-name (udp-socket-socket socket)))
  #-sbcl (%octets-host (usocket:get-local-address (udp-socket-socket socket))))

(defun udp-socket-local-port (socket)
  "The local port."
  #+sbcl (nth-value 1 (sb-bsd-sockets:socket-name (udp-socket-socket socket)))
  #-sbcl (usocket:get-local-port (udp-socket-socket socket)))

#-sbcl
(progn
  (defun %udp-fail (what e)
    (error 'io-socket-error :cause e :message (format nil "~a: ~a" what e)))

  #+ecl
  (defun %ecl-udp (local-address local-port remote-address remote-port reuse)
    ;; usocket 0.8.9 on ECL cannot open a datagram socket without a peer
    (unless (= 4 (length local-address))
      (error 'io-protocol:io-unimplemented :message "io-socket IPv6 UDP on ECL"))
    (let ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp))
          (ok nil))
      (unwind-protect
           (progn
             ;; before bind, or it does not help this bind (io-protocol#97)
             (when reuse
               (setf (sb-bsd-sockets:sockopt-reuse-address sock) t))
             (sb-bsd-sockets:socket-bind sock local-address local-port)
             (when remote-address
               (sb-bsd-sockets:socket-connect sock remote-address remote-port))
             (prog1 (usocket:make-datagram-socket sock :connected-p (and remote-address t))
               (setf ok t)))
        (unless ok
          (handler-case (sb-bsd-sockets:socket-close sock)
            (sb-bsd-sockets:socket-error () nil))))))

  #+ccl
  (defun %ccl-udp (local-address local-port remote-address remote-port reuse)
    ;; usocket 0.8.9 on CCL tries :internet6 first, so even 127.0.0.1 gets an
    ;; AF_INET6 socket (v4-mapped) and IPv4 socket options fail on macOS.
    ;; Open the socket in the address's own family.
    (let* ((family (if (= 16 (length local-address)) :internet6 :internet))
           (local (ccl:resolve-address :host (usocket:host-to-hostname local-address)
                                       :port local-port :socket-type :datagram
                                       :address-family family))
           (remote (and remote-address
                        (ccl:resolve-address :host (usocket:host-to-hostname remote-address)
                                             :port remote-port :socket-type :datagram
                                             :address-family family)))
           (sock (apply #'ccl:make-socket :type :datagram :address-family family
                                          :local-address local :format :binary
                                          :reuse-address (and reuse t)
                                          (and remote (list :remote-address remote)))))
      (usocket:make-datagram-socket sock :connected-p (and remote t))))

  #+abcl
  (defun %abcl-udp (local-address local-port remote-address remote-port reuse)
    ;; usocket 0.8.9 on ABCL opens a dual-stack (IPv6) DatagramChannel: an IPv4
    ;; multicast send from it fails on macOS. Open the channel in the
    ;; address's own family.
    (flet ((sockaddr (octets port)
             (java:jnew "java.net.InetSocketAddress"
                        (java:jstatic "getByName" "java.net.InetAddress"
                                      (usocket:host-to-hostname octets))
                        port)))
      (let* ((v6 (= 16 (length local-address)))
             (ch (java:jstatic "open" "java.nio.channels.DatagramChannel"
                               (java:jfield "java.net.StandardProtocolFamily"
                                            (if v6 "INET6" "INET"))))
             (ok nil))
        (unwind-protect
             (progn
               (when reuse
                 (java:jcall "setOption" ch
                             (java:jfield "java.net.StandardSocketOptions" "SO_REUSEADDR")
                             java:+true+))
               (java:jcall "bind" ch (sockaddr local-address local-port))
               (when remote-address
                 (java:jcall "connect" ch (sockaddr remote-address remote-port)))
               (prog1 (usocket:make-datagram-socket (java:jcall "socket" ch)
                                                     :connected-p (and remote-address t))
                 (setf ok t)))
          (unless ok
            (handler-case (java:jcall "close" ch)
              (java:java-exception () nil)))))))

  (defun %usocket-udp (local-address local-port remote-address remote-port
                       &optional reuse)
    "A usocket datagram socket bound to LOCAL-ADDRESS:LOCAL-PORT, connected to
REMOTE-ADDRESS:REMOTE-PORT when given. REUSE: SO_REUSEADDR before bind."
    (block open
      ;; HANDLER-BIND: IO-PROTOCOL conditions (io-unimplemented) pass as they are
      (handler-bind ((error
                       (lambda (e)
                         (unless (typep e 'io-protocol:io-error)
                           (return-from open
                             (%udp-fail (format nil "UDP bind to ~a:~a~@[ / connect to ~a~]~@[:~a~] failed"
                                                (%address-text local-address) local-port
                                                (%address-text remote-address) remote-port)
                                        e))))))
        #+ecl (%ecl-udp local-address local-port remote-address remote-port reuse)
        #+ccl (%ccl-udp local-address local-port remote-address remote-port reuse)
        #+abcl (%abcl-udp local-address local-port remote-address remote-port reuse)
        #-(or ecl ccl abcl)
        (progn
          ;; usocket binds inside SOCKET-CONNECT: no way to set it before
          (when reuse
            (%unsupported-udp "reuse-address"))
          (usocket:socket-connect remote-address remote-port
                                  :protocol :datagram
                                  :element-type '(unsigned-byte 8)
                                  :local-host local-address
                                  :local-port local-port))))))

(defun %wildcard (v6)
  (if v6 (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0) (vector 0 0 0 0)))

(defun %udp-bind-address (host family connect-addresses)
  "The local address UDP-OPEN binds: HOST's first address; else the wildcard of
FAMILY, or with no FAMILY of CONNECT-ADDRESSES' first (IPv6 for 16 octets);
else the IPv4 wildcard."
  (cond (host (first (%resolve host)))
        ((or (eq family :ipv6)
             (and (null family) connect-addresses
                  (= 16 (length (first connect-addresses)))))
         (%wildcard t))
        (t (%wildcard nil))))

(defun udp-open (&key host (port 0) connect-host connect-port family
                      reuse-address broadcast read-timeout write-timeout)
  "Open a UDP socket bound to HOST:PORT. → a UDP-SOCKET. HOST defaults to the
wildcard address of FAMILY (:IPV4, the default, or :IPV6); otherwise HOST (or
CONNECT-HOST) decides the family. PORT 0 picks a free port
(UDP-SOCKET-LOCAL-PORT). With CONNECT-HOST and CONNECT-PORT the socket is
connected (UDP-CONNECT). REUSE-ADDRESS sets SO_REUSEADDR (several receivers of
one multicast group); BROADCAST sets SO_BROADCAST. READ-TIMEOUT bounds each
UDP-RECEIVE and WRITE-TIMEOUT each UDP-SEND, with *IO-DEADLINE*. A failure
signals IO-SOCKET-ERROR."
  (check-type port (integer 0 65535))
  (check-type family (member nil :ipv4 :ipv6))
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  #-sbcl
  (let* ((connects (and connect-host (%resolve connect-host)))
         (address (%udp-bind-address host family connects))
         (v6 (= 16 (length address)))
         (remote (and #+ecl
                      (or (not v6)    ; io-protocol#41
                          (error 'io-protocol:io-unimplemented :message "io-socket IPv6 UDP on ECL"))
                      connect-host
                      (let ((r (find (if v6 16 4) connects :key #'length)))
                        (or r (error 'io-socket-error
                                     :message (format nil "~a has no ~:[IPv4~;IPv6~] address"
                                                      connect-host v6))))))
         (us (%usocket-udp address port remote (and remote connect-port) reuse-address))
         (ok nil))
    (unwind-protect
         (let ((s (make-instance 'udp-socket
                                 :socket us
                                 :family (if v6 :ipv6 :ipv4)
                                 :local (cons address port)
                                 :read-timeout read-timeout
                                 :write-timeout write-timeout)))
           (when broadcast
             (setf (udp-broadcast s) t))
           (when remote
             (setf (slot-value s 'connected) t))
           (setf ok t)
           s)
      (unless ok
        (handler-case (usocket:socket-close us)
          (%socket-cleanup-error () nil)))))
  #+sbcl
  (let* ((address (%udp-bind-address host family
                                     (and connect-host (null host) (null family)
                                          (%resolve connect-host))))
         (sock (make-instance (if (= 16 (length address))
                                  'sb-bsd-sockets:inet6-socket
                                  'sb-bsd-sockets:inet-socket)
                              :type :datagram :protocol :udp))
         (ok nil))
    (unwind-protect
         (let ((s (handler-case
                      (progn
                        (when reuse-address
                          (setf (sb-bsd-sockets:sockopt-reuse-address sock) t))
                        (when broadcast
                          (setf (sb-bsd-sockets:sockopt-broadcast sock) t))
                        (sb-bsd-sockets:socket-bind sock address port)
                        (setf (sb-bsd-sockets:non-blocking-mode sock) t)
                        (make-instance 'udp-socket
                                       :socket sock
                                       :family (if (= 16 (length address)) :ipv6 :ipv4)
                                       :fd (sb-bsd-sockets:socket-file-descriptor sock)
                                       :read-timeout read-timeout
                                       :write-timeout write-timeout))
                    (sb-bsd-sockets:socket-error (e)
                      (error 'io-socket-error
                             :code (%socket-errno e) :cause e
                             :message (format nil "UDP bind to ~a:~a failed: ~a"
                                              (or host "*") port e))))))
           (when connect-host
             (udp-connect s connect-host connect-port))
           (setf ok t)
           s)
      (unless ok
        (sb-bsd-sockets:socket-close sock)))))

(defun udp-connect (socket host port)
  "Connect SOCKET to HOST:PORT: UDP-SEND then needs no address, and only that
peer's datagrams are received. → SOCKET."
  (check-type port (integer 1 65535))
  (%udp-check-open socket)
  #-sbcl
  (let* ((remote (%udp-address socket host))
         (old (udp-socket-socket socket))
         ;; usocket cannot connect a bound datagram socket: open a new one on
         ;; the same local address and port, connected (queued datagrams are lost)
         (local-host (car (slot-value socket 'local)))
         (local-port (udp-socket-local-port socket)))
    (usocket:socket-close old)
    (setf (slot-value socket 'socket) (%usocket-udp local-host local-port remote port)
          (slot-value socket 'connected) t)
    socket)
  #+sbcl
  (handler-case
      (progn
        (sb-bsd-sockets:socket-connect (udp-socket-socket socket)
                                       (%udp-address socket host) port)
        (setf (slot-value socket 'connected) t)
        socket)
    (sb-bsd-sockets:socket-error (e)
      (error 'io-socket-error :code (%socket-errno e) :cause e
                              :message (format nil "UDP connect to ~a:~a failed: ~a"
                                               host port e)))))

(defconstant +udp-portable-slice+ 0.1d0
  "Other Lisps: longest single wait, so UDP-CLOSE is seen within 0.1 s.")

(defun %udp-wait (s direction idle-end class timeout)
  "Wait for S's descriptor once, at most until IDLE-END / *IO-DEADLINE* and at
most +UDP-SLICE+. → the idle end to keep waiting for (after a timeout's
EXTEND-DEADLINE restart)."
  (with-time-left (left idle-end nil class timeout)
    (%counting-wait (s)
      #+sbcl
      (%sys-wait (udp-socket-fd s) direction
                 (if left (min left +udp-slice+) +udp-slice+))
      #-sbcl
      (let ((slice (if left (min left +udp-portable-slice+) +udp-portable-slice+)))
        (if (eq direction :input)
            (unless (slot-value s 'closed)
              (handler-case
                  (returning-when-closed ((slot-value s 'closed) nil)
                                         (%wait-input (udp-socket-socket s) slice))
                (error (e)
                  (%udp-fail "UDP wait failed" e))))
            (sleep slice)))))
  idle-end)

(defun %udp-payload (buffer start end)
  "BUFFER[START,END) as octets, BUFFER itself when it is that already."
  (let ((end (or end (length buffer))))
    (if (and (typep buffer 'octets) (zerop start) (= end (length buffer)))
        buffer
        (coerce (subseq buffer start end) 'octets))))

(defun %udp-destination (socket host port)
  "→ the address to send to, or NIL for SOCKET's connected peer."
  (cond (host (check-type port (integer 1 65535))
              (%udp-address socket host))
        ((slot-value socket 'connected) nil)
        (t (error 'io-socket-error
                  :message "UDP-SEND: no HOST and PORT on an unconnected socket"))))

(defun %udp-send-once (socket data address port)
  "One send of DATA to ADDRESS:PORT (NIL: the connected peer). → the count, or
NIL when the kernel's send buffer is full (wait, then try again)."
  #+sbcl
  (handler-case
      (if address
          (sb-bsd-sockets:socket-send (udp-socket-socket socket) data (length data)
                                      :address (list address port) :nosignal t)
          (sb-bsd-sockets:socket-send (udp-socket-socket socket) data (length data)
                                      :nosignal t))
    (sb-bsd-sockets:socket-error (e)
      (let ((errno (%socket-errno e)))
        (if (%udp-retry-errno-p errno (slot-value socket 'connected))
            nil
            (error 'io-socket-error
                   :code errno :cause e
                   :message (format nil "UDP send of ~d octets failed: ~a"
                                    (length data) e))))))
  ;; usocket's send blocks: it never asks for a wait
  #-sbcl
  (handler-case
      (progn
        (if address
            (usocket:socket-send (udp-socket-socket socket) data (length data)
                                 :host address :port port)
            (usocket:socket-send (udp-socket-socket socket) data (length data)))
        (length data))
    (error (e)
      (if (slot-value socket 'closed)
          (error 'io-socket-error :cause e :message "UDP socket is closed")
          (%udp-fail (format nil "UDP send of ~d octets failed" (length data)) e)))))

(defun udp-send (socket buffer &key host port (start 0) end)
  "Send BUFFER[START,END) (octets) as one datagram to HOST:PORT, or to the
connected peer when both are NIL. → the octets sent. Waits only when the
kernel's send buffer is full, bounded by the write timeout and *IO-DEADLINE*
(IO-WRITE-TIMEOUT with EXTEND-DEADLINE). A datagram too large for the path, a
closed socket or a refused peer signal IO-SOCKET-ERROR."
  (%udp-check-open socket)
  (let* ((data (%udp-payload buffer start end))
         (address (%udp-destination socket host port))
         (timeout (udp-socket-write-timeout socket))
         (idle-end (%idle-end timeout)))
    (%check-datagram-size socket (length data))
    (loop
      (%udp-check-open socket)
      (%check-io-cancel)
      (let ((n (%udp-send-once socket data address port)))
        (when n (return n)))
      (setf idle-end (%udp-wait socket :output idle-end 'io-write-timeout timeout)))))

(defun %udp-receive-once (socket rbuf)
  "One non-blocking receive into RBUF. → (values size host port), or NIL when
no datagram is ready or SOCKET was closed under it."
  (returning-when-closed ((slot-value socket 'closed) nil)
    #+sbcl
    (%sys-recvfrom (udp-socket-fd socket) rbuf (%v6-socket-p socket)
                   (slot-value socket 'connected))
    #+ecl
    (multiple-value-bind (size host port)
        (%ecl-recvfrom (%ecl-fd (udp-socket-socket socket)) rbuf)
      (cond ((null size) nil)
            ((minusp size)
             (unless (slot-value socket 'closed)
               (error 'io-socket-error :code (- size)
                                       :message (format nil "UDP receive failed: errno ~a"
                                                        (- size)))))
            (t (values size host port))))
    #-(or sbcl ecl)
    (let ((us (udp-socket-socket socket)))
      (when (handler-case (%wait-input us 0)
              (error (e) (%udp-fail "UDP wait failed" e)))
        (multiple-value-bind (buf size host port)
            (handler-case (usocket:socket-receive us rbuf (length rbuf))
              (error (e) (%udp-fail "UDP receive failed" e)))
          (declare (ignore buf))
          (and size (values size (%octets-host host) port)))))))

(defun %deliver-datagram (buffer start end rbuf size)
  "Copy what fits of the SIZE octets in RBUF to BUFFER[START,END). → the count."
  (let ((count (min size (- end start))))
    (replace buffer rbuf :start1 start :end1 (+ start count))
    count))

(defun udp-receive (socket buffer &key (start 0) end)
  "Receive one datagram into BUFFER[START,END). → (values count host port size):
COUNT octets stored, the sender's HOST (an octet vector) and PORT, and the
datagram's full SIZE; SIZE > COUNT means the buffer was too short and the rest
is lost. → NIL once the socket is closed (also when UDP-CLOSE runs in another
thread while this one waits). The read timeout and *IO-DEADLINE* bound the wait
(IO-READ-TIMEOUT with EXTEND-DEADLINE)."
  (let* ((end (or end (length buffer)))
         (rbuf (slot-value socket 'rbuf))
         (timeout (udp-socket-read-timeout socket))
         (idle-end (%idle-end timeout)))
    (loop
      (when (slot-value socket 'closed)
        (return nil))
      (%check-io-cancel)
      (multiple-value-bind (size host port) (%udp-receive-once socket rbuf)
        (when (slot-value socket 'closed)
          (return nil))
        (when size
          (return (values (%deliver-datagram buffer start end rbuf size) host port size))))
      (setf idle-end (%udp-wait socket :input idle-end 'io-read-timeout timeout)))))

#+sbcl
(defun %udp-poke (s)
  "Send S one empty datagram from itself, so a poll() or select() on it returns.
Only for an unconnected socket (a connected one drops it)."
  (handler-case
      (multiple-value-bind (address port) (sb-bsd-sockets:socket-name (udp-socket-socket s))
        (let ((target (if (every #'zerop address)
                          (if (= 16 (length address))
                              (let ((a (make-array 16 :element-type '(unsigned-byte 8)
                                                      :initial-element 0)))
                                (setf (aref a 15) 1)
                                a)
                              (vector 127 0 0 1))
                          address)))
          (sb-bsd-sockets:socket-send (udp-socket-socket s)
                                      (make-array 0 :element-type '(unsigned-byte 8)) 0
                                      :address (list target port) :nosignal t)))
    (sb-bsd-sockets:socket-error () nil)))

(defun udp-close (socket)
  "Close SOCKET, from any thread. A UDP-RECEIVE waiting on it returns NIL within
milliseconds (a connected socket outside Linux: within 0.5 s); later receives
return NIL and sends signal IO-SOCKET-ERROR. Idempotent. → T."
  (unless (slot-value socket 'closed)
    (setf (slot-value socket 'closed) t)
    #+sbcl
    (let ((sock (udp-socket-socket socket)))
      (unwind-protect
           (when (%waiting-p socket)
             (handler-case (sb-bsd-sockets:socket-shutdown sock :direction :io)
               (sb-bsd-sockets:socket-error () nil))
             (unless (slot-value socket 'connected)
               (%udp-poke socket))
             (%await-waiters socket 1))
        (sb-bsd-sockets:socket-close sock)))
    #-sbcl
    (progn
      ;; waiters leave within one 0.1 s slice; then free the descriptor
      (%await-waiters socket 1)
      (handler-case (usocket:socket-close (udp-socket-socket socket))
        (%socket-cleanup-error () nil))))
  t)

(defmacro with-udp-socket ((var &rest keys) &body body)
  "Run BODY with VAR bound to (UDP-OPEN . KEYS), closed after."
  `(let ((,var (udp-open ,@keys)))
     (unwind-protect (progn ,@body)
       (udp-close ,var))))

;;; --- broadcast and multicast --------------------------------------------------------

(defun udp-broadcast (socket)
  "True when SO_BROADCAST is set (SETF-able)."
  #+sbcl (sb-bsd-sockets:sockopt-broadcast (udp-socket-socket socket))
  #-sbcl (%portable-broadcast (udp-socket-socket socket)))

(defun (setf udp-broadcast) (value socket)
  (%udp-check-open socket)
  #+sbcl (setf (sb-bsd-sockets:sockopt-broadcast (udp-socket-socket socket)) (and value t))
  #-sbcl (progn
           (handler-case (setf (%portable-broadcast (udp-socket-socket socket)) (and value t))
             (error (e) (%udp-fail "SO_BROADCAST" e)))
           value))

;; usocket 0.8.9 leaves SO_BROADCAST out on ABCL and ECL, and reads it back
;; wrong on CCL (int->bool of the raw option value, #x20 on macOS)
(defconstant +so-broadcast+ #+linux 6 #-linux #x20)

#-sbcl
(defun %portable-broadcast (usock)
  (let ((sock (usocket:socket usock)))
    #+ccl (/= 0 (ccl::int-getsockopt (ccl::socket-device sock) +sol-socket+ +so-broadcast+))
    #+ecl (/= 0 (%ecl-sockopt-int (sb-bsd-sockets:socket-file-descriptor sock)
                                  +sol-socket+ +so-broadcast+ nil))
    #+abcl (and (java:jcall "getBroadcast" sock) t)
    #+miser (and (miser-socket:socket-option sock :broadcast) t)
    #-(or ccl ecl abcl miser) (progn sock (%unsupported-udp "SO_BROADCAST"))))

#-sbcl
(defun (setf %portable-broadcast) (value usock)
  (let ((sock (usocket:socket usock)))
    #+ccl (ccl::int-setsockopt (ccl::socket-device sock) +sol-socket+ +so-broadcast+
                               (if value 1 0))
    #+ecl (%ecl-sockopt-int (sb-bsd-sockets:socket-file-descriptor sock)
                            +sol-socket+ +so-broadcast+ (if value 1 0))
    #+abcl (java:jcall "setBroadcast" sock (if value java:+true+ java:+false+))
    #+miser (setf (miser-socket:socket-option sock :broadcast) (and value t))
    #-(or ccl ecl abcl miser) (progn sock (%unsupported-udp "SO_BROADCAST"))
    value))

;; IPPROTO_IP / IPPROTO_IPV6 option names: Linux, then BSD/macOS and Windows.
(defmacro define-multicast-options (&rest rows)
  "Each row (OPTION FAMILY &key level linux bsd name encoding java) is one
setsockopt() option: its LEVEL, its number on Linux and on BSD / macOS /
Windows, the C NAME (for messages), how its value is encoded
(%MULTICAST-VALUE) and its java.net.StandardSocketOptions field (ABCL)."
  `(defparameter *multicast-options*
     ',(mapcar (lambda (row)
                 (destructuring-bind (option family &key level linux bsd name encoding java) row
                   #+linux (declare (ignore bsd))
                   #-linux (declare (ignore linux))
                   (list option family level #+linux linux #-linux bsd name encoding java)))
               rows)
     "(option family level number name encoding java) per row, this platform's numbers."))

(define-multicast-options
    (:interface :ipv4 :level 0 :linux 32 :bsd 9 :name "IP_MULTICAST_IF" :encoding :v4-address
     :java "IP_MULTICAST_IF")
    (:interface :ipv6 :level 41 :linux 17 :bsd 9 :name "IPV6_MULTICAST_IF" :encoding :u32
     :java "IP_MULTICAST_IF")
  (:ttl :ipv4 :level 0 :linux 33 :bsd 10 :name "IP_MULTICAST_TTL" :encoding :int-or-octet
   :java "IP_MULTICAST_TTL")
  (:ttl :ipv6 :level 41 :linux 18 :bsd 10 :name "IPV6_MULTICAST_HOPS" :encoding :u32
   :java "IP_MULTICAST_TTL")
  (:loop :ipv4 :level 0 :linux 34 :bsd 11 :name "IP_MULTICAST_LOOP" :encoding :int-or-octet
   :java "IP_MULTICAST_LOOP")
  (:loop :ipv6 :level 41 :linux 19 :bsd 11 :name "IPV6_MULTICAST_LOOP" :encoding :u32
   :java "IP_MULTICAST_LOOP")
  (:join :ipv4 :level 0 :linux 35 :bsd 12 :name "IP_ADD_MEMBERSHIP" :encoding :mreq)
  (:join :ipv6 :level 41 :linux 20 :bsd 12 :name "IPV6_JOIN_GROUP" :encoding :mreq6)
  (:leave :ipv4 :level 0 :linux 36 :bsd 13 :name "IP_DROP_MEMBERSHIP" :encoding :mreq)
  (:leave :ipv6 :level 41 :linux 21 :bsd 13 :name "IPV6_LEAVE_GROUP" :encoding :mreq6))

(defun %multicast-option (option s)
  "The row of OPTION for S's family. → (values level number name encoding java)."
  (let ((row (find-if (lambda (row)
                        (and (eq (first row) option)
                             (eq (second row) (if (%v6-socket-p s) :ipv6 :ipv4))))
                      *multicast-options*)))
    (unless row
      (error "io-socket: no multicast option ~s" option))
    (values-list (cddr row))))
;;; setsockopt() with an octet vector as the value: SBCL sb-alien, CCL
;;; EXTERNAL-CALL, ECL c-inline, all on the socket's descriptor
;;; (io-protocol#39). The option values below (ip_mreq, ipv6_mreq, int, and
;;; u_char on macOS) are built once for all three. ABCL has no descriptor: it
;;; goes through java.nio (further down).

#-abcl
(defun %udp-os-fd (s)
  "S's OS descriptor."
  #+sbcl (udp-socket-fd s)
  #+ccl (ccl::socket-device (usocket:socket (udp-socket-socket s)))
  #+ecl (%ecl-fd (udp-socket-socket s))
  #-(or sbcl ccl ecl) (progn s (%unsupported-udp "UDP multicast")))

#+ccl
(defun %ccl-setsockopt (fd level name v)
  "→ (values rv errno)."
  (declare (type octets v))
  (ccl::%stack-block ((p (max 1 (length v))))
    (dotimes (i (length v))
      (setf (ccl::%get-unsigned-byte p i) (aref v i)))
    (let ((rv (ccl:external-call "setsockopt" :int fd :int level :int name
                                 :address p :unsigned-int (length v) :int)))
      (values rv (if (minusp rv) (abs (ccl::%get-errno)) 0)))))

#-abcl
(defun %setsockopt-octets (s level name octets what)
  "setsockopt(LEVEL, NAME) with OCTETS as the option value; failure signals
IO-SOCKET-ERROR."
  (let ((fd (%udp-os-fd s))
        (v (coerce octets 'octets)))
    (multiple-value-bind (rv code)
        #+sbcl
        (sb-sys:with-pinned-objects (v)
          #-win32
          (let ((rv (%unix-setsockopt fd level name (sb-sys:vector-sap v) (length v))))
            (values rv (if (minusp rv) (sb-alien:get-errno) 0)))
          #+win32
          (%ws-call (%ws-setsockopt fd level name (sb-sys:vector-sap v) (length v))))
        #+ccl (%ccl-setsockopt fd level name v)
        #+ecl (%ecl-setsockopt fd level name v)
        #-(or sbcl ccl ecl) (values fd level name v (%unsupported-udp "UDP multicast"))
      (when (minusp rv)
        (error 'io-socket-error
               :code code
               :message (format nil "~a failed: ~a" what (%errno-text code)))))
    nil))

(defun %u32-octets (n)
  "N as 4 octets in host byte order (the C int the option wants)."
  (let ((v (make-array 4 :element-type '(unsigned-byte 8))))
    (dotimes (i 4 v)
      (setf (aref v #+big-endian (- 3 i) #-big-endian i)
            (ldb (byte 8 (* 8 i)) n)))))

(defun %v4-literal (host what)
  (let ((a (find 4 (%resolve host) :key #'length)))
    (or a (error 'io-socket-error :message (format nil "~a: ~a is not an IPv4 address" what host)))))

(defun %v6-group (group)
  (or (find 16 (%resolve group) :key #'length)
      (error 'io-socket-error :message (format nil "~a is not an IPv6 group" group))))

(defun %multicast-value (encoding value)
  "VALUE as the octets of an option of ENCODING: :U32 a C int, :V4-ADDRESS an
IPv4 address, :INT-OR-OCTET an int (one octet on macOS), :MREQ / :MREQ6 the
membership request of (group interface)."
  (ecase encoding
    (:u32 (%u32-octets value))
    (:v4-address (%v4-literal value "interface"))
    (:int-or-octet #+darwin (vector value) #-darwin (%u32-octets value))
    (:mreq (destructuring-bind (group interface) value
             (concatenate 'octets (%v4-literal group "group")
                          (if interface (%v4-literal interface "interface") (vector 0 0 0 0)))))
    (:mreq6 (destructuring-bind (group interface) value
              (concatenate 'octets (%v6-group group) (%u32-octets (or interface 0)))))))

(defun %multicast-settings (loop loop-p ttl interface)
  "UDP-SET-MULTICAST's arguments as ((option value) ...), the given ones only."
  (append (and interface (list (list :interface interface)))
          (and ttl (list (list :ttl ttl)))
          (and loop-p (list (list :loop (if loop 1 0))))))

#-abcl
(defun %membership (s group interface join)
  (%udp-check-open s)
  (when (%v6-socket-p s)
    (check-type interface (or null (integer 0))))
  (multiple-value-bind (level number name encoding) (%multicast-option (if join :join :leave) s)
    (%setsockopt-octets s level number (%multicast-value encoding (list group interface)) name)))

#-abcl
(defun %set-multicast (socket loop loop-p ttl interface)
  (loop for (option value) in (%multicast-settings loop loop-p ttl interface)
        do (multiple-value-bind (level number name encoding) (%multicast-option option socket)
             (%setsockopt-octets socket level number (%multicast-value encoding value) name))))

;;; ABCL: the usocket datagram socket is a java.net.DatagramSocket made from a
;;; DatagramChannel. join(group, NetworkInterface) → a MembershipKey, kept in
;;; the socket's MEMBERSHIPS until UDP-LEAVE-GROUP drops it; outgoing options
;;; through setOption(StandardSocketOptions.IP_MULTICAST_*). Java needs an
;;; interface: when none is given, the first one that is up and does multicast
;;; (not loopback when there is another).

#+abcl
(progn
  (defmacro %with-java-errors ((what) &body body)
    `(handler-case (progn ,@body)
       (io-socket-error (e) (error e))
       (error (e) (%udp-fail ,what e))))

  (defun %abcl-dchannel (s)
    (java:jcall "getChannel" (usocket:socket (udp-socket-socket s))))

  (defun %abcl-inet (octets)
    (java:jstatic "getByName" "java.net.InetAddress"
                  (if (= 4 (length octets))
                      (usocket:vector-quad-to-dotted-quad octets)
                      (usocket:vector-to-ipv6-host octets))))

  (defun %abcl-default-interface ()
    (let ((all (java:jstatic "getNetworkInterfaces" "java.net.NetworkInterface"))
          (loopback nil))
      (loop while (java:jcall "hasMoreElements" all)
            do (let ((ni (java:jcall "nextElement" all)))
                 (when (java:jcall "isUp" ni)
                   (cond ((java:jcall "isLoopback" ni) (setf loopback (or loopback ni)))
                         ((java:jcall "supportsMulticast" ni) (return-from %abcl-default-interface ni))))))
      (or loopback
          (error 'io-socket-error :message "no network interface for multicast"))))

  (defun %abcl-interface (s interface)
    "INTERFACE (IPv4: a local address; IPv6: an index, 0 or NIL: any) as a
java.net.NetworkInterface."
    (let ((ni (cond ((or (null interface) (eql interface 0)) (%abcl-default-interface))
                    ((%v6-socket-p s)
                     (check-type interface (integer 0))
                     (java:jstatic "getByIndex" "java.net.NetworkInterface" interface))
                    (t (java:jstatic "getByInetAddress" "java.net.NetworkInterface"
                                     (%abcl-inet (%v4-literal interface "interface")))))))
      (or ni (error 'io-socket-error
                    :message (format nil "no network interface ~a" interface)))))

  (defun %abcl-option (name)
    (java:jfield "java.net.StandardSocketOptions" name))

  (defun %membership (s group interface join)
    (%udp-check-open s)
    (let* ((g (if (%v6-socket-p s) (%v6-group group) (%v4-literal group "group")))
           (k (list g interface))
           (entry (assoc k (slot-value s 'memberships) :test #'equalp)))
      (cond (join
             (when entry
               (error 'io-socket-error
                      :message (format nil "IP_ADD_MEMBERSHIP failed: already a member of ~a" group)))
             (let ((key (%with-java-errors ("IP_ADD_MEMBERSHIP")
                          (java:jcall "join" (%abcl-dchannel s) (%abcl-inet g)
                                      (%abcl-interface s interface)))))
               (push (cons k key) (slot-value s 'memberships))))
            ((null entry)
             (error 'io-socket-error
                    :message (format nil "IP_DROP_MEMBERSHIP failed: not a member of ~a" group)))
            (t
             (%with-java-errors ("IP_DROP_MEMBERSHIP")
               (java:jcall "drop" (cdr entry)))
             (setf (slot-value s 'memberships)
                   (remove entry (slot-value s 'memberships)))))
      nil))

  (defun %set-multicast (socket loop loop-p ttl interface)
    (let ((ch (%abcl-dchannel socket)))
      (loop for (option value) in (%multicast-settings loop loop-p ttl interface)
            do (multiple-value-bind (level number name encoding java)
                   (%multicast-option option socket)
                 (declare (ignore level number name encoding))
                 (%with-java-errors (java)
                                    (java:jcall "setOption" ch (%abcl-option java)
                                                (ecase option
                                                  (:interface (%abcl-interface socket value))
                                                  (:ttl (java:jstatic "valueOf" "java.lang.Integer" value))
                                                  (:loop (if (eql value 1) java:+true+ java:+false+))))))))))

(defun udp-join-group (socket group &key interface)
  "Join multicast GROUP on SOCKET. IPv4: INTERFACE is the local address of the
interface (default: the kernel's choice). IPv6: INTERFACE is the interface
index (0: the kernel's choice). → NIL; failure signals IO-SOCKET-ERROR."
  (%membership socket group interface t))

(defun udp-leave-group (socket group &key interface)
  "Leave multicast GROUP (the same INTERFACE as UDP-JOIN-GROUP). → NIL."
  (%membership socket group interface nil))

(defun udp-set-multicast (socket &key (loop nil loop-p) ttl interface)
  "Set SOCKET's outgoing multicast options. LOOP: deliver our own group
datagrams to local members too. TTL: hop limit (IPv4 TTL, IPv6 hops).
INTERFACE: the outgoing interface (IPv4 local address, IPv6 index). → NIL."
  (%udp-check-open socket)
  (when ttl
    (check-type ttl (integer 0 255)))
  (%set-multicast socket loop loop-p ttl interface)
  nil)
