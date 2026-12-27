(in-package #:io-socket)

;;;; SOCKET-LISTEN / SOCKET-ACCEPT (io-protocol#19): a TCP listener whose
;;;; accept is bounded by a timeout and *IO-DEADLINE* and returns a
;;;; DEADLINE-STREAM. CLOSE-LISTENER from another thread wakes every waiting
;;;; accept, which then returns NIL.
;;;;
;;;; Waking: on Linux a close() of the listening descriptor does not wake a
;;;; thread in poll() or accept() on it. CLOSE-LISTENER therefore marks the
;;;; listener closed, then wakes the waiters before it frees the descriptor:
;;;; shutdown(2) (Linux wakes poll() on a listening socket), one non-blocking
;;;; connect to the listener itself (macOS and BSD, where shutdown() of a
;;;; listening socket fails), and on Windows a datagram to the listener's
;;;; loopback wake socket, as for streams. Unix waits also run in slices of at
;;;; most 0.5 s, so a waiter that somehow missed every wake still leaves.

(defconstant +accept-slice+ 0.5d0
  "Longest single wait of SOCKET-ACCEPT before it looks at the closed flag.")

(defclass socket-listener ()
  ((socket :initarg :socket :reader socket-listener-socket
           :documentation "The usocket:stream-server-usocket.")
   (fd :initarg :fd :initform nil :reader socket-listener-fd
       :documentation "The OS descriptor (SBCL), or NIL.")
   (path :initarg :path :initform nil :reader socket-listener-path
         :documentation "UNIX-LISTEN: the socket file's path, or the name in Linux's
abstract namespace. NIL for TCP.")
   (abstract :initarg :abstract :initform nil)
   ;; UNIX-LISTEN: what CLOSE-LISTENER unlinks: (dev . ino) of the socket file
   ;; this listener made (Unix), T (Windows) or NIL
   (file-id :initarg :file-id :initform nil)
   ;; Windows: loopback UDP socket every accept wait also watches (%MAKE-WAKE)
   (wake :initarg :wake :initform nil)
   ;; (count) of threads inside a wait on FD, as in DEADLINE-STREAM
   (waiters :initform (atomic-protocol:make-atomic-integer))
   (closed :initform nil))
  (:documentation "A listening TCP socket. Made by SOCKET-LISTEN; SOCKET-ACCEPT
takes connections from it; CLOSE-LISTENER closes it from any thread."))

(defclass unix-listener (socket-listener)
  ()
  (:documentation "A listening Unix-domain stream socket. Made by UNIX-LISTEN."))

(defmethod print-object ((l socket-listener) out)
  (print-unreadable-object (l out :type t :identity t)
    (cond ((slot-value l 'closed) (format out "closed"))
          ((socket-listener-path l)
           (format out "~:[~;abstract ~]~s" (slot-value l 'abstract) (socket-listener-path l)))
          (t (format out "~a port ~a" (socket-listener-host l) (socket-listener-port l))))))

(defun open-listener-p (listener)
  "True until CLOSE-LISTENER."
  (check-type listener socket-listener)
  (not (slot-value listener 'closed)))

(defgeneric %listener-port (listener)
  (:documentation "SOCKET-LISTENER-PORT for each listener kind.")
  (:method ((listener socket-listener))
    #+abcl
    (let ((ch (usocket:socket (socket-listener-socket listener))))
      (when (%java-channel-p ch)
        (return-from %listener-port (nth-value 1 (%abcl-channel-local ch)))))
    (usocket:get-local-port (socket-listener-socket listener)))
  (:method ((listener unix-listener))
    nil))

(defun socket-listener-port (listener)
  "The local port: the one chosen by the OS when SOCKET-LISTEN got port 0.
NIL for a Unix-domain listener."
  (%listener-port listener))

(defgeneric %listener-host (listener)
  (:documentation "SOCKET-LISTENER-HOST for each listener kind.")
  (:method ((listener socket-listener))
    #+abcl
    (let ((ch (usocket:socket (socket-listener-socket listener))))
      (when (%java-channel-p ch)
        (return-from %listener-host (values (%abcl-channel-local ch)))))
    (usocket:get-local-address (socket-listener-socket listener)))
  (:method ((listener unix-listener))
    nil))

(defun socket-listener-host (listener)
  "The local address, an octet vector (4 for IPv4, 16 for IPv6). NIL for a
Unix-domain listener (SOCKET-LISTENER-PATH)."
  (%listener-host listener))

(defun socket-listen (host port &key (backlog 128) (reuse-address t))
  "Listen for TCP connections on HOST:PORT. → a SOCKET-LISTENER. HOST is an
address or name (\"127.0.0.1\", \"::1\", \"0.0.0.0\", \"localhost\"); a name is
the first of its addresses, and an IPv4 address takes IPv4 connections only.
PORT 0 picks a free port (SOCKET-LISTENER-PORT). REUSE-ADDRESS sets SO_REUSEADDR.
A failure (port in use, unknown host) signals IO-SOCKET-ERROR, with the underlying
condition as IO-SOCKET-ERROR-CAUSE. On Windows REUSE-ADDRESS is ignored:
SO_REUSEADDR there lets another socket take a bound port."
  (declare (ignorable reuse-address))
  (check-type port (integer 0 65535))
  (check-type backlog (integer 1))
  (let ((address (first (%resolve host))))
    (flet ((fail (e &optional code)
             (error 'io-socket-error
                    :code code :cause e
                    :message (format nil "listen on ~a:~a failed: ~a" (%address-text host) port e))))
      #+sbcl
      (let ((sock (make-instance (if (= 16 (length address))
                                     'sb-bsd-sockets:inet6-socket
                                     'sb-bsd-sockets:inet-socket)
                                 :type :stream :protocol :tcp))
            (ok nil))
        (unwind-protect
             (handler-case
                 (progn
                   #-win32
                   (setf (sb-bsd-sockets:sockopt-reuse-address sock) reuse-address)
                   (sb-bsd-sockets:socket-bind sock address port)
                   (sb-bsd-sockets:socket-listen sock backlog)
                   (setf (sb-bsd-sockets:non-blocking-mode sock) t)
                   (%prepare-fd (sb-bsd-sockets:socket-file-descriptor sock))
                   (prog1 (make-instance 'socket-listener
                                         :socket (usocket:make-stream-server-socket
                                                  sock :element-type '(unsigned-byte 8))
                                         :fd (sb-bsd-sockets:socket-file-descriptor sock)
                                         :wake (%make-wake))
                     (setf ok t)))
               (sb-bsd-sockets:socket-error (e)
                 (fail e (%socket-errno e))))
          (unless ok
            (sb-bsd-sockets:socket-close sock))))
      #+ecl
      (when (= 16 (length address))     ; io-protocol#41
        (error 'io-protocol:io-unimplemented :message "io-socket IPv6 listen on ECL"))
      #+abcl
      (make-instance 'socket-listener
                     :socket (handler-case (%abcl-listen address port backlog reuse-address)
                               (java:java-exception (e) (fail e))))
      #-(or sbcl abcl)
      (make-instance 'socket-listener
                     :socket (handler-case
                                 (usocket:socket-listen address port
                                                        :backlog backlog
                                                        :reuse-address reuse-address
                                                        :element-type '(unsigned-byte 8))
                               ((or usocket:socket-error usocket:ns-error) (e) (fail e)))))))

;;; --- one accept attempt -----------------------------------------------------------

#+sbcl
(defun %accept-retry-errno-p (errno)
  "Accept failures that only mean: no connection to take now (would block,
interrupted, or the peer gave up before we took it)."
  #-win32
  (or (%retry-errno-p errno)
      (= errno +econnaborted+)
      #+linux (= errno +eproto+))
  #+win32
  (or (zerop errno)                     ; lost code (%WS-CALL)
      (%retry-wsa-p errno)
      (= errno +econnaborted+)
      (= errno +econnreset+)))                 ; WSAECONNRESET

#+sbcl
(defun %try-accept (l)
  "One non-blocking accept(). → an SB-BSD-SOCKETS socket, or NIL."
  (handler-case (values (sb-bsd-sockets:socket-accept (usocket:socket (socket-listener-socket l))))
    (sb-bsd-sockets:socket-error (e)
      (let ((errno (%socket-errno e)))
        (cond ((slot-value l 'closed) nil)
              ((%accept-retry-errno-p errno)
               ;; would-block is every idle poll: only the peer-side failures
               (unless #-win32 (%retry-errno-p errno) #+win32 (%retry-wsa-p errno)
                 (stack-log:debug "io-socket accept retry" :errno (%errno-name errno)))
               nil)
              (t (error 'io-socket-error
                        :code errno :cause e
                        :message (format nil "accept failed: ~a" e))))))))

#+sbcl
(defun %wrap-accepted (sock read-timeout write-timeout nodelay)
  (let ((ok nil))
    (unwind-protect
         (progn
           (when nodelay
             (setf (sb-bsd-sockets:sockopt-tcp-nodelay sock) t))
           (prog1 (wrap-socket (%stream-usocket sock)
                               :read-timeout read-timeout
                               :write-timeout write-timeout)
             (setf ok t)))
      (unless ok
        (sb-bsd-sockets:socket-close sock)))))

(defun %accept-wait (l seconds)
  "Wait at most SECONDS (and at most +ACCEPT-SLICE+) for a connection on L."
  (let ((slice (if seconds (min seconds +accept-slice+) +accept-slice+)))
    (%counting-wait (l)
      #+sbcl
      (%sys-wait (socket-listener-fd l) :input slice (%wake-fd (slot-value l 'wake)))
      #-sbcl
      (%wait-input (socket-listener-socket l) slice))))

(defgeneric %accept (listener timeout read-timeout write-timeout nodelay)
  (:documentation "SOCKET-ACCEPT for each listener kind, after its argument checks."))

(defmethod %accept ((listener socket-listener) timeout read-timeout write-timeout nodelay)
  (let ((end (%idle-end timeout))
        ;; TCP_NODELAY means nothing on a Unix-domain socket
        (nodelay (and nodelay (not (typep listener 'unix-listener)))))
    (declare (ignorable nodelay))
    (loop
      (%check-io-cancel)
      (when (slot-value listener 'closed)
        (return nil))
      #+sbcl
      (let ((sock (%try-accept listener)))
        (when sock
          (when (slot-value listener 'closed)
            (sb-bsd-sockets:socket-close sock)
            (return nil))
          (return (%wrap-accepted sock read-timeout write-timeout nodelay))))
      (with-time-left (left end nil 'io-accept-timeout timeout)
        (let ((ready (%accept-wait listener left)))
          (declare (ignorable ready))
          #-sbcl
          (when (and ready (not (slot-value listener 'closed)))
            (let ((conn (handler-case
                            (returning-when-closed ((slot-value listener 'closed) nil)
                              (%portable-accept listener))
                          (error (e)
                            (error 'io-socket-error
                                   :cause e
                                   :message (format nil "accept failed: ~a" e))))))
              (when conn
                (return (wrap-socket conn :read-timeout read-timeout
                                          :write-timeout write-timeout))))))))))

(defun socket-accept (listener &key timeout read-timeout write-timeout (nodelay t))
  "Take one connection from LISTENER. → a DEADLINE-STREAM with READ-TIMEOUT and
WRITE-TIMEOUT as its idle windows, or NIL once the listener is closed (also
when CLOSE-LISTENER runs in another thread while this one waits). TIMEOUT
(seconds or NIL) and *IO-DEADLINE* bound the wait: past them IO-ACCEPT-TIMEOUT
is signalled with the EXTEND-DEADLINE restart. NODELAY disables Nagle's
algorithm on the new connection."
  (check-type listener socket-listener)
  (check-type timeout (or null (real 0)))
  (check-type read-timeout (or null (real 0)))
  (check-type write-timeout (or null (real 0)))
  (let ((stream (%accept listener timeout read-timeout write-timeout nodelay)))
    (when stream
      (stack-log:debug "io-socket accepted" :peer (%log-peer stream)
                                            :path (socket-listener-path listener)))
    stream))

;;; --- close --------------------------------------------------------------------------

#+(and sbcl (not win32))
(defun %poke-listener (l)
  "Start one non-blocking connect to L itself, so a poll() on it returns.
→ the connecting socket (close it after the waiters left), or NIL."
  (handler-case
      (multiple-value-bind (address port)
          (sb-bsd-sockets:socket-name (usocket:socket (socket-listener-socket l)))
        (let* ((v6 (= 16 (length address)))
               (target (if (every #'zerop address)
                           (if v6
                               (let ((a (make-array 16 :element-type '(unsigned-byte 8)
                                                       :initial-element 0)))
                                 (setf (aref a 15) 1)
                                 a)
                               (vector 127 0 0 1))
                           address))
               (poke (make-instance (if v6 'sb-bsd-sockets:inet6-socket
                                        'sb-bsd-sockets:inet-socket)
                                    :type :stream :protocol :tcp)))
          (setf (sb-bsd-sockets:non-blocking-mode poke) t)
          (handler-case (sb-bsd-sockets:socket-connect poke target port)
            (sb-bsd-sockets:socket-error () nil))
          poke))
    (sb-bsd-sockets:socket-error () nil)))

(defgeneric %release-listener (listener)
  (:documentation "CLOSE-LISTENER for each listener kind, once the closed flag
is set: wake the waiters, then free what the listener holds."))

#+(and sbcl (not win32))
(defgeneric %poke (listener)
  (:documentation "Start one non-blocking connect to LISTENER, so a poll() on it
returns. → the connecting socket (close it after the waiters left), or NIL.")
  (:method ((listener socket-listener))
    (%poke-listener listener)))

(defmethod %release-listener ((listener socket-listener))
  (let ((poke nil))
    (declare (ignorable poke))
    (unwind-protect
         (progn
           #+sbcl
           (let ((impl (usocket:socket (socket-listener-socket listener))))
             (declare (ignorable impl))
             #-win32
             (progn
               (handler-case (sb-bsd-sockets:socket-shutdown impl :direction :io)
                 (sb-bsd-sockets:socket-error () nil))
               (when (%waiting-p listener)
                 (setf poke (%poke listener))))
             #+win32
             (%wake (slot-value listener 'wake)))
           (%await-waiters listener 1))
      #+sbcl (usocket:socket-close (socket-listener-socket listener))
      #-sbcl (%usocket-close (socket-listener-socket listener) t)
      #+(and sbcl (not win32))
      (when poke (sb-bsd-sockets:socket-close poke))
      #+sbcl
      (%close-wake (slot-value listener 'wake)))))

(defun close-listener (listener)
  "Stop listening, from any thread. Every SOCKET-ACCEPT waiting on LISTENER
returns NIL within milliseconds, and later ones return NIL at once; the
descriptor is freed once the waiters left (at most about a second).
Connections already accepted stay open. Idempotent. → T."
  (check-type listener socket-listener)
  (unless (slot-value listener 'closed)
    (setf (slot-value listener 'closed) t)
    (%release-listener listener))
  t)

(defmacro with-listener ((var host port &rest keys) &body body)
  "Run BODY with VAR bound to (SOCKET-LISTEN HOST PORT . KEYS), closed after."
  `(let ((,var (socket-listen ,host ,port ,@keys)))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))
