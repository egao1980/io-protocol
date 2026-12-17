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
   (waiters :initform (list 0))
   (closed :initform nil))
  (:documentation "A listening TCP socket. Made by SOCKET-LISTEN; SOCKET-ACCEPT
takes connections from it; CLOSE-LISTENER closes it from any thread."))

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

(defun socket-listener-port (listener)
  "The local port: the one chosen by the OS when SOCKET-LISTEN got port 0.
NIL for a Unix-domain listener."
  (unless (socket-listener-path listener)
    #+abcl
    (let ((ch (usocket:socket (socket-listener-socket listener))))
      (when (%java-channel-p ch)
        (return-from socket-listener-port (nth-value 1 (%abcl-channel-local ch)))))
    (usocket:get-local-port (socket-listener-socket listener))))

(defun socket-listener-host (listener)
  "The local address, an octet vector (4 for IPv4, 16 for IPv6). NIL for a
Unix-domain listener (SOCKET-LISTENER-PATH)."
  (unless (socket-listener-path listener)
    #+abcl
    (let ((ch (usocket:socket (socket-listener-socket listener))))
      (when (%java-channel-p ch)
        (return-from socket-listener-host (values (%abcl-channel-local ch)))))
    (usocket:get-local-address (socket-listener-socket listener))))

(defun socket-listen (host port &key (backlog 128) (reuse-address t))
  "Listen for TCP connections on HOST:PORT. → a SOCKET-LISTENER. HOST is an
address or name (\"127.0.0.1\", \"::1\", \"0.0.0.0\", \"localhost\"); PORT 0
picks a free port (SOCKET-LISTENER-PORT). REUSE-ADDRESS sets SO_REUSEADDR.
A failure (port in use, unknown host) signals IO-SOCKET-ERROR, with the underlying
condition as IO-SOCKET-ERROR-CAUSE. On Windows REUSE-ADDRESS is ignored:
SO_REUSEADDR there lets another socket take a bound port."
  (declare (ignorable reuse-address))
  (check-type port (integer 0 65535))
  (check-type backlog (integer 1))
  (flet ((fail (e &optional code)
           (error 'io-socket-error
                  :code code :cause e
                  :message (format nil "listen on ~a:~a failed: ~a" (%address-text host) port e))))
    #+sbcl
    (let* ((address (first (handler-case (%resolve host)
                             ((or usocket:socket-error usocket:ns-error) (e) (fail e)))))
           (sock (make-instance (if (= 16 (length address))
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
                 (prog1 (make-instance 'socket-listener
                                       :socket (usocket::make-stream-server-socket
                                                sock :element-type '(unsigned-byte 8))
                                       :fd (sb-bsd-sockets:socket-file-descriptor sock)
                                       :wake (%make-wake))
                   (setf ok t)))
             (sb-bsd-sockets:socket-error (e)
               (fail e (sb-bsd-sockets::socket-error-errno e))))
        (unless ok
          (sb-bsd-sockets:socket-close sock))))
    #+ecl
    (let ((address (first (handler-case (%resolve host)
                            ((or usocket:socket-error usocket:ns-error) (e) (fail e))))))
      (when (= 16 (length address))    ; io-protocol#41
        (error 'io-protocol:io-unimplemented :message "io-socket IPv6 listen on ECL")))
    #-(or sbcl ecl)
    ;; A bad literal or an unknown name: IO-SOCKET-ERROR here, as on SBCL
    ;; (CCL's own lookup error is not a usocket condition, io-protocol#48).
    (%resolve host)
    #-sbcl
    (let ((server (handler-case
                      (usocket:socket-listen host port :backlog backlog
                                                       :reuse-address reuse-address
                                                       :element-type '(unsigned-byte 8))
                    ((or usocket:socket-error usocket:ns-error) (e) (fail e)))))
      (make-instance 'socket-listener
                     :socket #+abcl (%abcl-channel-server server) #-abcl server))))

;;; --- one accept attempt -----------------------------------------------------------

#+sbcl
(defun %accept-retry-errno-p (errno)
  "Accept failures that only mean: no connection to take now (would block,
interrupted, or the peer gave up before we took it)."
  #-win32
  (or (= errno sb-unix:eagain)
      (= errno sb-unix:ewouldblock)
      (= errno sb-unix:eintr)
      (= errno #+linux 103 #-linux 53)  ; ECONNABORTED
      #+linux (= errno 71))             ; EPROTO
  #+win32
  (or (zerop errno)                     ; lost code (%WS-CALL)
      (%retry-wsa-p errno)
      (= errno 10053)                   ; WSAECONNABORTED
      (= errno 10054)))                 ; WSAECONNRESET

#+sbcl
(defun %try-accept (l)
  "One non-blocking accept(). → an SB-BSD-SOCKETS socket, or NIL."
  (handler-case (values (sb-bsd-sockets:socket-accept (usocket:socket (socket-listener-socket l))))
    (sb-bsd-sockets:socket-error (e)
      (let ((errno (sb-bsd-sockets::socket-error-errno e)))
        (if (or (slot-value l 'closed) (%accept-retry-errno-p errno))
            nil
            (error 'io-socket-error
                   :code errno :cause e
                   :message (format nil "accept failed: ~a" e)))))))

#+sbcl
(defun %wrap-accepted (sock read-timeout write-timeout nodelay)
  (let ((ok nil))
    (unwind-protect
         (progn
           (when nodelay
             (setf (sb-bsd-sockets:sockopt-tcp-nodelay sock) t))
           (prog1 (wrap-socket (usocket::make-stream-socket
                                :socket sock
                                :stream (sb-bsd-sockets:socket-make-stream
                                         sock :input t :output t :buffering :full
                                              :element-type '(unsigned-byte 8)))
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
  #+(and sbcl win32)
  (when (typep listener 'pipe-listener)
    (return-from socket-accept
      (%pipe-accept listener timeout read-timeout write-timeout)))
  (let ((end (%idle-end timeout)))
    (loop
      (when (slot-value listener 'closed)
        (return nil))
      #+sbcl
      (let ((sock (%try-accept listener)))
        (when sock
          (when (slot-value listener 'closed)
            (sb-bsd-sockets:socket-close sock)
            (return nil))
          (return (%wrap-accepted sock read-timeout write-timeout
                                  (and nodelay (null (socket-listener-path listener)))))))
      (let* ((stop (%earliest end *io-deadline*))
             (left (and stop (%ticks->seconds (- stop (%now))))))
        (if (and left (<= left 0))
            (setf end (%timed-out nil 'io-accept-timeout timeout end))
            (let ((ready (%accept-wait listener left)))
              (declare (ignorable ready))
              #-sbcl
              (when (and ready (not (slot-value listener 'closed)))
                (let ((conn (handler-case (%portable-accept listener)
                                  (error (e)
                                    (if (slot-value listener 'closed)
                                        (return nil)
                                        (error 'io-socket-error
                                               :cause e
                                               :message (format nil "accept failed: ~a" e)))))))
                  (when conn
                    (return (wrap-socket conn :read-timeout read-timeout
                                              :write-timeout write-timeout)))))))))))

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

(defun close-listener (listener)
  "Stop listening, from any thread. Every SOCKET-ACCEPT waiting on LISTENER
returns NIL within milliseconds, and later ones return NIL at once; the
descriptor is freed once the waiters left (at most about a second).
Connections already accepted stay open. Idempotent. → T."
  (check-type listener socket-listener)
  (when (and (typep listener 'pipe-listener) (not (slot-value listener 'closed)))
    (setf (slot-value listener 'closed) t)
    (%close-pipe-listener listener))
  (unless (slot-value listener 'closed)
    (setf (slot-value listener 'closed) t)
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
                 (when (plusp (car (slot-value listener 'waiters)))
                   (setf poke (if (socket-listener-path listener)
                                  (%poke-local-listener listener)
                                  (%poke-listener listener)))))
               #+win32
               (%wake (slot-value listener 'wake)))
             (%await-waiters listener 1))
        #+sbcl (usocket:socket-close (socket-listener-socket listener))
        #-sbcl (ignore-errors (%usocket-close (socket-listener-socket listener)))
        #+(and sbcl (not win32))
        (when poke (sb-bsd-sockets:socket-close poke))
        #+sbcl
        (%close-wake (slot-value listener 'wake))
        #+sbcl
        (%unlink-listener-file listener)
        #-sbcl
        (when (and (socket-listener-path listener) (slot-value listener 'file-id))
          ;; the socket file this listener made (CCL removes it on close itself)
          (setf (slot-value listener 'file-id) nil)
          (when (eq (%portable-file-kind (socket-listener-path listener)) :socket)
            (%portable-unlink (socket-listener-path listener)))))))
  t)

(defmacro with-listener ((var host port &rest keys) &body body)
  "Run BODY with VAR bound to (SOCKET-LISTEN HOST PORT . KEYS), closed after."
  `(let ((,var (socket-listen ,host ,port ,@keys)))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))
