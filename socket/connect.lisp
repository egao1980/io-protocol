(in-package #:io-socket)

;;;; SOCKET-CONNECT: a TCP connect bounded by CONNECT-TIMEOUT and *IO-DEADLINE*.
;;;; SBCL: a non-blocking connect per resolved address, then a wait for the
;;;; socket to become writable (Windows: or failed). Elsewhere: usocket's own
;;;; connect timeout.

#+sbcl
(defun %connect-in-progress-p (condition)
  (or (typep condition 'sb-bsd-sockets:operation-in-progress)
      (typep condition 'sb-bsd-sockets:interrupted-error)))

#+(and sbcl win32)
(defun %ws-connect (sock address port)
  "One connect() of the non-blocking SOCK, its WSA code read at once (%WS-CALL).
→ (values result code)."
  (sb-bsd-sockets::with-socket-fd-and-addr (fd sockaddr size (list address port)) sock
    (%ws-call (sockint::connect fd sockaddr size))))

#+(and sbcl win32)
(defun %ws-start-connect (sock address port)
  "Start a non-blocking connect on Windows. → :CONNECTED, :IN-PROGRESS or the
WSA code of an immediate failure.

io-protocol#15: connect() returned SOCKET_ERROR with WSAGetLastError() 0,
the expected WSAEWOULDBLOCK lost (sb-bsd-sockets reads it with Lisp code and
a second foreign call in between). The code is now read at once, and a lost
one (0) is asked again: a repeated connect() reports the socket's state
(WSAEALREADY or WSAEINVAL in progress, WSAEISCONN connected, or the real
error of a connect that never started). Still lost after a few tries: in
progress, and select() + SO_ERROR (%FINISH-CONNECT) decide."
  (multiple-value-bind (rv code) (%ws-connect sock address port)
    (cond ((not (minusp rv)) :connected)
          ((%retry-wsa-p code) :in-progress)
          ((plusp code) code)
          (t
           (loop repeat 3
                 do (multiple-value-bind (rv code) (%ws-connect sock address port)
                      (cond ((not (minusp rv)) (return :connected))
                            ((= code +eisconn+) (return :connected))
                            ((or (%retry-wsa-p code) (= code +ealready+)
                                 (= code +einval+))
                             (return :in-progress))
                            ((plusp code) (return code))))
                 finally (return :in-progress))))))

(defun %ip-octets (address)
  "The octets of ADDRESS (an ip-protocol address), network order."
  (let* ((n (if (= 4 (ip-protocol:ip-version address)) 4 16))
         (integer (ip-protocol:ip-integer address))
         (octets (make-array n :element-type '(unsigned-byte 8))))
    (dotimes (i n octets)
      (setf (aref octets i) (ldb (byte 8 (* 8 (- n 1 i))) integer)))))

(defun %address-literal (host)
  "HOST as an octet vector when it is an IPv4 or IPv6 address literal, else NIL.
Literals never go to the resolver: Windows' gethostbyname() knows no IPv6. A
string that can only be a literal (it has a colon, or only digits and dots)
and does not parse as one signals IO-SOCKET-ERROR (io-protocol#48)."
  (cond ((stringp host)
         (when (or (find #\: host)
                   (every (lambda (c) (or (digit-char-p c) (char= c #\.))) host))
           (handler-case (%ip-octets (ip-protocol:parse-ip host))
             (ip-protocol:ip-error (e)
               (error 'io-socket-error
                      :cause e
                      :message (format nil "bad address literal ~s: ~a"
                                       host (ip-protocol:ip-error-message e)))))))
        ;; An octet vector; a string is a vector too, so this comes after
        ;; STRINGP (io-protocol#46).
        ((and (vectorp host) (member (length host) '(4 16))
              (every (lambda (b) (typep b '(unsigned-byte 8))) host))
         host)))

(defun %resolve (host)
  "HOST's addresses (octet vectors). A literal is not looked up. A failed
lookup signals IO-SOCKET-ERROR with the usocket condition as cause."
  (let ((literal (%address-literal host)))
    (if literal
        (list literal)
        (handler-case
            (usocket:get-hosts-by-name (if (stringp host) host (princ-to-string host)))
          ((or usocket:ns-error usocket:socket-error) (e)
            (error 'io-socket-error
                   :cause e
                   :message (format nil "cannot resolve ~a: ~a" host e)))))))

(defun %address-text (address)
  "ADDRESS (an octet vector, a string or NIL) as text for messages: 127.0.0.1, ::1."
  (if (and (vectorp address) (not (stringp address)) (member (length address) '(4 16)))
      (usocket:host-to-hostname address)
      address))

#+ecl
(defun %ecl-connect-host (host port seconds nodelay)
  "ECL: connect to the first IPv4 address of HOST. → a usocket, NIL on timeout.
Only IPv6 addresses: IO-UNIMPLEMENTED (io-protocol#41)."
  (let* ((addresses (%resolve host))
         (address (find 4 addresses :key #'length)))
    (unless address
      (if (find 16 addresses :key #'length)
          (error 'io-protocol:io-unimplemented :message "io-socket IPv6 connect on ECL")
          (error 'io-socket-error
                 :message (format nil "~a has no IPv4 address" (%address-text host)))))
    (%ecl-connect address port seconds nodelay)))

#+ccl
(defun %ccl-connect-host (host port seconds nodelay)
  "CCL: connect to each address of HOST in turn, the socket in that address's
family. → a usocket. (usocket 0.8.9 tries :INTERNET6, then :INTERNET: a
refused ::1 came back as a name lookup failure with no code, io-protocol#42.)"
  (let ((last nil))
    (dolist (address (%resolve host) (error last))
      (handler-case
          (let* ((family (if (= 16 (length address)) :internet6 :internet))
                 (sock (usocket:with-mapped-conditions (nil host)
                         (ccl:make-socket
                          :type :stream
                          :address-family family
                          :remote-address (ccl:resolve-address
                                           :host (usocket:host-to-hostname address)
                                           :port port :socket-type :stream
                                           :address-family family)
                          :format :bivalent
                          :nodelay nodelay
                          :connect-timeout seconds))))
            (return (usocket:make-stream-socket :socket sock :stream sock)))
        ((or usocket:socket-error usocket:ns-error) (e)
          (setf last e))))))

#+sbcl
(defun %start-connect (address port nodelay)
  "Start a non-blocking connect to ADDRESS. → (values socket connectedp), or
(values nil condition-or-code) when it failed at once."
  (let ((sock (make-instance (if (= 16 (length address))
                                 'sb-bsd-sockets:inet6-socket
                                 'sb-bsd-sockets:inet-socket)
                             :type :stream :protocol :tcp))
        (ok nil))
    (unwind-protect
         (progn
           (when nodelay
             (setf (sb-bsd-sockets:sockopt-tcp-nodelay sock) t))
           (setf (sb-bsd-sockets:non-blocking-mode sock) t)
           (multiple-value-prog1
               #+win32
             (let ((state (%ws-start-connect sock address port)))
               (case state
                 (:connected (values sock t))
                 (:in-progress (values sock nil))
                 (t (values nil state))))
             #-win32
             (handler-case
                 (progn
                   (sb-bsd-sockets:socket-connect sock address port)
                   (values sock t))
               (sb-bsd-sockets:socket-error (e)
                 (if (%connect-in-progress-p e)
                     (values sock nil)
                     (values nil e))))
             (setf ok t)))
      (unless ok
        (sb-bsd-sockets:socket-close sock)))))

#+sbcl
(defun %finish-connect (sock connect-timeout end)
  "Wait until SOCK's connect completes, by END (absolute) and *IO-DEADLINE*.
→ SOCK, or NIL with the SO_ERROR code when it failed."
  (let ((fd (sb-bsd-sockets:socket-file-descriptor sock)))
    (loop
      (with-time-left (left end nil 'io-connect-timeout connect-timeout)
        (when (%sys-wait fd :connect left)
          (let ((code (sb-bsd-sockets:sockopt-error sock)))
            (return (if (zerop code) (values sock nil) (values nil code)))))))))

#+sbcl
(defun %connect-sbcl (host port connect-timeout nodelay)
  (let ((end (%idle-end connect-timeout))
        (last nil))
    (dolist (address (%resolve host))
      (multiple-value-bind (sock state) (%start-connect address port nodelay)
        (if (null sock)
            (progn
              (setf last state)
              (stack-log:debug "io-socket connect failed" :address (%address-text address)
                                                          :port port :error (princ-to-string state)))
            (let ((done nil))
              (unwind-protect
                   (multiple-value-bind (ready code)
                       (if state (values sock nil) (%finish-connect sock connect-timeout end))
                     (if ready
                         (progn (setf done t)
                                (return-from %connect-sbcl sock))
                         (progn
                           (setf last code)
                           (stack-log:debug "io-socket connect failed" :address (%address-text address)
                                                                       :port port :error (and code (%errno-text code))))))
                (unless done
                  (sb-bsd-sockets:socket-close sock)))))))
    (error 'io-socket-error
           :code (if (integerp last) last (and last (%socket-errno last)))
           :message (format nil "connect to ~a:~a failed~@[: ~a~]" (%address-text host) port
                            (if (integerp last) (%errno-text last) last)))))

#-(or sbcl ecl ccl)
(defun %generic-connect-host (host port seconds nodelay)
  "Elsewhere (ABCL): connect to each address of HOST in turn (%RESOLVE), by its
literal text, so usocket never looks a name up itself and a bad literal or an
unknown name is IO-SOCKET-ERROR (io-protocol#46, #48). → a usocket, NIL on
timeout."
  (let ((last nil))
    (dolist (address (%resolve host)
                     (if last
                         (error last)
                         (error 'io-socket-error
                                :message (format nil "~a has no address" host))))
      (block try
        ;; HANDLER-BIND: a usocket TIMEOUT-ERROR (a SOCKET-ERROR too) goes on to
        ;; the caller as it is; any other socket error moves to the next address
        (handler-bind ((usocket:socket-error
                         (lambda (e)
                           (unless (typep e 'usocket:timeout-error)
                             (setf last e)
                             (return-from try nil)))))
          (return (usocket:socket-connect (usocket:host-to-hostname address) port
                                          :element-type '(unsigned-byte 8)
                                          :timeout seconds
                                          :nodelay nodelay)))))))

(defun socket-connect (host port &key connect-timeout read-timeout write-timeout
                                   (nodelay t))
  "Connect to HOST:PORT over TCP. → a DEADLINE-STREAM. CONNECT-TIMEOUT bounds the
connect (IO-CONNECT-TIMEOUT); READ-TIMEOUT and WRITE-TIMEOUT are idle windows
for later I/O. All three are seconds or NIL (no bound), and *IO-DEADLINE*
bounds every wait. NODELAY disables Nagle's algorithm."
  (check-type connect-timeout (or null (real 0)))
  (%check-io-cancel)
  (let ((start (%now))
        (stream
          #+sbcl
          (let* ((sock (%connect-sbcl host port connect-timeout nodelay))
                 (usock (%stream-usocket sock)))
            (wrap-socket usock :read-timeout read-timeout :write-timeout write-timeout))
          #-sbcl
          (let ((end (%idle-end connect-timeout)))
            (loop
              (with-time-left (left end nil 'io-connect-timeout connect-timeout)
                (handler-case
                    (let* ((left (%seconds-left end)) ; all of it: one blocking connect, no slice
                           (us #+ecl (%ecl-connect-host host port left nodelay)
                               #+ccl (%ccl-connect-host host port left nodelay)
                               #-(or ecl ccl) (%generic-connect-host host port left nodelay)))
                      (if us
                          (return (wrap-socket us :read-timeout read-timeout
                                                  :write-timeout write-timeout))
                          (setf end (%timed-out nil 'io-connect-timeout connect-timeout end))))
                  (usocket:timeout-error ()
                    (setf end (%timed-out nil 'io-connect-timeout connect-timeout end)))
                  ((or usocket:socket-error usocket:ns-error) (e)
                    (stack-log:debug "io-socket connect failed" :address (%address-text host)
                                                                :port port :error (princ-to-string e))
                    (error 'io-socket-error
                           :code (and (typep e 'usocket:connection-refused-error) +econnrefused+)
                           :cause e
                           :message (format nil "connect to ~a:~a failed: ~a"
                                            (%address-text host) port e)))))))))
    (stack-log:debug "io-socket connected" :peer (%log-peer stream)
                                           :seconds (%ticks->seconds (- (%now) start)))
    stream))
