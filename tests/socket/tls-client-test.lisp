(in-package #:io-socket/tests)

;;; io-protocol#78: the client counterpart of TLS-ACCEPT. WRAP-TLS-CLIENT makes
;;; the client handshake on a DEADLINE-STREAM and picks the transport as
;;; TLS-ACCEPT does (descriptor where RAW has one, else cl+ssl's Lisp BIO inside
;;; WITH-TLS-IO); TLS-CONNECT is SOCKET-CONNECT plus WRAP-TLS-CLIENT. Both
;;; bound the handshake by :HANDSHAKE-TIMEOUT and return a TLS-STREAM. No #+sbcl
;;; guard: the call must work on every Lisp that loads io-socket/tls.

(defun tls-test-server (l &key (reply 6))
  "Accept one TLS connection on L (test certificate), read 3 octets, answer
three REPLY octets. → a SPAWN task whose result is the octets read, as a list."
  (spawn "tls-client-test server"
         (lambda ()
           (let ((s (tls-accept l :certificate (cert-path "server.crt")
                                  :key (cert-path "server.key")
                                  :timeout 5 :handshake-timeout 5
                                  :read-timeout 5 :write-timeout 5)))
             (unwind-protect
                  (let ((buf (octets 3)))
                    (read-sequence buf s)
                    (write-sequence (octets 3 reply) s)
                    (force-output s)
                    (coerce buf 'list))
               (close s))))))

(defun tls-client-exchange (tls)
  "Write three 5s on TLS, read three octets back. → them as a list."
  (write-sequence (octets 3 5) tls)
  (force-output tls)
  (let ((buf (octets 3)))
    (read-sequence buf tls)
    (coerce buf 'list)))

(deftest wrap-tls-server-round-trip
  ;; #104: the handshake on a stream SOCKET-ACCEPT gave. A read timeout leaves
  ;; the connection usable: the server can still answer.
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((server
               (spawn "wrap-tls-server"
                      (lambda ()
                        (let* ((raw (socket-accept l :timeout 5 :read-timeout 0.5
                                                     :write-timeout 5))
                               (s (wrap-tls-server
                                   raw :certificate (cert-path "server.crt")
                                   :key (cert-path "server.key")
                                   :handshake-timeout 5))
                               (buf (octets 3)))
                          (unwind-protect
                               (progn
                                 (read-sequence buf s)
                                 (let ((late (handler-case (read-byte s)
                                               (io-read-timeout () :timeout))))
                                   (write-sequence (octets 3 6) s)
                                   (force-output s)
                                   (list (eq raw (tls-stream-raw s)) late
                                         (coerce buf 'list))))
                            (close s))))))
             (tls (tls-connect "127.0.0.1" (socket-listener-port l)
                               :connect-timeout 5 :read-timeout 5 :write-timeout 5
                               :hostname "localhost" :verify nil :strict-eof t)))
        (unwind-protect
             (progn
               (ok (equal '(6 6 6) (tls-client-exchange tls)) "answered after the timeout")
               (ok (null (read-byte tls nil)) "a clean end (close_notify)"))
          (close tls))
        (ok (equal '(t :timeout (5 5 5)) (join-within server 5)))))))

(defun not-tls-peer (conn release)
  "Answers a ClientHello with plain HTTP, then closes."
  (declare (ignore release))
  (let ((s (usocket:socket-stream conn)))
    (write-sequence (map '(vector (unsigned-byte 8)) #'char-code
                         (format nil "HTTP/1.0 400 Bad Request~c~c~c~c"
                                 #\Return #\Newline #\Return #\Newline))
                    s)
    (force-output s)))

(deftest wrap-tls-client-round-trip
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((server (tls-test-server l))
             (raw (socket-connect "127.0.0.1" (socket-listener-port l)
                                  :connect-timeout 5 :read-timeout 5 :write-timeout 5))
             (tls (wrap-tls-client raw :hostname "localhost" :verify nil
                                       :handshake-timeout 5)))
        (unwind-protect
             (progn
               (ok (typep tls 'tls-stream))
               (ok (eq raw (tls-stream-raw tls)) "the TLS-STREAM owns RAW")
               (ok (equal '(6 6 6) (tls-client-exchange tls))))
          (close tls))
        (ok (equal '(5 5 5) (join-within server 5)) "server read the client's octets")))))

(deftest tls-connect-round-trip
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((server (tls-test-server l :reply 7))
             (tls (tls-connect "127.0.0.1" (socket-listener-port l)
                               :hostname "localhost" :verify nil
                               :connect-timeout 5 :read-timeout 5 :write-timeout 5
                               :handshake-timeout 5)))
        (unwind-protect
             (progn
               (ok (typep tls 'tls-stream))
               (ok (typep (tls-stream-raw tls) 'deadline-stream))
               (ok (eql 5 (deadline-stream-read-timeout (tls-stream-raw tls)))
                   "READ-TIMEOUT reaches the raw stream")
               (ok (equal '(7 7 7) (tls-client-exchange tls))))
          (close tls))
        (ok (equal '(5 5 5) (join-within server 5)))))))

(deftest wrap-tls-client-handshake-is-bounded
  ;; a server that accepts and never answers the ClientHello
  (with-tls-ready
    (with-peer (port) #'deaf-peer
      (let ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                  :read-timeout 0.5 :write-timeout 0.5)))
        (multiple-value-bind (r secs)
            (timed (wrap-tls-client raw :hostname "localhost" :verify nil
                                        :handshake-timeout 0.5))
          (ok (typep r 'io-timeout) (format nil "~a" r))
          (ok (<= 0.4 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))
          (ng (open-stream-p raw) "a failed handshake closes RAW"))))))

(deftest tls-connect-handshake-is-bounded
  (with-tls-ready
    (with-peer (port) #'deaf-peer
      (multiple-value-bind (r secs)
          (timed (tls-connect "127.0.0.1" port :hostname "localhost" :verify nil
                                               :connect-timeout 5 :read-timeout 0.5
                                               :write-timeout 0.5 :handshake-timeout 0.5))
        (ok (typep r 'io-timeout) (format nil "~a" r))
        (ok (<= 0.4 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))))))

(deftest wrap-tls-client-against-a-non-tls-server
  (with-tls-ready
    (with-peer (port) #'not-tls-peer
      (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                   :read-timeout 5 :write-timeout 5))
             (r (handler-case (wrap-tls-client raw :hostname "localhost" :verify nil
                                                   :handshake-timeout 5)
                  (error (e) e))))
        (ok (typep r 'tls-handshake-error) (format nil "~a" r))
        (ok (typep r 'io-socket-error))
        (ok (typep r 'io-protocol:io-error))
        (ok (io-socket-error-cause r) "the cl+ssl condition is the cause")
        (ng (open-stream-p raw) "a failed handshake closes RAW")))))

(deftest wrap-tls-client-verify-required-refuses-an-untrusted-certificate
  ;; the test certificate is self-signed and in no trust store
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((server (spawn "tls-client-test refused server"
                            (lambda ()
                              (handler-case
                                  (let ((s (tls-accept l :certificate (cert-path "server.crt")
                                                         :key (cert-path "server.key")
                                                         :timeout 5 :handshake-timeout 5)))
                                    (close s :abort t)
                                    :accepted)
                                (error () :refused)))))
             (raw (socket-connect "127.0.0.1" (socket-listener-port l)
                                  :connect-timeout 5 :read-timeout 5 :write-timeout 5))
             (r (handler-case (wrap-tls-client raw :hostname "localhost" :verify :required
                                                   :handshake-timeout 5)
                  (error (e) e))))
        (ok (typep r 'tls-handshake-error) (format nil "~a" r))
        (ng (open-stream-p raw))
        (join-within server 5)))))

(deftest wrap-tls-client-checks-its-arguments
  (ok (signals (wrap-tls-client 42 :verify nil) 'type-error) "RAW must be a deadline-stream")
  (with-peer (port) #'silent-peer
    (with-stream (raw port)
      (ok (signals (wrap-tls-client raw :verify nil :handshake-timeout -1) 'type-error)
          "HANDSHAKE-TIMEOUT must be NIL or (real 0)")
      (ok (open-stream-p raw) "an argument error leaves RAW open"))))

(deftest wrap-tls-server-handshake-is-bounded
  ;; a client that connects and never sends a ClientHello
  (ok (signals (wrap-tls-server 42) 'type-error) "RAW must be a deadline-stream")
  (with-tls-ready
    (with-peer (port) #'silent-peer
      (let ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                  :read-timeout 0.5 :write-timeout 0.5)))
        (multiple-value-bind (r secs)
            (timed (wrap-tls-server raw :certificate (cert-path "server.crt")
                                        :key (cert-path "server.key")
                                        :handshake-timeout 0.5))
          (ok (typep r 'io-timeout) (format nil "~a" r))
          (ok (<= 0.4 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))
          (ng (open-stream-p raw) "a failed handshake closes RAW"))))))
