(in-package #:io-socket/tests)

;;; io-protocol#27: a TLS peer that closes without close_notify (ragged EOF),
;;; and a failed TLS-ACCEPT handshake, reach the caller as io-protocol
;;; conditions with the SSL condition as the cause.

(defmacro with-tls-ready (&body body)
  `(let ((ready (tls-ready-p)))
     (if (eq ready t)
         (progn ,@body)
         (skip ready))))

(defun shutdown-output (raw)
  "Half close RAW (SHUT_WR). On ABCL a connected deadline-stream holds a
SocketChannel, which usocket's SOCKET-SHUTDOWN does not take."
  (let ((us (deadline-stream-socket raw)))
    #+abcl
    (let ((impl (usocket:socket us)))
      (if (java:jinstance-of-p impl "java.nio.channels.SocketChannel")
          (java:jcall "shutdownOutput" impl)
          (usocket:socket-shutdown us :output)))
    #-abcl
    (usocket:socket-shutdown us :output)))

(defun tls-client-sends (port octets release &key (clean nil))
  "In a thread: connect to PORT over TLS, send OCTETS, then end the
connection: with close_notify when CLEAN, else a TCP FIN with no close_notify
(a ragged EOF, as Python's ssl socket close()). The FIN is a half close
(SHUT_WR): a full close with unread session tickets would reset the
connection, on Windows before the server reads the data. The socket is freed
once RELEASE (a semaphore) is signalled."
  (spawn "tls client"
         (lambda ()
           (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                        :read-timeout 5 :write-timeout 5))
                  (tls (wrap-tls (with-io-deadline (5) (test-tls-client-stream raw)) raw)))
             (write-sequence octets tls)
             (force-output tls)
             (if clean
                 ;; close_notify alone; CLOSE would also free the socket
                 (tls-close-notify tls)
                 (shutdown-output raw))
             (bt2:wait-on-semaphore release :timeout 10)
             (close tls :abort t)
             t))))

(defun accept-test-tls (listener &rest keys)
  (apply #'tls-accept listener :certificate (cert-path "server.crt")
                               :key (cert-path "server.key")
                               :timeout 5 :handshake-timeout 5
                               :read-timeout 5 :write-timeout 5
                               keys))

(defun read-all (s)
  (loop for b = (read-byte s nil :eof)
        until (eq b :eof)
        collect b))

(deftest tls-ragged-eof-reads-end-of-file
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((release (bt2:make-semaphore))
             (client (tls-client-sends (socket-listener-port l) (octets 3 7) release))
            (s (accept-test-tls l)))
        (unwind-protect
             (progn
               (ok (equal '(7 7 7) (handler-case (read-all s) (error (e) e)))
                   "octets, then end of file")
               (ok (tls-stream-ragged-eof-p s) "the end was ragged")
               (ok (eq :eof (read-byte s nil :eof)) "end of file again")
               (ok (zerop (read-sequence (octets 4) s))))
          (close s)
          (bt2:signal-semaphore release))
        (ok (eq t (join-within client 5)))))))

(deftest tls-ragged-eof-strict-signals
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((release (bt2:make-semaphore))
             (client (tls-client-sends (socket-listener-port l) (octets 2 7) release))
            (s (accept-test-tls l :strict-eof t)))
        (unwind-protect
             (progn
               (ok (= 7 (read-byte s)))
               (ok (= 7 (read-byte s)))
               (let ((c (handler-case (read-byte s nil :eof) (error (e) e))))
                 (ok (typep c 'tls-ragged-eof-error) (format nil "~a" c))
                 (ok (typep c 'io-socket-error))
                 (ok (typep c 'io-protocol:io-error))
                 (ok (eq s (stream-error-stream c)))
                 (ok (typep (io-socket-error-cause c) 'cl-stack-ssl:ssl-io-error)))
               ;; the failure is kept: the next read signals again
               (ok (signals (read-byte s nil :eof) 'tls-ragged-eof-error))
               (ok (eq :eof (handler-bind ((tls-ragged-eof-error #'continue))
                              (read-byte s nil :eof)))
                   "CONTINUE: end of file")
               (ok (eq :eof (read-byte s nil :eof)) "accepted: end of file from now on"))
          (close s)
          (bt2:signal-semaphore release))
        (ok (eq t (join-within client 5)))))))

(deftest tls-clean-close-is-not-ragged
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((release (bt2:make-semaphore))
             (client (tls-client-sends (socket-listener-port l) (octets 2 9) release :clean t))
            (s (accept-test-tls l :strict-eof t)))
        (unwind-protect
             (progn
               (ok (equal '(9 9) (handler-case (read-all s) (error (e) e))))
               (ng (tls-stream-ragged-eof-p s)))
          (close s)
          (bt2:signal-semaphore release))
        (ok (eq t (join-within client 5)))))))

(deftest tls-close-notify-is-a-half-close
  ;; io-protocol#72: close_notify ends our output; the peer reads a clean end
  ;; of file and may still answer
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((port (socket-listener-port l))
             (client
               (spawn "tls client"
                      (lambda ()
                        (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                                     :read-timeout 5
                                                                     :write-timeout 5))
                               (tls (wrap-tls (with-io-deadline (5)
                                                (test-tls-client-stream raw))
                                              raw)))
                          (unwind-protect
                               (progn
                                 (write-sequence (octets 2 9) tls)
                                 (tls-close-notify tls)
                                 (tls-close-notify tls)
                                 (list (typep (nth-value 0 (timed (write-byte 1 tls)
                                                             (force-output tls)))
                                              'io-socket-error)
                                       (read-byte tls nil :eof)
                                       (read-byte tls nil :eof)))
                            (close tls :abort t))))))
             (s (accept-test-tls l :strict-eof t)))
        (unwind-protect
             (progn
               (ok (equal '(9 9) (handler-case (read-all s) (error (e) e)))
                   "the octets before close_notify, then end of file")
               (ng (tls-stream-ragged-eof-p s))
               (write-byte 5 s)
               (close s)
               (ok (equal '(t 5 :eof) (join-within client 5))
                   "after close_notify: a write is an io-socket-error, reads go on"))
          (close s :abort t))))))

(deftest tls-large-read-and-write-in-place
  ;; io-protocol#68: requests past one TLS record go straight to the caller's
  ;; vector, both ways
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((n 200000)
             (data (let ((v (octets n)))
                     (dotimes (i n v) (setf (aref v i) (mod i 251)))))
             (release (bt2:make-semaphore))
             (client (tls-client-sends (socket-listener-port l) data release :clean t))
             (s (accept-test-tls l))
             (got (octets n)))
        (unwind-protect
             (progn
               (ok (= n (read-sequence got s)))
               (ok (equalp data got))
               (ok (eq :eof (read-byte s nil :eof))))
          (close s)
          (bt2:signal-semaphore release))
        (ok (eq t (join-within client 5)))))))

(deftest tls-write-after-close-is-a-socket-error
  ;; io-protocol#49 (9)
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((release (bt2:make-semaphore))
             (client (tls-client-sends (socket-listener-port l) (octets 2 9) release :clean t))
             (s (accept-test-tls l)))
        (unwind-protect
             (progn
               (progn
                 ;; the client's data and close_notify first: a close before them races
                 ;; its writes (a reset on a slow client, ABCL Linux)
                 (ok (equal '(9 9) (read-all s)))
                 (close s))
               (let ((r (timed (write-byte 1 s))))
                 (ok (typep r 'io-socket-error) (format nil "~a" r)))
               (let ((r (timed (write-sequence (octets 10) s))))
                 (ok (typep r 'io-socket-error) (format nil "~a" r))))
          (bt2:signal-semaphore release))
        (ok (eq t (join-within client 5)))))))

(deftest tls-accept-failed-handshake-is-an-io-socket-error
  ;; a client that speaks plain HTTP to a TLS port
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (with-stream* (c "127.0.0.1" (socket-listener-port l) :write-timeout 5)
        (write-sequence (map '(vector (unsigned-byte 8)) #'char-code
                             (format nil "GET / HTTP/1.0~c~c~c~c"
                                     #\Return #\Newline #\Return #\Newline))
                        c)
        (force-output c)
        (let ((r (handler-case (accept-test-tls l) (error (e) e))))
          (ok (typep r 'tls-handshake-error) (format nil "~a" r))
          (ok (typep r 'io-socket-error))
          (ok (typep r 'io-protocol:io-error))
          (ok (typep (io-socket-error-cause r) 'error))
          (ng (typep (io-socket-error-cause r) 'io-protocol:io-error))))
      (ok (open-listener-p l) "the listener stays open"))))

(deftest tls-reset-is-an-io-socket-error
  ;; a peer that resets the connection (CLOSE :ABORT T, SO_LINGER 0): an SSL
  ;; failure other than end of file is a TLS-IO-ERROR, both an IO-SOCKET-ERROR
  ;; and (as in 0.6.0) a CL-STACK-SSL:SSL-IO-ERROR
  (with-tls-ready
    (with-test-listener (l "127.0.0.1")
      (let* ((port (socket-listener-port l))
             (client (spawn "tls client"
                            (lambda ()
                              (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                                           :read-timeout 5
                                                                           :write-timeout 5))
                                     (tls (wrap-tls (with-io-deadline (5) (test-tls-client-stream raw)) raw)))
                                (sleep 0.2)   ; let the session tickets arrive unread
                                (close tls :abort t)
                                t))))
             (s (accept-test-tls l)))
        (unwind-protect
             (let ((r (handler-case (read-all s) (error (e) e))))
               (if (listp r)
                   (skip "this OS reported the reset as end of file")
                   (progn
                     (ok (typep r 'tls-io-error) (format nil "~a" r))
                     (ok (typep r 'io-socket-error))
                     (ok (typep r 'cl-stack-ssl:ssl-io-error))
                     (ng (typep r 'tls-ragged-eof-error))
                     (ok (typep (io-socket-error-cause r) 'cl-stack-ssl:ssl-io-error)))))
          (close s))
        (ok (eq t (join-within client 5)))))))
