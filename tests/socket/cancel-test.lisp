(in-package #:io-socket/tests)

;;; WITH-IO-CANCEL (io-protocol#28): an event-protocol cancel token ends a
;;; blocked call. Canceled here from a plain thread, as a loop's thread would.

(define-condition stop-now (error) ())

(defun call-canceled-after (seconds function)
  "Call FUNCTION with a token that another thread cancels after SECONDS, with a
STOP-NOW. → (values result-or-condition elapsed reason)."
  (let* ((token (event-protocol:make-cancel-token))
         (reason (make-condition 'stop-now))
         (thread (bt:make-thread (lambda ()
                                   (sleep seconds)
                                   (event-protocol:request-cancel token reason))
                                 :name "io-socket test cancel")))
    (unwind-protect
         (multiple-value-bind (result elapsed) (timed (with-io-deadline (5) (funcall function token)))
           (values result elapsed reason))
      (bt:join-thread thread))))

(defmacro ok-canceled (function &optional (what "the call"))
  "FUNCTION, of a token, ends with the token's reason soon after the cancel."
  `(multiple-value-bind (result elapsed reason) (call-canceled-after 0.3 ,function)
     (ok (eq reason result) (format nil "~A signals the token's reason: ~S" ,what result))
     (ok (< 0.25 elapsed (+ 0.5 *slack*)) (format nil "after ~,2F s" elapsed))))

(deftest cancel-a-blocked-read
  (with-peer (port)
      (lambda (conn release)
        (let ((s (usocket:socket-stream conn)))
          (write-byte 1 s)
          (force-output s)
          ;; the rest comes once the client asks
          (when (read-byte s nil nil)
            (write-byte 2 s)
            (force-output s))
          (hold release)))
    (with-stream (s port)
      (ok (eql 1 (read-byte s)))
      (ok-canceled (lambda (token) (with-io-cancel (token) (read-byte s))) "read-byte")
      ;; the stream is as before the call: usable, nothing lost
      (ok (open-stream-p s))
      (write-byte 9 s)
      (force-output s)
      (ok (eql 2 (read-byte s)) "the stream still reads and writes"))))

(deftest cancel-leaves-timeouts-alone
  (with-peer (port) #'silent-peer
    (with-stream (s port :read-timeout 0.4)
      (let ((token (event-protocol:make-cancel-token)))
        (multiple-value-bind (r elapsed) (timed (with-io-cancel (token) (read-byte s)))
          (ok (typep r 'io-read-timeout))
          (ok (<= 0.39 elapsed (+ 0.4 *slack*)) (format nil "idle window: ~,2F s" elapsed)))
        (multiple-value-bind (r elapsed)
            (timed (with-io-cancel (token)
                     (with-io-deadline (0.25) (read-byte s))))
          (ok (typep r 'io-timeout))
          (ok (<= 0.24 elapsed (+ 0.25 *slack*)) (format nil "deadline: ~,2F s" elapsed)))
        (let ((extended 0))
          (multiple-value-bind (r elapsed)
              (timed (handler-bind ((io-read-timeout
                                      (lambda (c)
                                        (when (= 1 (incf extended)) (extend-deadline 0.3 c)))))
                       (with-io-cancel (token) (read-byte s))))
            (ok (typep r 'io-read-timeout))
            (ok (<= 0.69 elapsed (+ 0.7 *slack*)) (format nil "extended once: ~,2F s" elapsed))))))))

(deftest cancel-a-blocked-write
  (with-peer (port) #'deaf-peer
    (with-stream (s port)
      ;; more than both kernels' buffers take, 4 MB at a time
      (let ((data (octets 4000000)))
        (ok-canceled (lambda (token)
                       (with-io-cancel (token) (loop (write-sequence data s))))
                     "write-sequence")))))

(deftest cancel-a-blocked-accept
  (with-listener (l "127.0.0.1" 0)
    (ok-canceled (lambda (token) (with-io-cancel (token) (socket-accept l))) "socket-accept")
    (ok (open-listener-p l) "the listener stays open")
    (with-stream (client (socket-listener-port l))
      (let ((s (socket-accept l :timeout 5)))
        (ok (typep s 'deadline-stream) "and accepts")
        (close s :abort t)))))

(deftest cancel-wait-readable
  (with-peer (port) #'silent-peer
    (with-stream (s port)
      (ok-canceled (lambda (token) (with-io-cancel (token) (wait-readable s))) "wait-readable")
      (ok (null (with-io-cancel ((event-protocol:make-cancel-token))
                  (wait-readable s :timeout 0.3)))
          "NIL when the time ran out, as without a token"))))

(deftest cancel-a-blocked-udp-receive
  (with-udp-socket (u :host "127.0.0.1")
    (ok-canceled (lambda (token) (with-io-cancel (token) (udp-receive u (octets 10))))
                 "udp-receive")
    (ok (udp-socket-open-p u))))

;;; A connect that stays in progress: a listener with a full backlog drops the
;;; SYN on Linux and macOS. CCL and ABCL connect inside usocket, where nothing
;;; sees the token until the connect ends.
#+(and sbcl (not win32))
(deftest cancel-a-blocked-connect
  (flet ((canceled (host port)
           (call-canceled-after 0.3 (lambda (token)
                                      (with-io-cancel (token) (socket-connect host port))))))
    (let ((l (listener :backlog 1))
          (held '())
          result elapsed reason)
      (unwind-protect
           (progn
             ;; until the backlog is full and a connect waits
             (loop repeat 10
                   do (multiple-value-setq (result elapsed reason)
                                           (canceled "127.0.0.1" (listener-port l)))
                   while (typep result 'deadline-stream)
                   do (push result held))
             ;; macOS resets some connects to a full backlog: a blackholed address then
             (unless (eq reason result)
               (multiple-value-setq (result elapsed reason) (canceled "10.255.255.1" 9)))
             (if (typep result 'io-socket-error)
                 (skip (format nil "no connect stays in progress here: ~A" result))
                 (progn
                   (ok (eq reason result) (format nil "socket-connect: ~S" result))
                   (ok (< 0.25 elapsed (+ 0.5 *slack*)) (format nil "after ~,2F s" elapsed)))))
        (dolist (s held) (close s :abort t))
        (usocket:socket-close l)))))

(deftest canceled-token-stops-every-call-at-once
  (with-peer (port) (echo-peer)
    (with-stream (s port)
      (let ((token (event-protocol:make-cancel-token)))
        (write-byte 7 s)
        (event-protocol:request-cancel token)
        (flet ((canceled-p (thunk)
                 (typep (nth-value 0 (timed (call-with-io-cancel token thunk)))
                        'event-protocol:event-canceled)))
          (ok (canceled-p (lambda () (force-output s))) "a flush")
          (ok (canceled-p (lambda () (read-byte s))) "a read")
          (ok (canceled-p (lambda () (socket-connect "127.0.0.1" port))) "a connect")
          (with-listener (l "127.0.0.1" 0)
            (ok (canceled-p (lambda () (socket-accept l))) "an accept")))
        (force-output s)
        (ok (eql 7 (read-byte s)) "the buffered octet was kept and goes out later")))))

(deftest cancel-tokens-nest
  (with-peer (port) #'silent-peer
    (with-stream (s port)
      (ok-canceled (lambda (outer)
                     (with-io-cancel (outer)
                       (with-io-cancel ((event-protocol:make-cancel-token))
                         (read-byte s))))
                   "an outer token")
      (ok-canceled (lambda (inner)
                     (with-io-cancel ((event-protocol:make-cancel-token))
                       (with-io-cancel (inner)
                         (with-io-cancel (nil) (read-byte s)))))
                   "an inner token; NIL adds none")))
  (ok (signals (with-io-cancel (42) t) 'type-error)))

(deftest cancel-named-pipes
  (windows-only
    (let ((name (pipe-temp-name)))
      (with-listener* (l (pipe-listen name))
        (ok-canceled (lambda (token) (with-io-cancel (token) (socket-accept l))) "a pipe accept")
        (let* ((c (pipe-connect name))
               (s (socket-accept l :timeout 5)))
          (unwind-protect
               (progn
                 (ok-canceled (lambda (token) (with-io-cancel (token) (read-byte c)))
                              "a pipe read")
                 (write-byte 3 s)
                 (force-output s)
                 (ok (eql 3 (read-byte c)) "the pipe still reads"))
            (close c :abort t)
            (when s (close s :abort t))))))))

(deftest cancel-tls
  (with-listener (l "127.0.0.1" 0)
    (let* ((port (socket-listener-port l))
           (done (list nil))
           (server (bt:make-thread
                    (lambda ()
                      ;; first a peer that never answers the handshake, then a TLS one
                      (let ((silent (socket-accept l :timeout 10)))
                        (unwind-protect
                             (let ((tls (tls-accept l :certificate (cert-path "server.crt")
                                                      :key (cert-path "server.key")
                                                      :timeout 10)))
                               (unwind-protect
                                    (progn (read-byte tls nil nil)
                                      (write-byte 5 tls)
                                      (force-output tls)
                                      (hold done))
                                 (close tls :abort t)))
                          (close silent :abort t))))
                    :name "io-socket test tls server")))
      (unwind-protect
           (progn
             (ok-canceled (lambda (token)
                            (with-io-cancel (token)
                              (tls-connect "127.0.0.1" port :verify nil)))
                          "a handshake")
             ;; connected under a token that is not canceled: the whole handshake
             (let ((tls (with-io-cancel ((event-protocol:make-cancel-token))
                          (tls-connect "127.0.0.1" port :verify nil))))
               (unwind-protect
                    (progn
                      (ok-canceled (lambda (token) (with-io-cancel (token) (read-byte tls)))
                                   "a TLS read")
                      (write-byte 1 tls)
                      (force-output tls)
                      (ok (eql 5 (read-byte tls)) "the TLS stream still works"))
                 (close tls :abort t))))
        (setf (car done) t)
        (bt:join-thread server)))))
