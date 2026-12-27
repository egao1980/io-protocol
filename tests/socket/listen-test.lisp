(in-package #:io-socket/tests)

;;; io-protocol#19: SOCKET-LISTEN / SOCKET-ACCEPT → deadline-stream, close from
;;; another thread wakes a waiting accept, TLS accept. Loopback only; every
;;; thread join has a deadline (JOIN-WITHIN).

(defun join-within (task seconds)
  "TASK from SPAWN: → its result, or :STILL-RUNNING after SECONDS."
  (if (finished-p task seconds) (second task) :still-running))

(defun ipv6-loopback-p ()
  "True when this host can listen on ::1."
  (handler-case (progn (close-listener (socket-listen "::1" 0)) t)
    (error () nil)))

(defmacro with-test-listener ((var host &rest keys) &body body)
  `(let ((,var (socket-listen ,host 0 ,@keys)))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))

(defmacro with-stream* ((var host port &rest keys) &body body)
  `(let ((,var (socket-connect ,host ,port :connect-timeout 5 ,@keys)))
     (unwind-protect (progn ,@body)
       (close ,var :abort t))))

(defun round-trip (host family)
  "Listen on HOST, connect, accept, one octet each way. FAMILY: the address
length, 4 or 16."
  (with-test-listener (l host)
    (let ((port (socket-listener-port l)))
      (ok (plusp port) (format nil "ephemeral port ~a" port))
      (ok (= family (length (socket-listener-host l)))
          (format nil "bound to ~a" (socket-listener-host l)))
      (let* ((client (spawn "listen-test client"
                            (lambda ()
                              (with-stream* (c host port :read-timeout 5)
                                (write-byte 7 c)
                                (force-output c)
                                (read-byte c)))))
             (s (handler-case (socket-accept l :timeout 5 :read-timeout 5 :write-timeout 5)
                  (io-timeout (e)
                    (fail (format nil "~a; client: ~a" e (join-within client 1)))
                    (return-from round-trip)))))
        (progn
          (ok (typep s 'deadline-stream))
          (unwind-protect
               (progn
                 (ok (eql 7 (read-byte s)))
                 (write-byte 9 s)
                 (force-output s)
                 (ok (eql 9 (join-within client 5)) "client got the reply"))
            (close s :abort t)))))))

(deftest listen-accept-round-trip-ipv4
  (round-trip "127.0.0.1" 4))

(deftest listen-accept-round-trip-ipv6
  (if (ipv6-loopback-p)
      (round-trip "::1" 16)
      (skip "no IPv6 loopback on this host")))

(deftest listen-binds-the-address-asked-for
  ;; #107: CCL took ::1 for localhost, ABCL :: for 0.0.0.0
  (loop for (host . address) in `(("127.0.0.1" . #(127 0 0 1))
                                  ("0.0.0.0" . #(0 0 0 0))
                                  ("localhost" . ,(first (usocket:get-hosts-by-name "localhost"))))
        do (with-test-listener (l host)
             (ok (equalp address (socket-listener-host l)) host))))

(deftest accept-times-out
  (with-test-listener (l "127.0.0.1")
    (multiple-value-bind (r secs) (timed (socket-accept l :timeout 0.5))
      (ok (typep r 'io-accept-timeout) (format nil "~a" r))
      (ok (typep r 'io-timeout))
      (ok (typep r 'io-protocol:io-error))
      (ok (eq :accept (io-timeout-operation r)))
      (ok (eql 0.5 (io-timeout-seconds r)))
      (ok (<= 0.45 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs)))))

(deftest accept-bounded-by-io-deadline
  (with-test-listener (l "127.0.0.1")
    (multiple-value-bind (r secs) (timed (with-io-deadline (0.4) (socket-accept l)))
      (ok (typep r 'io-accept-timeout) (format nil "~a" r))
      (ok (eql 0.4 (io-timeout-seconds r)))
      (ok (<= 0.35 secs (+ 0.4 *slack*)) (format nil "~,3f s" secs)))))

(deftest accept-extend-deadline-restart
  (with-test-listener (l "127.0.0.1")
    (let* ((port (socket-listener-port l))
           (client (spawn "late client"
                          (lambda ()
                            (sleep 0.6)
                            (with-stream* (c "127.0.0.1" port)
                              (write-byte 1 c)
                              (force-output c)
                              (sleep 0.5)
                              t))))
           (extended 0))
      (let ((s (handler-bind ((io-accept-timeout
                                (lambda (c)
                                  (incf extended)
                                  (extend-deadline 2 c))))
                 (socket-accept l :timeout 0.3))))
        (unwind-protect
             (progn
               (ok (typep s 'deadline-stream))
               (ok (= 1 extended))
               (ok (eql 1 (read-byte s))))
          (close s :abort t)))
      (ok (eq t (join-within client 5))))))

(defun query-io-from (text)
  "A *QUERY-IO* that reads TEXT and drops what is written."
  (make-two-way-stream (make-string-input-stream text) (make-broadcast-stream)))

(deftest extend-deadline-checks-seconds-before-the-restart
  ;; io-protocol#83: a bad SECONDS is a TYPE-ERROR in the handler, and the wait
  ;; it was meant to extend is not touched: the timeout goes on as if declined.
  (with-test-listener (l "127.0.0.1")
    (let* ((errors '())
           (r (handler-case
                  (handler-bind ((io-accept-timeout
                                   (lambda (c)
                                     (dolist (bad (list -1 :x "2"))
                                       (push (handler-case (progn (extend-deadline bad c) :extended)
                                               (type-error () :type-error))
                                             errors)))))
                    (socket-accept l :timeout 0.2))
                (io-accept-timeout (c) c))))
      (ok (equal '(:type-error :type-error :type-error) errors) (format nil "~s" errors))
      (ok (typep r 'io-accept-timeout) (format nil "~a" r)))))

(deftest extend-deadline-restart-checks-seconds
  ;; INVOKE-RESTART with a bad value: TYPE-ERROR from the restart itself.
  (with-test-listener (l "127.0.0.1")
    (let ((r (handler-case
                 (handler-bind ((io-accept-timeout
                                  (lambda (c)
                                    (invoke-restart (find-restart 'extend-deadline c) -1))))
                   (socket-accept l :timeout 0.2))
               (type-error () :type-error))))
      (ok (eq :type-error r) (format nil "~a" r)))))

(deftest extend-deadline-interactively-asks-until-seconds
  ;; io-protocol#83: the debugger prompt reads with *READ-EVAL* NIL and asks
  ;; again on a symbol, a negative number or #.: "foo -1 #.(error) 2" → 2.
  (with-test-listener (l "127.0.0.1")
    (let* ((port (socket-listener-port l))
           (client (spawn "late client"
                          (lambda ()
                            (sleep 0.5)
                            (with-stream* (c "127.0.0.1" port)
                              (write-byte 1 c)
                              (force-output c)
                              (sleep 0.5)
                              t))))
           (asked 0)
           (s (handler-bind ((io-accept-timeout
                               (lambda (c)
                                 (incf asked)
                                 (let ((*query-io* (query-io-from "foo -1 #.(error \"read-eval\") 2")))
                                   (invoke-restart-interactively
                                    (find-restart 'extend-deadline c))))))
                (socket-accept l :timeout 0.2))))
      (unwind-protect
           (progn
             (ok (typep s 'deadline-stream))
             (ok (= 1 asked) "one timeout, extended by 2 s")
             (ok (eql 1 (read-byte s))))
        (close s :abort t))
      (ok (eq t (join-within client 5))))))

(deftest close-listener-wakes-a-waiting-accept
  ;; Linux: close() of a listening descriptor does not wake a thread blocked in
  ;; accept()/poll(). CLOSE-LISTENER must, on every OS.
  (let* ((l (socket-listen "127.0.0.1" 0))
         (acceptor (spawn "blocked acceptor"
                          (lambda () (list :returned (socket-accept l))))))
    (sleep 0.3)
    (ok (eq :running (second acceptor)) "accept is waiting")
    (let ((start (now)))
      (multiple-value-bind (r secs) (timed (close-listener l))
        (ok (eq t r))
        (ok (< secs (+ 1 *slack*)) (format nil "close took ~,3f s" secs)))
      (let ((r (join-within acceptor 3))
            (woke (- (now) start)))
        (ok (equal '(:returned nil) r) (format nil "accept → ~s" r))
        ;; under the 0.5 s fallback slice: the wake did it
        (ok (< woke 0.45) (format nil "acceptor left after ~,3f s" woke))))
    (ok (null (socket-accept l :timeout 1)) "accept after close → NIL")
    (ok (eq t (close-listener l)) "close is idempotent")))

(deftest close-listener-wakes-several-acceptors
  (let* ((l (socket-listen "127.0.0.1" 0))
         (tasks (loop for i below 3
                      collect (spawn (format nil "acceptor ~d" i)
                                     (lambda () (list :returned (socket-accept l)))))))
    (sleep 0.3)
    (close-listener l)
    (dolist (task tasks)
      (ok (equal '(:returned nil) (join-within task 3))))))

(deftest waiter-count-is-atomic
  ;; io-protocol#88: CLOSE / CLOSE-LISTENER trust this count; plain INCF lost
  ;; updates outside SBCL. 8 threads × 5000 waits on one listener end at 0.
  (with-test-listener (l "127.0.0.1")
    (let* ((inside 0)
           (tasks (loop for i below 8
                        collect (spawn (format nil "waiter ~d" i)
                                       (lambda ()
                                         (dotimes (k 5000 t)
                                           (io-socket::%counting-wait (l)
                                             (when (io-socket::%waiting-p l)
                                               (incf inside)))))))))
      (dolist (task tasks)
        (ok (eq t (join-within task 30))))
      (ok (plusp inside) "counted while inside")
      (ok (eql 0 (atomic-protocol:atomic-integer-value (slot-value l 'io-socket::waiters))))
      (ng (io-socket::%waiting-p l)))))

(deftest close-listener-wakes-a-waiting-accept-ipv6
  (if (not (ipv6-loopback-p))
      (skip "no IPv6 loopback on this host")
      (let* ((l (socket-listen "::1" 0))
             (acceptor (spawn "blocked v6 acceptor"
                              (lambda () (list :returned (socket-accept l))))))
        (sleep 0.3)
        (close-listener l)
        (ok (equal '(:returned nil) (join-within acceptor 3))))))

(deftest listen-on-a-busy-port-is-a-socket-error
  (with-test-listener (l "127.0.0.1")
    (let ((r (handler-case (close-listener (socket-listen "127.0.0.1" (socket-listener-port l)
                                                          :reuse-address nil))
               (error (e) e))))
      (ok (typep r 'io-socket-error) (format nil "~a" r)))))

;;; io-protocol#101: on Windows a child process got a copy of every open
;;; socket, so a port stayed bound, and a peer saw no end of stream, for as
;;; long as the child lived.

(defun call-beside-a-child (function)
  "Call FUNCTION while a child process, started now, is alive."
  (let ((child (uiop:launch-program (if (uiop:os-windows-p)
                                        '("ping" "-n" "60" "127.0.0.1")
                                        '("sleep" "60")))))
    (unwind-protect (progn (funcall function)
                      (ok (uiop:process-alive-p child) "the child still runs"))
      (uiop:terminate-process child :urgent t)
      (uiop:wait-process child))))

(deftest child-process-does-not-keep-the-port
  (let* ((listener (socket-listen "127.0.0.1" 0))
         (port (socket-listener-port listener)))
    (call-beside-a-child
     (lambda ()
       (close-listener listener)
       (let ((again (handler-case (socket-listen "127.0.0.1" port)
                      (io-socket-error (e) e))))
         (ok (typep again 'socket-listener) (format nil "~a" again))
         (when (typep again 'socket-listener) (close-listener again)))))))

(deftest child-process-does-not-keep-a-connection-open
  (with-test-listener (l "127.0.0.1")
    (with-stream* (client "127.0.0.1" (socket-listener-port l) :read-timeout 3)
      (let ((server (socket-accept l :timeout 5)))
        (call-beside-a-child
         (lambda ()
           (close server)
           (ok (eq :eof (handler-case (read-byte client nil :eof)
                          (io-socket-error (e) e)))
               "the peer sees the close")))))))

(deftest with-listener-closes
  (let (saved)
    (with-listener (l "127.0.0.1" 0)
      (setf saved l)
      (ok (open-listener-p l)))
    (ng (open-listener-p saved))))

;;; --- TLS accept ------------------------------------------------------------

(deftest tls-accept-round-trip
  (let ((ready #+sbcl (tls-ready-p) #-sbcl "io-socket/tls is SBCL only"))
    (cond
      ((not (eq ready t)) (skip ready))
      #-sbcl
      (t (skip "io-socket/tls is SBCL only"))
      #+sbcl
      (t
       (with-test-listener (l "127.0.0.1")
         (let* ((port (socket-listener-port l))
                (client
                  (spawn "tls client"
                         (lambda ()
                           (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                                                        :read-timeout 5
                                                                        :write-timeout 5))
                                  (tls (wrap-tls
                                        (with-io-deadline (5)
                                          (cl+ssl:make-ssl-client-stream
                                           (deadline-stream-fd raw)
                                           :hostname "localhost" :verify nil))
                                        raw)))
                             (unwind-protect
                                  (progn
                                    (write-sequence (octets 3 5) tls)
                                    (force-output tls)
                                    (let ((buf (octets 3)))
                                      (read-sequence buf tls)
                                      (coerce buf 'list)))
                               (close tls :abort t)))))))
           (let ((s (tls-accept l :certificate (cert-path "server.crt")
                                  :key (cert-path "server.key")
                                  :timeout 5 :handshake-timeout 5
                                  :read-timeout 5 :write-timeout 5)))
             (ok (typep s 'tls-stream))
             (unwind-protect
                  (let ((buf (octets 3)))
                    (read-sequence buf s)
                    (ok (equalp #(5 5 5) buf))
                    (write-sequence (octets 3 6) s)
                    (force-output s))
               (close s)))
           (ok (equal '(6 6 6) (join-within client 5)))))))))

(deftest tls-accept-handshake-is-bounded
  ;; a client that connects and never says hello
  (let ((ready #+sbcl (tls-ready-p) #-sbcl "io-socket/tls is SBCL only"))
    (cond
      ((not (eq ready t)) (skip ready))
      #-sbcl
      (t (skip "io-socket/tls is SBCL only"))
      #+sbcl
      (t
       (with-test-listener (l "127.0.0.1")
         (with-stream* (c "127.0.0.1" (socket-listener-port l))
           (multiple-value-bind (r secs)
               (timed (tls-accept l :certificate (cert-path "server.crt")
                                    :key (cert-path "server.key")
                                    :timeout 5 :handshake-timeout 0.5))
             (ok (typep r 'io-timeout) (format nil "~a" r))
             (ok (<= 0.4 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs)))))))))
