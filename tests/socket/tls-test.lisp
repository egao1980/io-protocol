(in-package #:io-socket/tests)

;;; SBCL can bound a raw descriptor. A Lisp BIO uses the deadline stream
;;; for both handshake and application data.

(defun tls-ready-p ()
  "→ T, or a reason string when cl+ssl cannot work here."
  (handler-case
      (progn (cl-stack-ssl:ensure-ssl) t)
    (error (e) (format nil "cl+ssl not usable: ~a" e))))

(defun test-tls-client-stream (raw)
  "The client TLS handshake on RAW → a cl+ssl stream for WRAP-TLS: over RAW's
descriptor where it has one (SBCL sockets), else over RAW itself through
cl+ssl's Lisp BIO (other Lisps, named pipes)."
  (let ((fd (deadline-stream-fd raw)))
    (if fd
        (cl+ssl:make-ssl-client-stream fd :hostname "localhost" :verify nil)
        (with-tls-io
          (cl+ssl:make-ssl-client-stream raw :unwrap-stream-p nil
                                             :hostname "localhost" :verify nil)))))

(defun test-tls-server-stream (raw)
  "The server side of TEST-TLS-CLIENT-STREAM, with the test certificate."
  (let ((fd (deadline-stream-fd raw))
        (certificate (cert-path "server.crt"))
        (key (cert-path "server.key")))
    (if fd
        (cl+ssl:make-ssl-server-stream fd :certificate certificate :key key)
        (with-tls-io
          (cl+ssl:make-ssl-server-stream raw :unwrap-stream-p nil
                                             :certificate certificate :key key)))))

(deftest tls-handshake-against-deaf-listener-is-bounded
  (let ((ready (tls-ready-p)))
    (cond
      ((not (eq ready t)) (skip ready))
      #-sbcl
      (t (skip "WITH-IO-DEADLINE bounds foreign waits on SBCL only"))
      #+sbcl
      (t
       (with-peer (port) #'deaf-peer
         (with-stream (s port)
           (multiple-value-bind (r secs)
               (timed (with-io-deadline (1)
                        (cl+ssl:make-ssl-client-stream (deadline-stream-fd s)
                                                       :hostname "localhost"
                                                       :verify nil)))
             (ok (typep r 'io-timeout) (format nil "~a" r))
             (ok (typep r 'io-protocol:io-error))
             (ok (<= 0.9 secs (+ 1 *slack*)) (format nil "~,3f s" secs)))))))))

(defun silent-tls-peer (conn release)
  (with-open-stream (tls (cl+ssl:make-ssl-server-stream
                          (usocket:socket-stream conn)
                          :certificate (cert-path "server.crt")
                          :key (cert-path "server.key")))
    (hold release 120)))

(defmacro with-silent-tls-peer ((tls &rest options) &body body)
  (let ((port (gensym "PORT")) (raw (gensym "RAW")) (ready (gensym "READY")))
    `(let ((,ready (tls-ready-p)))
       (if (eq ,ready t)
           (with-peer (,port) #'silent-tls-peer
             (with-stream (,raw ,port ,@options)
               (let ((,tls (with-io-deadline (4)
                             (with-tls-io
                               (cl+ssl:make-ssl-client-stream
                                ,raw :unwrap-stream-p nil
                                :hostname "localhost" :verify nil)))))
                 (unwind-protect (progn ,@body)
                   ;; A failed write may leave ciphertext pending.
                   (ignore-errors (close ,tls :abort t))))))
           (skip ,ready)))))

(deftest tls-read-after-handshake-is-bounded
  (with-silent-tls-peer (tls :read-timeout 4)
    (multiple-value-bind (result seconds)
        (timed (with-io-deadline (1) (with-tls-io (read-byte tls))))
      (ok (typep result 'io-read-timeout) (princ-to-string result))
      (ok (<= 0.9 seconds (+ 1 *slack*)) (format nil "~,3f s" seconds)))))

(deftest tls-write-observes-idle-timeout
  ;; Filling the kernel buffers can take several seconds on a busy runner
  ;; (about a minute on ABCL Linux). Only the idle window should time out
  ;; here. The peer closes after 120 s.
  (with-silent-tls-peer (tls :write-timeout 0.5)
    (let* ((chunk (octets 65536))
           (result (timed
                     (loop repeat 512 do (with-tls-io (write-sequence chunk tls))))))
      (ok (typep result 'io-write-timeout) (princ-to-string result))
      (when (typep result 'io-write-timeout)
        (ok (= 0.5 (io-timeout-seconds result)))))))
