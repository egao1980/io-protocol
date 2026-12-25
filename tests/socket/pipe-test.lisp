(in-package #:io-socket/tests)

;;; io-protocol#21: Windows named pipes (PIPE-LISTEN / PIPE-CONNECT), and a
;;; cross-check against Python's multiprocessing.connection AF_PIPE (uv).
;;; Elsewhere only the IO-UNIMPLEMENTED signal is checked.

(defvar *pipe-counter* 0)

(defun pipe-temp-name ()
  (format nil "io-socket-test-~d-~d" (test-getpid)
          (incf *pipe-counter*)))

(defmacro windows-only (&body body)
  "Named pipes are SBCL-only on Windows; other Lisps there signal
IO-UNIMPLEMENTED (PIPE-UNIMPLEMENTED-ELSEWHERE)."
  (declare (ignorable body))
  #+(and sbcl win32) `(progn ,@body)
  #-(and sbcl win32) '(skip "named pipes: SBCL on Windows only"))

(defmacro with-listener* ((var form) &body body)
  `(let ((,var ,form))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))

(deftest pipe-unimplemented-elsewhere
  #+(and sbcl win32) (skip "SBCL on Windows has named pipes")
  #-(and sbcl win32)
  (progn
    (ok (signals (pipe-listen "x") 'io-protocol:io-unimplemented))
    (ok (signals (pipe-connect "x") 'io-protocol:io-unimplemented))))

(deftest pipe-round-trip
  (windows-only
    (let ((name (pipe-temp-name)))
      (with-listener* (l (pipe-listen name))
        (ok (typep l 'pipe-listener))
        (ok (search name (socket-listener-path l)))
        (let* ((client (spawn "pipe-test client"
                              (lambda ()
                                (let ((c (pipe-connect name :connect-timeout 5 :read-timeout 5)))
                                  (unwind-protect
                                       (progn (write-byte 7 c)
                                              (force-output c)
                                              (list (read-byte c)
                                                    (getf (socket-peer-credentials c) :pid)))
                                    (close c :abort t))))))
               (s (socket-accept l :timeout 5 :read-timeout 5 :write-timeout 5)))
          (ok (typep s 'deadline-stream))
          (unwind-protect
               (progn
                 (ok (eql 7 (read-byte s)))
                 (ok (eql (test-getpid) (getf (socket-peer-credentials s) :pid))
                     "client pid")
                 (write-byte 9 s)
                 (force-output s)
                 (ok (equal (list 9 (test-getpid)) (join-within client 5))
                     "client got the reply and the server pid"))
            (close s :abort t)))))))

(deftest pipe-bulk-and-eof
  (windows-only
    (let* ((name (pipe-temp-name))
           (data (let ((v (octets 300000)))
                   (dotimes (i (length v) v) (setf (aref v i) (mod (* i 13) 256))))))
      (with-listener* (l (pipe-listen name))
        (let ((client (spawn "pipe-test bulk"
                             (lambda ()
                               (let ((c (pipe-connect name :write-timeout 5)))
                                 (write-sequence data c)
                                 (close c)
                                 t))))
              (s (socket-accept l :timeout 5 :read-timeout 5)))
          (unwind-protect
               (let ((got (octets (length data))))
                 (ok (= (length data) (read-sequence got s)))
                 (ok (equalp data got) "300 KB intact")
                 (ok (null (read-byte s nil nil)) "end of file after the peer closed")
                 (ok (eq t (join-within client 5))))
            (close s :abort t)))))))

;; io-protocol#72: a stream with no descriptor carries TLS through memory
;; BIOs, the transport of every Lisp other than SBCL. (ABCL loads no OpenSSL.)
#-abcl
(deftest pipe-carries-tls
  (let ((ready (tls-ready-p)))
    (cond
      ((not (eq ready t)) (skip ready))
      #-(and sbcl win32)
      (t (skip "named pipes: SBCL on Windows only"))
      #+(and sbcl win32)
      (t
       (let* ((name (pipe-temp-name))
              (n 100000)
              (data (let ((v (octets n)))
                      (dotimes (i n v) (setf (aref v i) (mod i 251))))))
         (with-listener* (l (pipe-listen name))
           (let* ((client
                    (spawn "pipe tls client"
                           (lambda ()
                             (let* ((raw (pipe-connect name :connect-timeout 5
                                                            :read-timeout 5
                                                            :write-timeout 5))
                                    (tls (wrap-tls (with-io-deadline (5)
                                                     (test-tls-client-stream raw))
                                                   raw)))
                               (unwind-protect
                                    (let ((reply (octets 3)))
                                      (write-sequence data tls)
                                      (tls-close-notify tls)
                                      (list (read-sequence reply tls)
                                            (coerce reply 'list)
                                            (read-byte tls nil :eof)
                                            (tls-stream-ragged-eof-p tls)))
                                 (close tls :abort t))))))
                  (s (tls-accept l :certificate (cert-path "server.crt")
                                   :key (cert-path "server.key")
                                   :timeout 5 :handshake-timeout 5
                                   :read-timeout 5 :write-timeout 5))
                  (got (octets n)))
             (unwind-protect
                  (progn
                    (ok (typep s 'tls-stream))
                    (ok (null (deadline-stream-fd (tls-stream-raw s))))
                    (ok (= n (read-sequence got s)))
                    (ok (equalp data got))
                    (ok (eq :eof (read-byte s nil :eof)))
                    (ng (tls-stream-ragged-eof-p s))
                    (ok (getf (tls-stream-info s) :version))
                    (write-sequence (octets 3 4) s)
                    (close s)
                    (ok (equal '(3 (4 4 4) :eof nil) (join-within client 5))
                        "the reply, then a clean end of file"))
               (close s :abort t)))))))))

(deftest pipe-read-timeout-and-shutdown
  (windows-only
    (let ((name (pipe-temp-name)))
      (with-listener* (l (pipe-listen name))
        (let* ((c (pipe-connect name :read-timeout 0.3))
               (s (socket-accept l :timeout 5)))
          (unwind-protect
               (progn
                 (multiple-value-bind (r secs) (timed (read-byte c))
                   (ok (typep r 'io-read-timeout) (format nil "~a" r))
                   (ok (<= 0.25 secs (+ 0.3 *slack*)) (format nil "~,3f s" secs)))
                 (setf (deadline-stream-read-timeout c) nil)
                 (let ((reader (spawn "pipe-test reader"
                                      (lambda () (list :got (read-byte c nil :eof))))))
                   (sleep 0.2)
                   (deadline-stream-shutdown c)
                   (ok (equal '(:got :eof) (join-within reader 3)) "shutdown woke the reader")))
            (close c :abort t)
            (close s :abort t)))))))

(deftest pipe-accept-timeout-close-and-busy-name
  (windows-only
    (let ((name (pipe-temp-name)))
      (with-listener* (l (pipe-listen name))
        (multiple-value-bind (r secs) (timed (socket-accept l :timeout 0.3))
          (ok (typep r 'io-accept-timeout) (format nil "~a" r))
          (ok (<= 0.25 secs (+ 0.3 *slack*))))
        (ok (typep (handler-case (pipe-listen name) (error (e) e)) 'io-socket-error)
            "name in use"))
      (let* ((l (pipe-listen name))
             (task (spawn "pipe-test waiter" (lambda () (list :returned (socket-accept l))))))
        (sleep 0.2)
        (close-listener l)
        (ok (equal '(:returned nil) (join-within task 3)) "close-listener woke accept"))
      (ok (typep (handler-case (pipe-connect name :connect-timeout 1) (error (e) e))
                 'io-socket-error)
          "no such pipe"))))

(defparameter *py-pipe-server* "
import sys
from multiprocessing.connection import Listener
with Listener(sys.argv[1], family='AF_PIPE') as l:
    print('listening', flush=True)
    with l.accept() as c:
        c.send_bytes(c.recv_bytes().upper())
print('ok')
")

(defparameter *py-pipe-client* "
import sys, time
from multiprocessing.connection import Client
for _ in range(600):
    try:
        c = Client(sys.argv[1], family='AF_PIPE')
        break
    except (FileNotFoundError, OSError):
        time.sleep(0.1)
c.send_bytes(b'ping')
print(c.recv_bytes().decode())
c.close()
")

(deftest pipe-python-multiprocessing
  (windows-only
    (if (null (uv-path))
        (skip "uv not on PATH")
        (let ((name (pipe-temp-name)))
          ;; Python serves, Lisp connects
          (let ((p (run-python *py-pipe-server* (format nil "\\\\.\\pipe\\~a" name)))
                (c nil))
            (loop with end = (+ (now) 60)
                  until (or c (> (now) end))
                  do (setf c (handler-case (pipe-connect name :read-timeout 10)
                               (io-socket-error () (sleep 0.1) nil))))
            (if (null c)
                (fail (format nil "python pipe never came up: ~a"
                              (multiple-value-list (process-finish p 1))))
                (unwind-protect
                     (progn
                       ;; AF_PIPE: one pipe message per send_bytes, no length prefix
                       (write-sequence (babel:string-to-octets "hello pipe") c)
                       (force-output c)
                       (let ((buf (octets 10)))
                         (ok (= 10 (read-sequence buf c)))
                         (ok (equal "HELLO PIPE" (babel:octets-to-string buf)))))
                  (close c :abort t)))
            (multiple-value-bind (code out) (process-finish p 20)
              (ok (eql 0 code) out)))
          ;; Lisp serves, Python connects
          ;; multiprocessing's Client wants a message-type pipe
          (with-listener* (l (pipe-listen name :message t))
            (let* ((p (run-python *py-pipe-client* (format nil "\\\\.\\pipe\\~a" name)))
                   (s (socket-accept l :timeout 60 :read-timeout 10)))
              (unwind-protect
                   (progn
                     (let ((buf (octets 4)))
                       (ok (= 4 (read-sequence buf s)))
                       (ok (equal "ping" (babel:octets-to-string buf))))
                     (write-sequence (babel:string-to-octets "pong") s)
                     (force-output s))
                (close s))
              (multiple-value-bind (code out) (process-finish p 20)
                (ok (eql 0 code))
                (ok (search "pong" out) out))))))))
