(in-package #:io-socket/tests)

;;; io-protocol#21: Unix-domain stream sockets (UNIX-LISTEN / UNIX-CONNECT),
;;; stale socket files, permissions, peer credentials, Linux abstract names,
;;; and a cross-check against Python's socket.AF_UNIX and
;;; multiprocessing.connection (run through uv when it is on PATH).

(defvar *unix-counter* 0)

(defun unix-temp-path ()
  "A fresh short socket path (sun_path holds 104 octets on macOS)."
  (let ((dir #+win32 (or (uiop:getenv "TEMP") "C:\\Windows\\Temp")
             #-win32 "/tmp"))
    (format nil "~a~aios-~d-~d.sock" dir #+win32 "\\" #-win32 "/"
            (test-getpid)
            (incf *unix-counter*))))

(defun path-exists-p (path)
  "True when something is at PATH (a socket file included)."
  #+(and sbcl (not win32)) (and (sb-unix:unix-lstat path) t)
  #+(and sbcl win32) (io-socket::%win-path-exists-p path)
  #-(or sbcl win32) (and (or (probe-file path)
                             ;; a socket file: probe-file may not resolve it
                             (zerop (nth-value 2 (uiop:run-program (list "test" "-e" path)
                                                                   :ignore-error-status t))))
                         t)
  ;; Other Lisps on Windows (Miser): cmd's IF EXIST sees AF_UNIX reparse points.
  #+(and win32 (not sbcl))
  (zerop (nth-value 2 (uiop:run-program (format nil "if exist \"~a\" (exit 0) else (exit 1)" path)
                                        :ignore-error-status t))))

(defmacro with-unix-test-listener ((var path &rest keys) &body body)
  `(let ((,var (unix-listen ,path ,@keys)))
     (unwind-protect (progn ,@body)
       (close-listener ,var))))

(defun unix-round-trip (l connect-path &rest connect-keys)
  "Connect to CONNECT-PATH, accept on L, one octet each way."
  (let* ((client (spawn "unix-test client"
                        (lambda ()
                          (let ((c (apply #'unix-connect connect-path :connect-timeout 5
                                          :read-timeout 5 connect-keys)))
                            (unwind-protect
                                 (progn (write-byte 7 c)
                                        (force-output c)
                                        (read-byte c))
                              (close c :abort t))))))
         (s (socket-accept l :timeout 5 :read-timeout 5 :write-timeout 5)))
    (ok (typep s 'deadline-stream))
    (unwind-protect
         (progn
           (ok (eql 7 (read-byte s)))
           (write-byte 9 s)
           (force-output s)
           (ok (eql 9 (join-within client 5)) "client got the reply"))
      (close s :abort t))))

(deftest unix-listen-connect-round-trip
  (let ((path (unix-temp-path)))
    (with-unix-test-listener (l path)
      (ok (equal path (socket-listener-path l)))
      (ok (null (socket-listener-port l)) "no port on a Unix-domain listener")
      (ok (path-exists-p path) "socket file made")
      (unix-round-trip l path))
    (ok (not (path-exists-p path)) "socket file removed by close-listener")))

(deftest unix-pathname-and-bulk
  (let* ((path (unix-temp-path))
         (data (let ((v (octets 300000)))
                 (dotimes (i (length v) v) (setf (aref v i) (mod (* i 7) 256))))))
    (with-unix-test-listener (l (pathname path))
      (let ((client (spawn "unix-test bulk client"
                           (lambda ()
                             (let ((c (unix-connect path :read-timeout 5 :write-timeout 5)))
                               (unwind-protect
                                    (progn (write-sequence data c)
                                           (finish-output c)
                                           (deadline-stream-shutdown c)
                                           t)
                                 (close c :abort t))))))
            (s (socket-accept l :timeout 5 :read-timeout 5)))
        (unwind-protect
             (let ((got (octets (length data))))
               (ok (= (length data) (read-sequence got s)))
               (ok (equalp data got) "300 KB arrived intact")
               (ok (eq t (join-within client 5))))
          (close s :abort t))))))

(deftest unix-connect-missing-path
  (let ((r (handler-case (unix-connect (unix-temp-path) :connect-timeout 2)
             (error (e) e))))
    (ok (typep r 'io-socket-error) (format nil "~a" r))))

(deftest unix-accept-times-out-and-close-wakes
  (with-unix-test-listener (l (unix-temp-path))
    (multiple-value-bind (r secs) (timed (socket-accept l :timeout 0.3))
      (ok (typep r 'io-accept-timeout) (format nil "~a" r))
      (ok (<= 0.25 secs (+ 0.3 *slack*)))))
  (let* ((l (unix-listen (unix-temp-path)))
         (task (spawn "unix-test waiter" (lambda () (list :returned (socket-accept l))))))
    (sleep 0.2)
    (close-listener l)
    (ok (equal '(:returned nil) (join-within task 3)) "close-listener woke accept")))

(defun connect-until-refused (fn)
  "Call FN (a connect) until it does not return a DEADLINE-STREAM, at most 32
times. → (values the condition or NIL, its seconds, the streams it made)."
  (let ((held '()))
    (loop repeat 32
          do (multiple-value-bind (r secs) (timed (funcall fn))
               (if (typep r 'deadline-stream)
                   (push r held)
                   (return-from connect-until-refused (values r secs held)))))
    (values nil 0 held)))

(deftest unix-connect-to-a-full-backlog-is-bounded
  ;; io-protocol#89: a listener that never accepts. Linux: a connect to its
  ;; full backlog waits, so CONNECT-TIMEOUT and *IO-DEADLINE* must bound it.
  ;; Elsewhere it may be refused at once.
  #+(and ecl linux)
  (skip "ECL (postponed): a blocking AF_UNIX connect waits on a full backlog")
  #-(and ecl linux)
  (let ((path (unix-temp-path)))
    (with-unix-test-listener (l path :backlog 1)
      (multiple-value-bind (r secs held)
          (connect-until-refused (lambda () (unix-connect path :connect-timeout 0.3)))
        (unwind-protect
             (progn
               (ok (typep r '(or io-socket-error io-timeout)) (format nil "~a" r))
               (ok (<= secs (+ 0.3 *slack*)) (format nil "ended in ~,2f s" secs))
               #+linux
               (ok (typep r 'io-connect-timeout) "Linux: a full backlog waits, then times out")
               #+linux
               (multiple-value-bind (r secs) (timed (with-io-deadline (0.3) (unix-connect path)))
                 (ok (typep r 'io-timeout) (format nil "~a" r)) ; SBCL: the :wait timeout of sb-sys:with-deadline
                 (ok (<= secs (+ 0.3 *slack*)) (format nil "*io-deadline*: ~,2f s" secs))))
          (dolist (c held) (close c :abort t)))))))

(deftest unix-stale-socket-file
  (let ((path (unix-temp-path)))
    ;; A socket file nobody listens on: bound, then closed without unlink.
    (io-socket::%leave-stale-socket-file path)
    (ok (path-exists-p path) "stale file there")
    (ok (typep (handler-case (unix-listen path :unlink-stale nil) (error (e) e))
               'io-socket-error)
        ":unlink-stale nil leaves it and fails")
    (with-unix-test-listener (l path)
      (ok (open-listener-p l) "stale file replaced")
      ;; A live listener is never taken over.
      (let ((r (handler-case (unix-listen path) (error (e) e))))
        (ok (typep r 'io-socket-error) (format nil "~a" r)))
      ;; that check connected once: the listener sees one closed connection
      (let ((probe (socket-accept l :timeout 5 :read-timeout 5)))
        (ok probe "probe connection")
        (when probe
          (ok (null (read-byte probe nil nil)) "probe closed at once")
          (close probe :abort t)))
      (unix-round-trip l path))))

(deftest unix-listen-refuses-regular-file
  (let ((path (unix-temp-path)))
    (with-open-file (o path :direction :output :if-exists :supersede)
      (write-line "not a socket" o))
    (unwind-protect
         (progn
           (ok (typep (handler-case (unix-listen path) (error (e) e)) 'io-socket-error))
           (ok (probe-file path) "regular file left alone"))
      (delete-file path))))

(deftest unix-socket-mode
  #+win32 (skip "file modes: Unix only")
  #-win32
  (let ((path (unix-temp-path)))
    (with-unix-test-listener (l path :mode #o600)
      (ok (equal path (socket-listener-path l)))
      (let ((mode (file-mode path)))
        (ok (= #o140000 (logand mode #o170000)) "a socket")
        (ok (= #o600 (logand mode #o777)) (format nil "mode ~o" (logand mode #o777)))))
    (with-unix-test-listener (l path :mode #o660)
      (ok (open-listener-p l))
      (ok (= #o660 (logand (file-mode path) #o777))))))

(deftest unix-peer-credentials
  (let ((path (unix-temp-path)))
    (with-unix-test-listener (l path)
      (let* ((c (unix-connect path))
             (s (socket-accept l :timeout 5)))
        (unwind-protect
             (let ((server-side (socket-peer-credentials s))
                   (client-side (socket-peer-credentials c)))
               #+abcl
               ;; java's SO_PEERCRED: names, not numbers
               (let ((me (java:jstatic "getProperty" "java.lang.System" "user.name")))
                 (ok (equal me (getf server-side :user)) (format nil "~s" server-side))
                 (ok (equal me (getf client-side :user)) (format nil "~s" client-side))
                 (ok (stringp (getf server-side :group))))
               #-abcl
               (let ((pid (test-getpid)))
                 #-(and ecl (not linux))
                 (progn
                   (ok (eql pid (getf server-side :pid)) (format nil "~s" server-side))
                   (ok (eql pid (getf client-side :pid)) (format nil "~s" client-side)))
                 #-win32
                 (progn
                   (ok (eql (test-getuid) (getf server-side :uid)))
                   (ok (integerp (getf server-side :gid))))))
          (close c :abort t)
          (close s :abort t))))))

(deftest peer-credentials-refuse-tcp
  ;; io-protocol#35: macOS getpeereid() on TCP gave (:uid 0 :gid 0), i.e. root
  (with-listener (l "127.0.0.1" 0)
    (let* ((c (socket-connect "127.0.0.1" (socket-listener-port l) :connect-timeout 5))
           (s (socket-accept l :timeout 5)))
      (unwind-protect
           (progn
             (ok (signals (socket-peer-credentials c) 'io-socket-error) "client side")
             (ok (signals (socket-peer-credentials s) 'io-socket-error) "server side"))
        (close c :abort t)
        (close s :abort t)))))

(deftest unix-abstract-namespace
  #-linux (skip "abstract names: Linux only")
  #+(and linux (not sbcl))
  (ok (signals (unix-listen "io-socket-test-abstract" :abstract t)
          'io-protocol:io-unimplemented)
      "abstract names need SBCL")
  #+(and linux sbcl)
  (let ((name (format nil "io-socket-test-~d" (test-getpid))))
    (with-unix-test-listener (l name :abstract t)
      (ok (not (path-exists-p name)) "no file")
      (unix-round-trip l name :abstract t))
    ;; Python spelling: a leading NUL
    (with-unix-test-listener (l (format nil "~c~a" (code-char 0) name))
      (unix-round-trip l name :abstract t))))

(deftest unix-tls-over-unix-socket
  (let ((path (unix-temp-path)))
    (with-unix-test-listener (l path)
      (let* ((client (spawn "unix-test tls client"
                            (lambda ()
                              (let* ((raw (unix-connect path :read-timeout 5 :write-timeout 5))
                                     (tls (wrap-tls (with-io-deadline (5)
                                                      (test-tls-client-stream raw))
                                                    raw)))
                                (unwind-protect
                                     (progn (write-byte 42 tls)
                                       (force-output tls)
                                       (read-byte tls))
                                  (close tls :abort t))))))
             (s (tls-accept l :certificate (cert-path "server.crt")
                              :key (cert-path "server.key")
                              :timeout 5 :read-timeout 5 :write-timeout 5)))
        (unwind-protect
             (progn
               (ok (eql 42 (read-byte s)))
               (write-byte 43 s)
               (force-output s)
               (ok (eql 43 (join-within client 5)))
               ;; io-protocol#31
               (let ((info (tls-stream-info s)))
                 (ok (eql 0 (search "TLSv1" (getf info :version))) (format nil "~s" info))
                 (ok (stringp (getf info :cipher)))
                 (ok (typep (getf info :group) '(or null string)))))
          (close s :abort t))
        (ok (null (tls-stream-info s)) "NIL once closed")))))

;;; --- Python cross-check -----------------------------------------------------

(defun uv-path ()
  "The uv executable on PATH, or NIL."
  (let ((path (uiop:getenv "PATH")))
    (when path
      (loop for dir in (uiop:split-string path :separator (string #+win32 #\; #-win32 #\:))
            for file = (format nil "~a~a~a" dir #+win32 "\\" #-win32 "/"
                               #+win32 "uv.exe" #-win32 "uv")
            when (and (plusp (length dir)) (probe-file file))
              return file))))

(defun run-python (script &rest args)
  "Start SCRIPT (text) under `uv run python`. → the process."
  (let ((file (format nil "~a.py" (unix-temp-path))))
    (with-open-file (o file :direction :output :if-exists :supersede)
      (write-string script o))
    (uiop:launch-program (list* (uv-path) "run" "--no-project" "python" file args)
                         :output :stream :error-output :output)))

(defun process-finish (p seconds)
  "Wait for P at most SECONDS. → (values exit-code output)."
  (loop with end = (+ (now) seconds)
        while (and (uiop:process-alive-p p) (< (now) end))
        do (sleep 0.05))
  (when (uiop:process-alive-p p)
    (uiop:terminate-process p :urgent t))
  (let ((code (uiop:wait-process p)))
    (values code
            (with-output-to-string (o)
              (loop for line = (read-line (uiop:process-info-output p) nil)
                    while line do (write-line line o))))))

(defun wait-for-path (path seconds)
  (loop with end = (+ (now) seconds)
        until (or (path-exists-p path) (> (now) end))
        do (sleep 0.05))
  (path-exists-p path))

(defparameter *py-mpc-server* "
import sys, socket
if not hasattr(socket, 'AF_UNIX'):
    sys.exit(77)
from multiprocessing.connection import Listener
with Listener(sys.argv[1], family='AF_UNIX') as l:
    with l.accept() as c:
        msg = c.recv_bytes()
        c.send_bytes(msg.upper())
print('ok')
")

(defparameter *py-client* "
import sys, socket
if not hasattr(socket, 'AF_UNIX'):
    sys.exit(77)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b'ping')
print(s.recv(16).decode())
s.close()
")

(defun write-frame (s octets)
  "multiprocessing.connection framing: 4-octet big-endian length, then OCTETS."
  (let ((n (length octets)))
    (loop for shift from 24 downto 0 by 8 do (write-byte (ldb (byte 8 shift) n) s))
    (write-sequence octets s)
    (force-output s)))

(defun read-frame (s)
  (let* ((n (loop with n = 0 repeat 4 do (setf n (+ (* n 256) (read-byte s))) finally (return n)))
         (v (octets n)))
    (read-sequence v s)
    v))

(deftest unix-python-multiprocessing-server
  (if (null (uv-path))
      (skip "uv not on PATH")
      (let* ((path (unix-temp-path))
             (p (run-python *py-mpc-server* path)))
        (cond ((not (wait-for-path path 60))
               (multiple-value-bind (code out) (process-finish p 1)
                 (if (eql code 77)
                     (skip "this Python has no AF_UNIX")
                     (fail (format nil "python listener never came up: ~a ~a" code out)))))
              (t
               (let ((c (unix-connect path :connect-timeout 5 :read-timeout 10)))
                 (unwind-protect
                      (progn
                        (write-frame c (babel:string-to-octets "hello lisp"))
                        (ok (equal "HELLO LISP" (babel:octets-to-string (read-frame c)))))
                   (close c :abort t)))
               (multiple-value-bind (code out) (process-finish p 20)
                 (ok (eql 0 code) out)))))))

(deftest unix-python-client
  (if (null (uv-path))
      (skip "uv not on PATH")
      (let ((path (unix-temp-path)))
        (with-unix-test-listener (l path)
          (let ((p (run-python *py-client* path))
                (s (handler-case (socket-accept l :timeout 60 :read-timeout 10)
                     (io-accept-timeout () nil))))
            (if (null s)
                (multiple-value-bind (code out) (process-finish p 1)
                  (if (eql code 77)
                      (skip "this Python has no AF_UNIX")
                      (fail (format nil "python never connected: ~a ~a" code out))))
                (unwind-protect
                     (let ((buf (octets 4)))
                       (ok (= 4 (read-sequence buf s)))
                       (ok (equal "ping" (babel:octets-to-string buf)))
                       (write-sequence (babel:string-to-octets "pong") s)
                       (force-output s)
                       (multiple-value-bind (code out) (process-finish p 20)
                         (ok (eql 0 code))
                         (ok (search "pong" out) out)))
                  (close s :abort t))))))))
