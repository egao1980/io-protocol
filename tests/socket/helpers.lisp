(in-package #:io-socket/tests)

(defparameter *slack* 2.0
  "Seconds a timeout may overrun on a loaded CI runner.")

(defun octets (n &optional (fill 0))
  (make-array n :element-type '(unsigned-byte 8) :initial-element fill))

(defun now ()
  (/ (float (get-internal-real-time) 1d0) internal-time-units-per-second))

(defmacro timed (&body body)
  "Run BODY. → (values result-or-condition seconds); an ERROR is returned, not
signalled."
  (let ((start (gensym)))
    `(let ((,start (now)))
       (let ((result (handler-case (progn ,@body)
                       (error (e) e))))
         (values result (- (now) ,start))))))

(defun listener (&key (backlog 5))
  (usocket:socket-listen "127.0.0.1" 0 :reuse-address t :backlog backlog
                                       :element-type '(unsigned-byte 8)))

(defun listener-port (listener)
  (usocket:get-local-port listener))

(defun hold (release &optional (limit 15))
  "Sleep until (CAR RELEASE) or LIMIT seconds."
  (loop with end = (+ (now) limit)
        until (or (car release) (> (now) end))
        do (sleep 0.02)))

(defun call-with-peer (peer fn &key (backlog 5))
  "Listen on loopback; a thread accepts one connection and calls PEER with the
accepted usocket and a release cell. FN gets the port and the release cell.
The peer is released and joined afterwards."
  (let* ((listener (listener :backlog backlog))
         (release (list nil))
         (thread (bt:make-thread
                  (lambda ()
                    (let ((conn (usocket:socket-accept listener
                                                       :element-type '(unsigned-byte 8))))
                      (unwind-protect
                           (handler-case (funcall peer conn release)
                             (error () nil))
                        (usocket:socket-close conn))))
                  :name "io-socket test peer")))
    (unwind-protect
         (funcall fn (listener-port listener) release)
      (setf (car release) t)
      (bt:join-thread thread)
      (usocket:socket-close listener))))

(defmacro with-peer ((port &key (backlog 5)) peer &body body)
  "PEER is a function of (connection release)."
  (let ((release (gensym)))
    `(call-with-peer ,peer
                     (lambda (,port ,release)
                       (declare (ignorable ,release))
                       ,@body)
                     :backlog ,backlog)))

(defun silent-peer (conn release)
  (declare (ignore conn))
  (hold release))

(defun deaf-peer (conn release)
  (declare (ignore conn))
  (hold release))

(defun echo-peer (&optional (chunk 1))
  "A peer that reads CHUNK octets at a time (blocking, plain usocket stream) and
writes each chunk back, until EOF."
  (lambda (conn release)
    (declare (ignore release))
    (let ((s (usocket:socket-stream conn))
          (buf (octets chunk)))
      (loop
        (let ((n (read-sequence buf s)))
          (when (zerop n) (return))
          (write-sequence buf s :end n)
          (force-output s)
          (when (< n chunk) (return)))))))

(defmacro with-stream ((var port &rest keys) &body body)
  `(let ((,var (socket-connect "127.0.0.1" ,port :connect-timeout 5 ,@keys)))
     (unwind-protect (progn ,@body)
       (close ,var :abort t))))

;;; --- portable process facts (io-protocol#34: CCL, ECL, ABCL legs) ------------

(defun test-getpid ()
  #+sbcl (sb-unix:unix-getpid)
  #+ccl (ccl::getpid)
  #+ecl (si:getpid)
  #+abcl (java:jcall "pid" (java:jstatic "current" "java.lang.ProcessHandle"))
  #-(or sbcl ccl ecl abcl) 0)

(defun test-getuid ()
  #+(and sbcl (not win32)) (sb-unix:unix-getuid)
  #+win32 nil
  #-(or sbcl win32) (parse-integer (uiop:run-program '("id" "-u") :output :string)
                                   :junk-allowed t))

(defun file-mode (path)
  "PATH's st_mode (lstat; type and permission bits)."
  #+(and sbcl (not win32)) (nth-value 3 (sb-unix:unix-lstat path))
  #+win32 (progn path nil)
  #-(or sbcl win32) (parse-integer (uiop:run-program (list "stat" #+darwin "-f" #+darwin "%p"
                                                #-darwin "-c" #-darwin "%f" path)
                                          :output :string)
                        :radix #+darwin 8 #-darwin 16 :junk-allowed t))

(defun cert-path (name)
  (namestring (asdf:system-relative-pathname
               "io-socket" (format nil "tests/socket/certs/~a" name))))

(defun spawn (name fn)
  "Run FN in a thread. → (DONE-SEMAPHORE RESULT); RESULT becomes FN's value or
the condition it signalled."
  (let ((task (list (bt2:make-semaphore) :running)))
    (bt2:make-thread (lambda ()
                       (unwind-protect
                            (setf (second task)
                                  (handler-case (funcall fn)
                                    (serious-condition (c) c)))
                         (bt2:signal-semaphore (first task))))
                     :name name)
    task))

(defun finished-p (task seconds)
  "True once TASK's function has returned, waiting at most SECONDS."
  (or (not (eq (second task) :running))
      (and (bt2:wait-on-semaphore (first task) :timeout seconds) t)))
