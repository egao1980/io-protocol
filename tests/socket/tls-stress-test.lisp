(in-package #:io-socket/tests)

;;; io-protocol#12, part 2: one TLS connection over a deadline-stream shared by
;;; a reader thread and a writer thread (the WSS client shape), on both ends.
;;; The server floods and drains slowly, so both client threads keep running
;;; into EAGAIN; then it goes quiet while the client still writes. Every cycle
;;; must keep both threads moving and end with a shutdown from a third thread.
;;; Unwrapped (cl+ssl's own stream used by both threads) this failed most
;;; cycles on Linux: SSL internal errors, bad record MACs, memory faults.

(defun cert-path (name)
  (namestring (asdf:system-relative-pathname
               "io-socket" (format nil "tests/socket/certs/~a" name))))

(defun stress-cycles (default)
  "IO_SOCKET_TLS_CYCLES, or DEFAULT."
  (let ((env (uiop:getenv "IO_SOCKET_TLS_CYCLES")))
    (or (and env (ignore-errors (parse-integer env))) default)))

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

(defun serve-tls-connection (conn flood)
  "TLS on CONN: a flooder thread while (CAR FLOOD), and a slow drainer here
until end of file, sharing one TLS-STREAM."
  (let* ((raw (wrap-socket conn :read-timeout 10 :write-timeout 10))
         (tls (wrap-tls (with-io-deadline (5)
                          (cl+ssl:make-ssl-server-stream
                           (deadline-stream-fd raw)
                           :certificate (cert-path "server.crt")
                           :key (cert-path "server.key")))
                        raw))
         (done (list nil))
         (flooder
           (spawn "tls flood server: flooder"
                  (lambda ()
                    (let ((chunk (octets 16384 42)))
                      (loop until (car done)
                            do (if (car flood)
                                   (progn (write-sequence chunk tls)
                                          (force-output tls))
                                   (sleep 0.005))))))))
    (unwind-protect
         (ignore-errors
          (let ((buf (octets 16384)))
            (loop (when (< (read-sequence buf tls) (length buf))
                    (return))
                  (sleep 0.002))))
      (setf (car done) t)
      (deadline-stream-shutdown raw)
      (finished-p flooder 10)
      (close tls :abort t))))

(defun call-with-tls-server (fn)
  "FN gets the port and the FLOOD cell (true: the server floods)."
  (let* ((listener (listener :backlog 16))
         (stop (list nil))
         (flood (list t))
         (thread
           (bt2:make-thread
            (lambda ()
              (loop until (car stop)
                    do (let ((conn (ignore-errors
                                    (usocket:socket-accept
                                     listener :element-type '(unsigned-byte 8)))))
                         (when conn
                           (unless (ignore-errors (serve-tls-connection conn flood) t)
                             (ignore-errors (usocket:socket-close conn)))))))
            :name "io-socket tls flood server")))
    (unwind-protect (funcall fn (listener-port listener) flood)
      (setf (car stop) t)
      (ignore-errors (usocket:socket-close
                      (usocket:socket-connect "127.0.0.1" (listener-port listener))))
      (bt2:join-thread thread)
      (usocket:socket-close listener))))

(defun wait-until (predicate seconds)
  (loop with end = (+ (now) seconds)
        until (funcall predicate)
        while (< (now) end)
        do (sleep 0.005)
        finally (return (funcall predicate))))

(defun tls-busy-close-cycle (port flood)
  "One cycle. → :OK, or a keyword naming how it failed."
  (setf (car flood) t)
  (let* ((raw (socket-connect "127.0.0.1" port :connect-timeout 5
                                               :read-timeout 5 :write-timeout 3))
         (tls (wrap-tls (with-io-deadline (5)
                          (cl+ssl:make-ssl-client-stream (deadline-stream-fd raw)
                                                         :hostname "localhost"
                                                         :verify nil))
                        raw))
         (got 0)
         (sent 0)
         (stop (list nil))
         (reader
           (spawn "tls reader"
                  (lambda ()
                    (let ((buf (octets 4096)))
                      (loop
                        (let ((n (read-sequence buf tls)))
                          (incf got n)
                          (when (< n (length buf))
                            (return :eof))))))))
         (writer
           (spawn "tls writer"
                  (lambda ()
                    (let ((msg (octets 16384 7)))
                      (loop until (car stop)
                            do (write-sequence msg tls)
                               (force-output tls)
                               (incf sent (length msg)))
                      :stopped))))
         (outcome
           (cond
             ((not (wait-until (lambda () (and (>= got 262144) (>= sent 262144))) 10))
              (cond ((not (eq (second reader) :running)) :reader-failed)
                    ((not (eq (second writer) :running)) :writer-failed)
                    ((< got 262144) :reader-starved)
                    (t :writer-starved)))
             (t
              ;; the server goes quiet; the writer must keep going
              (setf (car flood) nil)
              (let ((mark sent))
                (cond
                  ((not (wait-until (lambda () (>= sent (+ mark 262144))) 5))
                   (if (eq (second writer) :running) :writer-stalled :writer-failed))
                  ((not (eq (second reader) :running)) :reader-failed)
                  (t
                   (setf (car stop) t)
                   (cond ((not (finished-p writer 5)) :writer-stalled)
                         ((typep (second writer) 'condition) :writer-failed)
                         (t
                          ;; a shutdown from this thread while the reader waits
                          (let ((start (now)))
                            (deadline-stream-shutdown raw)
                            (cond ((not (finished-p reader 2)) :reader-not-woken)
                                  ((not (eq (second reader) :eof)) :reader-failed)
                                  ((> (- (now) start) 0.5) :reader-woken-late)
                                  (t :ok))))))))))))
    (setf (car stop) t)
    (deadline-stream-shutdown raw)
    (when (and (finished-p writer 5) (finished-p reader 5))
      (close tls :abort t))
    (unless (eq outcome :ok)
      (format t "~&;; cycle ~s: reader ~a, writer ~a~%" outcome
              (second reader) (second writer)))
    outcome))

(deftest tls-reader-and-writer-share-a-stream-through-busy-close
  (let ((ready (tls-ready-p)))
    (cond
      ((not (eq ready t)) (skip ready))
      #-sbcl
      (t (skip "TLS-STREAM is SBCL only"))
      #+win32
      (t (skip "cl+ssl's own handshake waits are not socket-aware on Windows"))
      #+(and sbcl (not win32))
      (t
       (let ((cycles (stress-cycles 30))
             (counts '())
             (start (now)))
         (call-with-tls-server
          (lambda (port flood)
            (dotimes (i cycles)
              (let ((outcome (tls-busy-close-cycle port flood)))
                (unless (eq outcome :ok)
                  (incf (getf counts outcome 0)))))))
         (format t "~&;; tls busy-close: ~d cycles in ~,1f s, failures ~s~%"
                 cycles (- (now) start) counts)
         (ok (null counts) (format nil "~d cycles, failures ~s" cycles counts)))))))
