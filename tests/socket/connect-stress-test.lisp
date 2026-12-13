(in-package #:io-socket/tests)

;;;; Connect/close churn (io-protocol#15): on Windows a non-blocking connect
;;;; sometimes failed with "Socket error 0", the WSA error code lost between
;;;; connect() and WSAGetLastError(). A thread churning garbage runs next to the
;;;; loop, since GC and safepoint traffic is what clears the thread's last error.

(defparameter *stress-connects* 500)

(defun call-with-acceptor (fn)
  "Listen on loopback; a thread accepts and closes connections until FN, called
with the port, returns. A last plain connect unblocks its accept."
  (let* ((l (listener :backlog 128))
         (port (listener-port l))
         (stop (list nil))
         (thread (bt:make-thread
                  (lambda ()
                    (loop until (car stop)
                          do (handler-case
                                 (usocket:socket-close
                                  (usocket:socket-accept l :element-type '(unsigned-byte 8)))
                               (error () (sleep 0.01)))))
                  :name "io-socket stress acceptor")))
    (unwind-protect (funcall fn port)
      (setf (car stop) t)
      (ignore-errors (usocket:socket-close (usocket:socket-connect "127.0.0.1" port)))
      (bt:join-thread thread)
      (usocket:socket-close l))))

(defun call-with-garbage (fn)
  "Call FN while another thread allocates short-lived lists (and so triggers
GCs). Only the newest list is kept: io-protocol#25, each list used to hold the
previous one, so the chain grew ~1 GB/s and exhausted the heap on slow runners."
  (let* ((stop (list nil))
         (sink (list nil))
         (thread (bt:make-thread
                  (lambda ()
                    (loop until (car stop)
                          do (setf (car sink) (make-list 2000))))
                  :name "io-socket stress garbage")))
    (unwind-protect (funcall fn)
      (setf (car stop) t)
      (bt:join-thread thread))))

(deftest connect-close-churn-never-fails
  (let ((failures '())
        (count 0))
    (call-with-acceptor
     (lambda (port)
       (call-with-garbage
        (lambda ()
          (dotimes (i *stress-connects*)
            (handler-case
                (let ((s (socket-connect "127.0.0.1" port :connect-timeout 5)))
                  (incf count)
                  (close s :abort t))
              (error (e)
                (push (format nil "#~d: ~a" i e) failures))))))))
    (ok (null failures)
        (format nil "~d/~d connects ok, ~d failed~{~%  ~a~}"
                count *stress-connects* (length failures)
                (subseq (reverse failures) 0 (min 10 (length failures)))))))

#+sbcl
(defun live-mb ()
  "Heap in use after a full GC, in MB."
  (sb-ext:gc :full t)
  (/ (round (sb-kernel:dynamic-usage) 10240) 100.0))

#+sbcl
(deftest connect-close-churn-keeps-no-garbage
  ;; io-protocol#25: connects and closes leave nothing live (sockets, buffers,
  ;; finalizers); the garbage thread holds at most one list.
  (let ((rows '()))
    (call-with-acceptor
     (lambda (port)
       (push (live-mb) rows)
       (call-with-garbage
        (lambda ()
          (dotimes (round 3)
            (dotimes (i *stress-connects*)
              (close (socket-connect "127.0.0.1" port :connect-timeout 5) :abort t))
            (push (live-mb) rows))))
       (push (live-mb) rows)))
    (setf rows (reverse rows))
    (format t "~&  live MB after full GC: start, 3 x ~d connects, end: ~{~,2f~^ ~}~%"
            *stress-connects* rows)
    (ok (< (- (reduce #'max rows) (first rows)) 32)
        (format nil "heap grew ~,2f MB" (- (reduce #'max rows) (first rows))))))

(deftest connect-refused-has-a-nonzero-code
  (let* ((l (listener))
         (port (listener-port l)))
    (usocket:socket-close l)
    ;; few: a refused connect takes about 2 s on Windows (SYN retries)
    (dotimes (i 4)
      (let ((r (timed (socket-connect "127.0.0.1" port :connect-timeout 5))))
        (unless (and (typep r 'io-socket-error)
                     (integerp (io-socket-error-code r))
                     (plusp (io-socket-error-code r)))
          (ok nil (format nil "attempt ~d: ~a" i r))
          (return))))
    (let ((r (timed (socket-connect "127.0.0.1" port :connect-timeout 5))))
      (ok (typep r 'io-socket-error) (format nil "~a" r))
      (ok (and (typep r 'io-socket-error)
               (integerp (io-socket-error-code r))
               (plusp (io-socket-error-code r)))
          (format nil "code ~s" (and (typep r 'io-socket-error) (io-socket-error-code r)))))))
