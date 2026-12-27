(in-package #:io-socket/tests)

;;; --- reads ---------------------------------------------------------------------

(deftest silent-peer-read-byte-times-out
  (with-peer (port) #'silent-peer
    (with-stream (s port :read-timeout 0.5)
      (multiple-value-bind (r secs) (timed (read-byte s))
        (ok (typep r 'io-read-timeout) "io-read-timeout")
        (ok (typep r 'io-protocol:io-error) "an io-error")
        (ok (typep r 'stream-error) "a stream-error")
        (ok (eq :read (io-timeout-operation r)))
        (ok (eql 0.5 (io-timeout-seconds r)))
        (ok (eq s (stream-error-stream r)))
        (ok (<= 0.45 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))))))

(deftest silent-peer-read-sequence-times-out
  (with-peer (port) (lambda (conn release)
                      (let ((out (usocket:socket-stream conn)))
                        (write-sequence (octets 10 7) out)
                        (force-output out)
                        (hold release)))
    (with-stream (s port :read-timeout 0.5)
      (let ((buf (octets 100)))
        (multiple-value-bind (r secs) (timed (read-sequence buf s))
          (ok (typep r 'io-read-timeout))
          (ok (<= 0.45 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))
          (ok (= 7 (aref buf 9)) "the octets that came are in the buffer"))))))

(deftest peer-close-is-eof-not-timeout
  (with-peer (port) (lambda (conn release)
                      (declare (ignore release))
                      (let ((out (usocket:socket-stream conn)))
                        (write-sequence (octets 3 9) out)
                        (force-output out)))
    (with-stream (s port :read-timeout 5)
      (multiple-value-bind (r secs)
          (timed (list (read-byte s) (read-byte s nil :eof)
                       (let ((buf (octets 10)))
                         (read-sequence buf s))
                       (read-byte s nil :eof)))
        (ok (equal '(9 9 1 :eof) r) (format nil "~s" r))
        (ok (< secs 4))))))

(deftest slow-drip-inside-idle-window-but-deadline-fires
  (with-peer (port) (lambda (conn release)
                      (let ((out (usocket:socket-stream conn)))
                        (loop repeat 60 until (car release)
                              do (write-byte 1 out)
                                 (force-output out)
                                 (sleep 0.1))))
    (with-stream (s port :read-timeout 0.5)
      (let ((count 0))
        (multiple-value-bind (r secs)
            (timed (with-io-deadline (1.2)
                     (loop (read-byte s) (incf count))))
          (ok (typep r 'io-read-timeout) (format nil "~a" r))
          (ok (eql 1.2 (io-timeout-seconds r)) "the deadline's seconds")
          (ok (>= count 4) (format nil "~d octets before the deadline" count))
          (ok (<= 1.1 secs (+ 1.2 *slack*)) (format nil "~,3f s" secs)))))))

(deftest nested-deadlines-take-the-earliest
  (with-peer (port) #'silent-peer
    (with-stream (s port)
      (multiple-value-bind (r secs)
          (timed (with-io-deadline (10) (with-io-deadline (0.4) (read-byte s))))
        (ok (typep r 'io-read-timeout))
        (ok (eql 0.4 (io-timeout-seconds r)))
        (ok (<= 0.35 secs (+ 0.4 *slack*)) (format nil "inner earlier: ~,3f s" secs)))
      (multiple-value-bind (r secs)
          (timed (with-io-deadline (0.4) (with-io-deadline (10) (read-byte s))))
        (ok (typep r 'io-read-timeout))
        (ok (eql 0.4 (io-timeout-seconds r)))
        (ok (<= 0.35 secs (+ 0.4 *slack*)) (format nil "outer earlier: ~,3f s" secs))))))

(deftest extend-deadline-restart
  ;; idle window: the peer writes after 0.6 s, the timeout is 0.3 s
  (with-peer (port) (lambda (conn release)
                      (declare (ignore release))
                      (sleep 0.6)
                      (write-byte 42 (usocket:socket-stream conn))
                      (force-output (usocket:socket-stream conn))
                      (sleep 1))
    (with-stream (s port :read-timeout 0.3)
      (let ((extended 0))
        (let ((r (handler-case
                     (handler-bind ((io-read-timeout
                                      (lambda (c)
                                        (incf extended)
                                        (extend-deadline 1 c))))
                       (read-byte s))
                   (error (e) e))))
          (ok (eql 42 r) (format nil "~a" r))
          (ok (= 1 extended))))))
  ;; absolute deadline
  (with-peer (port) (lambda (conn release)
                      (declare (ignore release))
                      (sleep 0.6)
                      (write-byte 43 (usocket:socket-stream conn))
                      (force-output (usocket:socket-stream conn))
                      (sleep 1))
    (with-stream (s port)
      (let ((extended 0))
        (let ((r (handler-case
                     (handler-bind ((io-timeout
                                      (lambda (c)
                                        (incf extended)
                                        (extend-deadline 1 c))))
                       (with-io-deadline (0.3) (read-byte s)))
                   (error (e) e))))
          (ok (eql 43 r) (format nil "~a" r))
          (ok (= 1 extended)))))))

(deftest wait-readable-and-listen
  (with-peer (port) (lambda (conn release)
                      (sleep 0.5)
                      (write-byte 5 (usocket:socket-stream conn))
                      (force-output (usocket:socket-stream conn))
                      (hold release))
    (with-stream (s port :read-timeout 5)
      (ok (not (listen s)) "nothing yet")
      (multiple-value-bind (r secs) (timed (wait-readable s :timeout 0.1))
        (ok (null r))
        (ok (< secs (+ 0.1 *slack*))))
      (ok (eq t (wait-readable s :timeout 5)))
      (ok (listen s))
      (ok (= 5 (read-byte s))))))

(deftest echo-round-trip
  (let ((data (make-array 300000 :element-type '(unsigned-byte 8))))
    (dotimes (i (length data)) (setf (aref data i) (mod (* i 7) 256)))
    (with-peer (port) (echo-peer 1000)
      (with-stream (s port :read-timeout 5 :write-timeout 5)
        (let ((back (octets (length data))))
          ;; the peer echoes 1000-octet chunks; write in pieces as it reads
          (loop for start from 0 below (length data) by 30000
                for end = (min (length data) (+ start 30000))
                do (write-sequence data s :start start :end end)
                   (force-output s)
                   (read-sequence back s :start start :end end))
          (ok (equalp data back)))
        (dotimes (i 1000) (write-byte (mod i 256) s))
        (finish-output s)
        (ok (loop for i below 1000 always (= (mod i 256) (read-byte s)))
            "byte-wise write and read")))))

;;; --- writes and close ------------------------------------------------------------

(defun fill-until-timeout (s)
  "Write 16 MB chunks to a peer that never reads until the write times out (at
most 8 chunks). Windows takes one whole large send into the kernel when its
send buffer is not full, so a single 16 MB write can succeed there.
→ the condition (or T) and seconds."
  (timed (loop repeat 8
               do (write-sequence (octets (* 16 1024 1024)) s)
                  (finish-output s)
               finally (return t))))

(deftest deaf-peer-write-times-out
  (with-peer (port) #'deaf-peer
    (with-stream (s port :write-timeout 0.5)
      (multiple-value-bind (r secs) (fill-until-timeout s)
        (ok (typep r 'io-write-timeout) (format nil "~a" r))
        (ok (eq :write (io-timeout-operation r)))
        (ok (< secs (+ 0.5 *slack* 3)) (format nil "~,3f s" secs))))))

(deftest a-write-goes-on-where-it-timed-out
  ;; #109: the peer reads nothing for a while; each timeout is extended.  CCL
  ;; sent the piece in progress again.
  (let* ((size (* 32 1024 1024)) ; more than Linux buffers on loopback
         (sent (let ((v (octets size)))
                 (dotimes (i size v) (setf (aref v i) (mod i 251)))))
         (timeouts 0)
         (got nil))
    (with-listener (l "127.0.0.1" 0)
      (let ((reader (stack-concurrency:make-thread
                     (lambda ()
                       (let ((s (socket-accept l :timeout 10 :read-timeout 10))
                             (in (octets (* 2 size))))
                         (unwind-protect
                              (progn (sleep 1)
                                (setf got (subseq in 0 (read-sequence in s))))
                           (close s :abort t))))
                     :name "late reader")))
        (with-stream (s (socket-listener-port l) :write-timeout 0.2)
          (handler-bind ((io-write-timeout
                           (lambda (c)
                             (when (< (incf timeouts) 50)
                               (extend-deadline 0.2 c)))))
            (loop with step = (* 4 1024 1024) ; Windows takes one send whole
                  for start from 0 below size by step
                  do (write-sequence sent s :start start :end (+ start step)))
            (finish-output s)))
        (stack-concurrency:join-thread reader)))
    (ok (plusp timeouts) (format nil "~d timeouts" timeouts))
    (ok (eql size (length got)) (format nil "~d octets of ~d" (length got) size))
    (ok (equalp sent got) "each octet once, in order")))

(deftest close-on-deaf-peer-is-bounded
  ;; 10000 octets, buffered and unsent. After a write that timed out the kernel may still
  ;; have room for less than SO_SNDLOWAT (2048 on macOS), so a smaller rest can go out.
  (with-peer (port) #'deaf-peer
    (let ((s (socket-connect "127.0.0.1" port :connect-timeout 5 :write-timeout 0.5)))
      (fill-until-timeout s)
      (write-sequence (octets 10000) s)
      (multiple-value-bind (r secs) (timed (close s))
        (ok (typep r 'io-close-timeout) (format nil "~a" r))
        (ok (< secs (+ 0.5 *slack*)) (format nil "~,3f s" secs))
        (ok (not (open-stream-p s)) "closed anyway"))))
  (with-peer (port) #'deaf-peer
    (let ((s (socket-connect "127.0.0.1" port :connect-timeout 5 :write-timeout 0.5)))
      (fill-until-timeout s)
      (write-sequence (octets 10000) s)
      (multiple-value-bind (r secs) (timed (close s :abort t))
        (ok (eq t r))
        (ok (< secs 0.5) (format nil "abort: ~,3f s" secs))
        (ok (not (open-stream-p s)))))))

;;; --- connect -------------------------------------------------------------------

(defun try-connect-timeout (host port tries)
  "Connect up to TRIES times with a 0.5 s connect timeout, keeping what
connects open. → the first IO-CONNECT-TIMEOUT and its seconds, or NIL and the
last result."
  (let ((open nil))
    (unwind-protect
         (loop repeat tries
               do (multiple-value-bind (r secs)
                      (timed (socket-connect host port :connect-timeout 0.5))
                    (cond ((typep r 'deadline-stream) (push r open))
                          ((typep r 'io-connect-timeout) (return (values r secs)))
                          (t (return (values nil r))))))
      (dolist (s open) (close s :abort t)))))

(deftest connect-times-out
  ;; A full backlog drops SYNs on Linux and macOS; Windows refuses instead, so
  ;; a blackholed address is tried next.
  (multiple-value-bind (r secs)
      (let ((l (listener :backlog 1)))
        (unwind-protect (try-connect-timeout "127.0.0.1" (listener-port l) 64)
          (usocket:socket-close l)))
    (unless r
      (multiple-value-setq (r secs) (try-connect-timeout "10.255.255.1" 9 1)))
    (if (typep r 'io-connect-timeout)
        (progn
          (ok (eq :connect (io-timeout-operation r)))
          (ok (null (stream-error-stream r)))
          (ok (<= 0.45 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs)))
        (skip (format nil "no connect hangs here (full backlog, blackhole): ~a" secs)))))

;;; --- waking a waiting reader from another thread (io-protocol#12) ------------

(defparameter *wake-limit* 0.2
  "Seconds within which a close or shutdown from another thread must end a
reader's wait (plus *WAKE-SLACK* on a loaded runner).")

(defparameter *wake-slack* 0.3)

(defun woken-by (stop read)
  "Call READ on a stream to a silent peer, with no timeout, in a new thread;
after 0.3 s call STOP on the stream from this one. → (values READ's result or
condition, seconds from STOP to READ's return), or (values :still-blocked nil)."
  (with-peer (port) #'silent-peer
    (let* ((s (socket-connect "127.0.0.1" port :connect-timeout 5))
           (done (bt2:make-semaphore))
           (result :still-blocked)
           (returned nil)
           (thread
             (bt2:make-thread (lambda ()
                                (unwind-protect
                                     (setf result (handler-case (funcall read s)
                                                    (serious-condition (e) e))
                                           returned (now))
                                  (bt2:signal-semaphore done)))
                              :name "io-socket blocked reader")))
      (sleep 0.3)
      (let ((stopped (now)))
        (funcall stop s)
        (if (bt2:wait-on-semaphore done :timeout 10)
            (progn (close s :abort t)
              (values result (- returned stopped)))
            (progn
              #+sbcl
              (ignore-errors
                (sb-thread:interrupt-thread
                 (bt2:thread-native-thread thread)
                 (lambda () (sb-debug:print-backtrace :count 25 :stream *standard-output*)))
                (sleep 1))
              (values :still-blocked nil)))))))

(defmacro check-woken ((stop read) expect)
  `(multiple-value-bind (r secs) (woken-by ,stop ,read)
     (ok (funcall ,expect r) (format nil "result ~s" r))
     (ok (and secs (< secs (+ *wake-limit* *wake-slack*)))
         (format nil "woken after ~@[~,3f s~]" secs))))

(deftest close-from-another-thread-wakes-a-blocked-reader
  (flet ((abort-close (s) (close s :abort t)))
    (check-woken (#'abort-close (lambda (s) (read-byte s nil :eof)))
                 (lambda (r) (eq r :eof)))
    (check-woken (#'abort-close (lambda (s) (read-sequence (octets 10) s)))
                 (lambda (r) (eql r 0)))))

(deftest shutdown-from-another-thread-wakes-a-blocked-reader
  (check-woken (#'deadline-stream-shutdown (lambda (s) (read-byte s nil :eof)))
               (lambda (r) (eq r :eof)))
  (check-woken (#'deadline-stream-shutdown (lambda (s) (wait-readable s)))
               (lambda (r) (eq r t)))
  (check-woken (#'deadline-stream-shutdown
                (lambda (s) (list (read-byte s nil :eof) (read-byte s nil :eof))))
               (lambda (r) (equal r '(:eof :eof)))))

(deftest write-after-shutdown-is-a-socket-error
  (with-peer (port) #'silent-peer
    (with-stream (s port)
      (deadline-stream-shutdown s)
      (deadline-stream-shutdown s)
      (let ((r (timed (write-byte 1 s) (finish-output s))))
        (ok (typep r 'io-socket-error) (format nil "~a" r)))
      (ok (not (listen s)))
      (ok (eq :eof (read-byte s nil :eof))))))

(deftest write-after-close-is-a-socket-error
  ;; io-protocol#49 (9): the first write fails, not the flush
  (with-peer (port) #'silent-peer
    (let ((s (socket-connect "127.0.0.1" port :connect-timeout 5)))
      (close s)
      (let ((r (timed (write-byte 1 s))))
        (ok (typep r 'io-socket-error) (format nil "~a" r)))
      (let ((r (timed (write-sequence (octets 10) s))))
        (ok (typep r 'io-socket-error) (format nil "~a" r))))))

(deftest connect-refused-is-a-socket-error
  (let* ((l (listener))
         (port (listener-port l)))
    (usocket:socket-close l)
    (let ((r (timed (socket-connect "127.0.0.1" port :connect-timeout 5))))
      (ok (typep r 'io-socket-error) (format nil "~a" r)))))

(deftest errno-table-names-map-back
  ;; io-protocol#84: every +NAME+ the table defines is its code, and the code's
  ;; name is the first row with that code (EWOULDBLOCK before EAGAIN).
  (let ((table io-socket::*errno-table*))
    (ok (plusp (length table)))
    (dolist (row table)
      (destructuring-bind (name . code) row
        (let ((constant (find-symbol (format nil "+~a+" name) :io-socket)))
          (ok (and constant (eql code (symbol-value constant))) (format nil "+~a+ = ~a" name code))
          (ok (equal #+win32 (format nil "WSA~a" (car (rassoc code table)))
                     #-win32 (car (rassoc code table))
                     (io-socket::%errno-name code))
              (format nil "~a → ~a" code (io-socket::%errno-name code))))))
    (ok (stringp (io-socket::%errno-text (cdr (assoc "ECONNREFUSED" table :test #'string=)))))
    #-win32 (ok (eql io-socket::+eagain+ io-socket::+ewouldblock+))))

;;; --- buffered and pending input counts --------------------------------------------

(defun pending-reaches (s n &optional (limit 5))
  "Poll DEADLINE-STREAM-PENDING-INPUT until it is N (loopback delivery is not
instant) or LIMIT seconds pass. → the last count."
  (loop with end = (+ (now) limit)
        for pending = (deadline-stream-pending-input s)
        until (or (= pending n) (> (now) end))
        do (sleep 0.01)
        finally (return pending)))

(deftest buffered-and-pending-input-counts
  (let ((more (list nil)))
    (with-peer (port) (lambda (conn release)
                        (let ((out (usocket:socket-stream conn)))
                          (write-sequence (octets 20000 7) out)
                          (force-output out)
                          (loop until (or (car more) (car release)) do (sleep 0.01))
                          (write-sequence (octets 1000 9) out)
                          (force-output out)
                          (hold release)))
      (with-stream (s port :read-timeout 5)
        (ok (= 0 (deadline-stream-buffered-input s)) "nothing buffered before a read")
        (ok (= 20000 (pending-reaches s 20000)) "the kernel holds all 20000 octets")
        ;; outside SBCL there is no kernel count: PENDING-INPUT pulls into the buffer
        #+sbcl (ok (= 0 (deadline-stream-buffered-input s)) "still nothing buffered")
        ;; a read pulls what the kernel has into the buffer
        (ok (= 7 (read-byte s)))
        (let ((buffered (deadline-stream-buffered-input s)))
          (ok (<= 1 buffered 19999) (format nil "~d octets buffered" buffered))
          (multiple-value-bind (total kernel) (deadline-stream-pending-input s)
            (ok (= 19999 total) (format nil "pending ~d" total))
            #+sbcl (ok (= kernel (- 19999 buffered)) (format nil "kernel ~d" kernel))
            #-sbcl (ok (null kernel))))
        (let ((part (octets 4999)))
          (read-sequence part s)
          (ok (every (lambda (b) (= b 7)) part)))
        (ok (= 15000 (deadline-stream-pending-input s)))
        ;; LISTEN may move octets into the buffer; the total stays
        (listen s)
        (ok (= 15000 (deadline-stream-pending-input s)) "unchanged by LISTEN")
        ;; the peer sends more while octets still wait
        (setf (car more) t)
        (ok (= 16000 (pending-reaches s 16000)) "grows as the peer sends")
        (let ((rest (octets 16000)))
          (ok (= 16000 (read-sequence rest s)))
          (ok (= 9 (aref rest 15999))))
        (ok (= 0 (deadline-stream-buffered-input s)))
        (ok (= 0 (deadline-stream-pending-input s)) "all consumed")))))

(deftest pending-input-on-a-closed-stream
  (with-peer (port) #'silent-peer
    (let ((s (socket-connect "127.0.0.1" port :connect-timeout 5)))
      (close s :abort t)
      (ok (= 0 (deadline-stream-buffered-input s)))
      (ok (typep (timed (deadline-stream-pending-input s)) 'io-socket-error)))))
