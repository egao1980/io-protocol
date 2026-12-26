(defpackage #:io-socket/bench
  (:use #:cl)
  (:export #:run))

(in-package #:io-socket/bench)

;;;; deadline-stream vs usocket's own fd-stream over loopback, against a local
;;;; server thread that uses a plain usocket stream.
;;;;   small: ROUND-TRIPS request/response pairs of 20 octets; the client reads
;;;;          each reply with READ-BYTE (a RESP parser's access pattern).
;;;;   bulk:  the server sends BULK-MB MiB; the client READ-SEQUENCEs 64 KiB.
;;;; Run: cl-repo test --system io-socket/bench

(defconstant +msg+ 20)

(defun now ()
  (/ (float (get-internal-real-time) 1d0) internal-time-units-per-second))

(defun serve-one (listener fn)
  (bt:make-thread
   (lambda ()
     (let ((conn (usocket:socket-accept listener :element-type '(unsigned-byte 8))))
       (unwind-protect (funcall fn (usocket:socket-stream conn))
         (usocket:socket-close conn))))
   :name "io-socket bench server"))

(defun echo-server (s)
  (let ((buf (make-array +msg+ :element-type '(unsigned-byte 8))))
    (loop (when (< (read-sequence buf s) +msg+) (return))
          (write-sequence buf s)
          (force-output s))))

(defun bulk-server (bytes)
  (lambda (s)
    (let ((buf (make-array 65536 :element-type '(unsigned-byte 8) :initial-element 7)))
      (loop with left = bytes
            while (plusp left)
            do (let ((n (min left 65536)))
                 (write-sequence buf s :end n)
                 (decf left n)))
      (finish-output s))))

(defun connect (kind port)
  (ecase kind
    (:usocket (usocket:socket-stream
               (usocket:socket-connect "127.0.0.1" port :element-type '(unsigned-byte 8)
                                                        :nodelay t)))
    (:deadline (io-socket:socket-connect "127.0.0.1" port :connect-timeout 5
                                                          :read-timeout 30
                                                          :write-timeout 30))))

(defun call-with-server (server kind fn)
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :reuse-address t
                                                        :element-type '(unsigned-byte 8)))
         (thread (serve-one listener server))
         (s (connect kind (usocket:get-local-port listener))))
    (unwind-protect (funcall fn s)
      (close s)
      (bt:join-thread thread)
      (usocket:socket-close listener))))

(defun small (kind round-trips)
  (call-with-server
   #'echo-server kind
   (lambda (s)
     (let ((req (make-array +msg+ :element-type '(unsigned-byte 8) :initial-element 42))
           (start (now)))
       (dotimes (i round-trips)
         (write-sequence req s)
         (force-output s)
         (dotimes (j +msg+)
           (read-byte s)))
       (- (now) start)))))

(defun bulk (kind mb)
  (let ((bytes (* mb 1024 1024)))
    (call-with-server
     (bulk-server bytes) kind
     (lambda (s)
       (let ((buf (make-array 65536 :element-type '(unsigned-byte 8)))
             (start (now))
             (got 0))
         (loop while (< got bytes)
               do (let ((n (read-sequence buf s :end (min 65536 (- bytes got)))))
                    (when (zerop n) (error "short bulk read: ~d of ~d" got bytes))
                    (incf got n)))
         (- (now) start))))))

(defun sink-server (bytes)
  "Read BYTES octets, then answer with one."
  (lambda (s)
    (let ((buf (make-array 65536 :element-type '(unsigned-byte 8))))
      (loop with left = bytes
            while (plusp left)
            do (let ((n (read-sequence buf s :end (min left 65536))))
                 (when (zerop n) (error "short upload: ~d left" left))
                 (decf left n)))
      (write-byte 1 s)
      (finish-output s))))

(defun upload (kind mb)
  "Write MB MiB, 64 KiB a call, and wait until the server has them all."
  (let ((bytes (* mb 1024 1024)))
    (call-with-server
     (sink-server bytes) kind
     (lambda (s)
       (let ((buf (make-array 65536 :element-type '(unsigned-byte 8) :initial-element 200))
             (start (now)))
         (loop repeat (/ bytes 65536) do (write-sequence buf s))
         (finish-output s)
         (read-byte s)
         (- (now) start))))))

(defun bytewise (kind mb)
  "Read MB MiB with READ-BYTE: the per-call cost of the stream itself."
  (let ((bytes (* mb 1024 1024)))
    (call-with-server
     (bulk-server bytes) kind
     (lambda (s)
       (let ((start (now)))
         (dotimes (i bytes) (read-byte s))
         (- (now) start))))))

(defun best-of (n fn)
  (loop repeat n minimize (funcall fn)))

(defun run (&key (round-trips 100000) (bulk-mb 100) (bytewise-mb 10) (repeat 3))
  "Print the best of REPEAT runs per case, and deadline-stream / usocket ratios."
  (format t "~&io-socket bench (~a ~a, ~a): best of ~d~%"
          (lisp-implementation-type) (lisp-implementation-version)
          (software-type) repeat)
  (flet ((row (name fn unit amount)
           (let ((u (best-of repeat (lambda () (funcall fn :usocket))))
                 (d (best-of repeat (lambda () (funcall fn :deadline)))))
             (format t "~&~a~%  usocket fd-stream ~8,3f s  ~10,1f ~a~%  deadline-stream   ~8,3f s  ~10,1f ~a~%  ratio ~,2fx~%"
                     name u (/ amount u) unit d (/ amount d) unit (/ d u))
             (/ d u))))
    (list :small (row (format nil "small: ~d round trips of ~d octets, READ-BYTE replies"
                              round-trips +msg+)
                      (lambda (k) (small k round-trips)) "rt/s" round-trips)
          :bytewise (row (format nil "bytewise: ~d MiB via READ-BYTE" bytewise-mb)
                         (lambda (k) (bytewise k bytewise-mb)) "MiB/s" bytewise-mb)
          :bulk (row (format nil "bulk: ~d MiB, 64 KiB READ-SEQUENCE" bulk-mb)
                     (lambda (k) (bulk k bulk-mb)) "MiB/s" bulk-mb)
          :upload (row (format nil "upload: ~d MiB, 64 KiB WRITE-SEQUENCE" bulk-mb)
                       (lambda (k) (upload k bulk-mb)) "MiB/s" bulk-mb))))
