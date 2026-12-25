(in-package #:io-socket/tests)

;;; io-protocol#96: connection events reach log-protocol, never per read or
;;; write. A capturing stream sink, the debug level, this thread only.

(defun call-capturing-log (fn)
  "Call FN with log-protocol writing text records at :DEBUG to a string. → the
records."
  (with-output-to-string (out)
    (let ((stack-log:*log-backend* (stack-log:make-stream-log-backend :stream out))
          (stack-log:*log-level* :debug)
          (stack-log:*log-layout* :text)
          (stack-log:*log-filters* nil)
          (stack-log:*log-async* nil))
      (funcall fn))))

(defmacro capturing-log (&body body)
  `(call-capturing-log (lambda () ,@body)))

(defun log-has (text records)
  (and (search text records :test #'char-equal) t))

(deftest log-connect-refused
  (let* ((port (let ((l (listener)))
                 (prog1 (listener-port l) (usocket:socket-close l))))
         (records (capturing-log
                    (ok (typep (timed (socket-connect "127.0.0.1" port :connect-timeout 10))
                               'io-socket-error)))))
    (ok (log-has "io-socket connect failed" records) records)
    (ok (log-has (format nil "~a" port) records) "the port is in the line")))

(deftest log-connected-and-closed
  (with-peer (port) #'silent-peer
    (let ((records (capturing-log
                     (let ((c (socket-connect "127.0.0.1" port :connect-timeout 5)))
                       (close c)))))
      (ok (log-has "io-socket connected" records) records)
      (ok (log-has "io-socket closed" records) records))))

(deftest log-read-timeout
  (with-peer (port) #'silent-peer
    (with-stream (c port :read-timeout 0.2)
      (let ((records (capturing-log
                       (ok (typep (timed (read-byte c)) 'io-read-timeout)))))
        (ok (log-has "DEBUG" records) "debug: the caller gets the condition")
        (ok (log-has "io-socket timeout" records) records)
        (ok (log-has "IO-READ-TIMEOUT" records) "the condition class")
        (ok (log-has "127.0.0.1" records) "the peer")))))

(deftest log-reset-on-close-counts-dropped-output
  (with-peer (port) #'deaf-peer
    (let* ((c (socket-connect "127.0.0.1" port :connect-timeout 5))
           (records (capturing-log
                      (write-sequence (octets 10 7) c)
                      (close c :abort t))))
      (ok (log-has "WARN" records) records)
      (ok (log-has "reset" records) records)
      (ok (log-has "dropped=10" records) "the unsent octets"))))

(deftest no-log-line-per-read-or-write
  (with-peer (port) (echo-peer 4)
    (with-stream (c port :read-timeout 5 :write-timeout 5)
      (let ((records (capturing-log
                       (dotimes (i 3)
                         (write-sequence (octets 4 i) c)
                         (force-output c)
                         (read-sequence (octets 4) c)))))
        (ok (string= "" records) records)))))

(deftest timeouts-are-silent-at-the-default-level
  ;; log-protocol's default sink is *standard-output*: io-socket writes there
  ;; only for what no condition reports (dropped output)
  (with-peer (port) #'silent-peer
    (with-stream (c port :read-timeout 0.2)
      (let ((records (with-output-to-string (out)
                       (let ((stack-log:*log-backend* (stack-log:make-stream-log-backend :stream out))
                             (stack-log:*log-level* :info))
                         (timed (read-byte c))))))
        (ok (string= "" records) records)))))
