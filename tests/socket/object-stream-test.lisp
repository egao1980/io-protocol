(in-package #:io-socket/tests)

;;; io-protocol#47: a binary object stream over a socket returns an object as
;;; soon as it has arrived; it does not wait for 4096 octets.

(deftest read-object-over-a-socket-returns-what-was-sent
  (with-peer (port) (lambda (conn release)
                      (let ((out (io-protocol:make-object-output-stream
                                  (usocket:socket-stream conn)
                                  :element-type '(unsigned-byte 8))))
                        (io-protocol:write-object out '(:a 1))
                        (finish-output (usocket:socket-stream conn))
                        (hold release)))
    (with-stream (s port :read-timeout 1)
      (let ((in (io-protocol:make-object-input-stream s :element-type '(unsigned-byte 8))))
        (let ((r (timed (io-protocol:read-object in))))
          (ok (equal '(:a 1) r) (format nil "~a" r)))))))
