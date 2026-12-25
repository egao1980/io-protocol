(in-package #:io-socket/tests)

;;; io-protocol#82: the peer address of a connected or accepted deadline-stream.
;;; DEADLINE-STREAM-PEER-HOST → octet vector (4 or 16), as SOCKET-LISTENER-HOST
;;; and UDP-RECEIVE; DEADLINE-STREAM-PEER-PORT → integer. NIL for a stream that
;;; has no IP peer (Unix-domain socket, named pipe). Text form: ip-protocol.

(defun call-with-peer-pair (host fn)
  "Listen on HOST, connect, accept; call FN with listener, client and server."
  (with-test-listener (l host)
    (let* ((c (socket-connect host (socket-listener-port l) :connect-timeout 5))
           (s (handler-case (socket-accept l :timeout 5)
                (io-timeout (e) (close c :abort t) (error e)))))
      (unwind-protect (funcall fn l c s)
        (close c :abort t)
        (close s :abort t)))))

(defun peer-text (stream)
  (ip-protocol:ip-string (ip-protocol:ip-from-octets (deadline-stream-peer-host stream))))

(defun client-local-port (stream)
  "STREAM's local port. On ABCL a connected deadline-stream holds a
SocketChannel, which usocket's GET-LOCAL-PORT does not take (#94)."
  (let ((us (deadline-stream-socket stream)))
    #+abcl
    (let ((impl (usocket:socket us)))
      (if (java:jinstance-of-p impl "java.nio.channels.SocketChannel")
          (java:jcall "getLocalPort" (java:jcall "socket" impl))
          (usocket:get-local-port us)))
    #-abcl
    (usocket:get-local-port us)))

(deftest peer-of-accepted-and-connected-ipv4
  (call-with-peer-pair
   "127.0.0.1"
   (lambda (l c s)
     (ok (equalp #(127 0 0 1) (deadline-stream-peer-host s))
         (format nil "accepted peer host ~s" (deadline-stream-peer-host s)))
     (ok (typep (deadline-stream-peer-port s) '(integer 1 65535)))
     (ok (eql (client-local-port c)
              (deadline-stream-peer-port s))
         "accepted peer port = the client's local port")
     (ok (equalp #(127 0 0 1) (deadline-stream-peer-host c)))
     (ok (eql (socket-listener-port l) (deadline-stream-peer-port c))
         "client peer port = the listener's port")
     (ok (equal "127.0.0.1" (peer-text s)) "text form through ip-protocol"))))

(deftest peer-host-is-an-octet-vector
  (call-with-peer-pair
   "127.0.0.1"
   (lambda (l c s)
     (declare (ignore l c))
     (let ((h (deadline-stream-peer-host s)))
       (ok (typep h 'vector))
       (ok (= 4 (length h)))
       (ok (every (lambda (o) (typep o '(unsigned-byte 8))) h))))))

(deftest peer-of-accepted-ipv6
  (if (not (ipv6-loopback-p))
      (skip "no IPv6 loopback on this host")
      (call-with-peer-pair
       "::1"
       (lambda (l c s)
         (ok (equalp #(0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1) (deadline-stream-peer-host s))
             (format nil "accepted peer host ~s" (deadline-stream-peer-host s)))
         (ok (eql (socket-listener-port l) (deadline-stream-peer-port c)))
         (ok (equal "::1" (peer-text s)))
         (ok (equal "::1" (peer-text c)))))))

(deftest peer-still-answered-after-close
  (with-test-listener (l "127.0.0.1")
    (let* ((c (socket-connect "127.0.0.1" (socket-listener-port l) :connect-timeout 5))
           (s (socket-accept l :timeout 5))
           (port (deadline-stream-peer-port s)))
      (close c :abort t)
      (close s :abort t)
      (ok (equalp #(127 0 0 1) (deadline-stream-peer-host s)))
      (ok (eql port (deadline-stream-peer-port s))))))

(deftest peer-of-a-unix-stream-is-nil
  (let ((path (unix-temp-path)))
    (handler-case
        (with-unix-test-listener (l path)
          (let* ((c (unix-connect path :connect-timeout 5))
                 (s (socket-accept l :timeout 5)))
            (unwind-protect
                 (progn
                   (ok (null (deadline-stream-peer-host s)))
                   (ok (null (deadline-stream-peer-port s)))
                   (ok (null (deadline-stream-peer-host c)))
                   (ok (null (deadline-stream-peer-port c))))
              (close c :abort t)
              (close s :abort t))))
      (io-protocol:io-unimplemented ()
        (skip "no Unix-domain sockets on this Lisp")))))
