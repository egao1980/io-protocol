(in-package #:io-socket/tests)

;;; io-protocol#20: UDP. Loopback only, IPv4 and IPv6 (skipped without ::1).
;;; Every thread join has a deadline (JOIN-WITHIN).

(defmacro with-udp ((var &rest keys) &body body)
  `(let ((,var (udp-open ,@keys)))
     (unwind-protect (progn ,@body)
       (udp-close ,var))))

(defun bytes (&rest octets)
  (make-array (length octets) :element-type '(unsigned-byte 8) :initial-contents octets))

(defun udp-round-trip (host family)
  (with-udp (a :host host :read-timeout 5)
    (with-udp (b :host host :read-timeout 5)
      (ok (= family (length (udp-socket-local-host a))))
      (ok (plusp (udp-socket-local-port a)) "ephemeral port")
      (ok (= 3 (udp-send b (bytes 1 2 3) :host host :port (udp-socket-local-port a))))
      (let ((buf (octets 10)))
        (multiple-value-bind (n from-host from-port size) (udp-receive a buf)
          (ok (= 3 n))
          (ok (= 3 size))
          (ok (equalp #(1 2 3) (subseq buf 0 3)))
          (ok (= (udp-socket-local-port b) from-port) "source port")
          (ok (= family (length from-host)))
          ;; and back to where it came from
          (udp-send a (bytes 9) :host from-host :port from-port)
          (multiple-value-bind (n2 h2 p2) (udp-receive b buf)
            (declare (ignore h2))
            (ok (= 1 n2))
            (ok (= 9 (aref buf 0)))
            (ok (= (udp-socket-local-port a) p2))))))))

(deftest udp-round-trip-ipv4
  (udp-round-trip "127.0.0.1" 4))

(deftest udp-round-trip-ipv6
  (if (ipv6-loopback-p)
      (udp-round-trip "::1" 16)
      (skip "no IPv6 loopback on this host")))

(deftest udp-receive-takes-each-datagram-once
  (with-udp (a :host "127.0.0.1" :read-timeout 2)
    (with-udp (b :host "127.0.0.1" :read-timeout 2)
      (let ((sizes '(20 45 300)))
        (dolist (k sizes)
          (udp-send b (octets k) :host "127.0.0.1" :port (udp-socket-local-port a)))
        (ok (equal sizes (loop repeat 3 collect (udp-receive a (octets 1000))))
            "one datagram per receive, in order")))))

(deftest udp-receive-times-out
  (with-udp (a :host "127.0.0.1" :read-timeout 0.5)
    (multiple-value-bind (r secs) (timed (udp-receive a (octets 10)))
      (ok (typep r 'io-read-timeout) (format nil "~a" r))
      (ok (typep r 'io-protocol:io-error))
      (ok (eql 0.5 (io-timeout-seconds r)))
      (ok (<= 0.45 secs (+ 0.5 *slack*)) (format nil "~,3f s" secs)))
    (multiple-value-bind (r secs) (timed (with-io-deadline (0.3) (udp-receive a (octets 10))))
      (ok (typep r 'io-read-timeout) "bounded by *io-deadline* too")
      (ok (eql 0.3 (io-timeout-seconds r)))
      (ok (<= 0.25 secs (+ 0.3 *slack*)) (format nil "~,3f s" secs)))))

(deftest udp-receive-extend-deadline
  (with-udp (a :host "127.0.0.1" :read-timeout 0.3)
    (with-udp (b :host "127.0.0.1")
      (let* ((port (udp-socket-local-port a))
             (sender (spawn "late udp sender"
                            (lambda ()
                              (sleep 0.6)
                              (udp-send b (bytes 4) :host "127.0.0.1" :port port))))
             (extended 0)
             (buf (octets 4)))
        (let ((n (handler-bind ((io-read-timeout (lambda (c)
                                                   (incf extended)
                                                   (extend-deadline 2 c))))
                   (udp-receive a buf))))
          (ok (eql 1 n))
          (ok (= 1 extended))
          (ok (eql 1 (join-within sender 5))))))))

(deftest udp-oversized-datagram-is-truncated
  (with-udp (a :host "127.0.0.1" :read-timeout 5)
    (with-udp (b :host "127.0.0.1")
      (udp-send b (octets 1000 7) :host "127.0.0.1" :port (udp-socket-local-port a))
      (let ((buf (octets 100)))
        (multiple-value-bind (n host port size) (udp-receive a buf)
          (declare (ignore host port))
          (ok (= 100 n) "fills the buffer")
          (ok (= 1000 size) "reports the datagram's size")
          (ok (= 7 (aref buf 99))))))))

(deftest udp-send-too-large-is-a-socket-error
  (with-udp (b :host "127.0.0.1")
    (let ((r (handler-case (udp-send b (octets 70000) :host "127.0.0.1" :port 9)
               (error (e) e))))
      (ok (typep r 'io-socket-error) (format nil "~a" r))
      (ok (integerp (io-socket-error-code r)) (format nil "code ~a" (io-socket-error-code r))))))

(deftest udp-connected
  (with-udp (a :host "127.0.0.1" :read-timeout 5)
    (with-udp (c :host "127.0.0.1")
      (let ((port (udp-socket-local-port a)))
        (with-udp (b :host "127.0.0.1" :connect-host "127.0.0.1" :connect-port port
                     :read-timeout 5)
          (ok (= 2 (udp-send b (bytes 5 6))) "send needs no address")
          (let ((buf (octets 10)))
            (multiple-value-bind (n h p) (udp-receive a buf)
              (declare (ignore h))
              (ok (= 2 n))
              (ok (= p (udp-socket-local-port b)))
              ;; B is connected to A: a datagram from C never reaches it
              (udp-send c (bytes 66) :host "127.0.0.1" :port p)
              (udp-send a (bytes 77) :host "127.0.0.1" :port p)
              (multiple-value-bind (n2 h2 p2) (udp-receive b buf)
                (declare (ignore h2))
                (ok (= 1 n2))
                (ok (= 77 (aref buf 0)) "only the peer's datagram")
                (ok (= port p2))))))))))

(deftest udp-connect-later
  (with-udp (a :host "127.0.0.1" :read-timeout 5)
    (with-udp (b :host "127.0.0.1")
      (udp-connect b "127.0.0.1" (udp-socket-local-port a))
      (udp-send b (bytes 1))
      (ok (= 1 (udp-receive a (octets 4)))))))

(deftest udp-send-without-address-unconnected-is-an-error
  (with-udp (b :host "127.0.0.1")
    (ok (signals (udp-send b (bytes 1)) 'io-socket-error))))

(deftest udp-close-wakes-a-receiver
  (let* ((a (udp-open :host "127.0.0.1"))
         (task (spawn "blocked udp receiver"
                      (lambda () (list :returned (udp-receive a (octets 10)))))))
    (sleep 0.3)
    (ok (eq :running (second task)) "receive is waiting")
    (let ((start (now)))
      (udp-close a)
      (let ((r (join-within task 3))
            (woke (- (now) start)))
        (ok (equal '(:returned nil) r) (format nil "receive → ~s" r))
        (ok (< woke 0.45) (format nil "receiver left after ~,3f s" woke))))
    (ok (null (udp-receive a (octets 10))) "receive after close → NIL")
    (ok (signals (udp-send a (bytes 1) :host "127.0.0.1" :port 9) 'io-socket-error))
    (ok (eq t (udp-close a)) "close is idempotent")))

(deftest udp-close-wakes-a-connected-receiver
  (with-udp (a :host "127.0.0.1")
    (let* ((b (udp-open :host "127.0.0.1" :connect-host "127.0.0.1"
                        :connect-port (udp-socket-local-port a)))
           (task (spawn "blocked connected receiver"
                        (lambda () (list :returned (udp-receive b (octets 10)))))))
      (sleep 0.3)
      (udp-close b)
      (ok (equal '(:returned nil) (join-within task 3))))))

(deftest udp-broadcast-option
  (with-udp (a :host "127.0.0.1")
    (ng (udp-broadcast a))
    (setf (udp-broadcast a) t)
    (ok (udp-broadcast a)))
  (with-udp (b :host "127.0.0.1" :broadcast t)
    (ok (udp-broadcast b))))

(deftest udp-multicast-ipv4-on-loopback
  (with-udp (r :host "0.0.0.0" :reuse-address t :read-timeout 2)
    (let ((group "239.255.42.99")
          (port (udp-socket-local-port r)))
      ;; io-protocol#39: every Lisp joins; only the host may refuse
      (let ((joined (handler-case (progn (udp-join-group r group :interface "127.0.0.1") t)
                      (io-socket-error (e) (format nil "~a" e)))))
        (if (not (eq joined t))
            (skip (format nil "no multicast on loopback: ~a" joined))
            (with-udp (s :host "127.0.0.1")
              (udp-set-multicast s :interface "127.0.0.1" :loop t :ttl 1)
              (udp-send s (bytes 42) :host group :port port)
              (let ((r2 (handler-case (udp-receive r (octets 4))
                          (io-read-timeout () :timeout))))
                (if (eq r2 :timeout)
                    (skip "joined, but this host routes no multicast over loopback")
                    (ok (eql 1 r2) "group datagram arrived")))
              (ok (null (udp-leave-group r group :interface "127.0.0.1")) "leave")))))))

(deftest udp-multicast-ipv6-on-loopback
  (cond
    #+ecl ((skip "ECL UDP is IPv4 only (README, Limits)"))
    ((not (ipv6-loopback-p))
     (skip "no IPv6 loopback on this host"))
    (t
      ;; interface 1: the loopback interface's index on Linux, macOS and Windows
      (with-udp (r :host "::" :reuse-address t :read-timeout 2)
        (let* ((group "ff02::4242:1")
               (joined (handler-case (progn (udp-join-group r group :interface 1) t)
                         (io-socket-error (e) (format nil "~a" e)))))
          (if (not (eq joined t))
              (skip (format nil "no IPv6 multicast on loopback: ~a" joined))
              (with-udp (s :host "::1")
                (udp-set-multicast s :interface 1 :loop t :ttl 1)
                (let ((sent (handler-case (udp-send s (bytes 43) :host group
                                                                 :port (udp-socket-local-port r))
                              (io-socket-error (e) (format nil "~a" e)))))
                  (if (not (eql 1 sent))
                      (skip (format nil "joined, cannot send to the group here: ~a" sent))
                      (let ((r2 (handler-case (udp-receive r (octets 4))
                                  (io-read-timeout () :timeout))))
                        (if (eq r2 :timeout)
                            (skip "joined, but this host routes no IPv6 multicast over loopback")
                            (ok (eql 1 r2) "group datagram arrived")))))
                (ok (null (udp-leave-group r group :interface 1)) "leave"))))))))

(deftest udp-multicast-option-table-covers-both-families
  ;; io-protocol#86: every option has an IPv4 and an IPv6 row, a number on this
  ;; platform, a name and an encoding; the outgoing ones a java.net name.
  (let ((rows io-socket::*multicast-options*))
    (dolist (option '(:interface :ttl :loop :join :leave))
      (dolist (family '(:ipv4 :ipv6))
        (let ((row (find-if (lambda (r) (and (eq (first r) option) (eq (second r) family))) rows)))
          (ok row (format nil "~s ~s has a row" option family))
          (when row
            (destructuring-bind (o f level number name encoding java) row
              (declare (ignore o f))
              (ok (member level '(0 41)))
              (ok (typep number '(integer 1 255)))
              (ok (stringp name))
              (ok (member encoding '(:u32 :v4-address :int-or-octet :mreq :mreq6)))
              (ok (if (member option '(:join :leave)) (null java) (stringp java))
                  (format nil "~s java ~s" option java)))))))
    (ok (= 10 (length rows)))))

(deftest udp-open-on-a-busy-port-is-a-socket-error
  (with-udp (a :host "127.0.0.1")
    (ok (signals (udp-open :host "127.0.0.1" :port (udp-socket-local-port a))
            'io-socket-error))))

(deftest udp-reuse-address-lets-two-receivers-bind
  ;; io-protocol#97: SO_REUSEADDR is set before bind on every Lisp. BSD shares
  ;; a unicast port only with SO_REUSEPORT, so a group address there; Windows
  ;; binds no group address, so the wildcard.
  (let ((host #+(or win32 windows) "0.0.0.0" #-(or win32 windows) "239.255.0.97"))
    (with-udp (a :host host :reuse-address t)
      (let ((b (handler-case (udp-open :host host :port (udp-socket-local-port a)
                                       :reuse-address t)
                 (error (e) e))))
        (ok (typep b 'udp-socket) (format nil "~a" b))
        (when (typep b 'udp-socket)
          (ok (= (udp-socket-local-port a) (udp-socket-local-port b)))
          (udp-close b))))))
