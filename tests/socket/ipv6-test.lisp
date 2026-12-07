(in-package #:io-socket/tests)

;;; io-protocol#41, #42: IPv6 connect failures, ECL's IPv6 as IO-UNIMPLEMENTED,
;;; and addresses as text in messages.

(defun closed-port (host)
  "A port on HOST that nobody listens on: a listener's, closed again."
  (let ((l (socket-listen host 0)))
    (prog1 (socket-listener-port l)
      (close-listener l))))

(defun text-address-p (condition address)
  "True when CONDITION's report names ADDRESS as text, no octet vector."
  (let ((text (princ-to-string condition)))
    (and (search address text) (not (search "#(" text)))))

(deftest connect-refused-ipv4-names-the-address-as-text
  (let ((r (timed (socket-connect "127.0.0.1" (closed-port "127.0.0.1") :connect-timeout 5))))
    (ok (typep r 'io-socket-error) (format nil "~a" r))
    (ok (text-address-p r "127.0.0.1") (format nil "~a" r))))

(deftest udp-bind-failure-names-the-address-as-text
  (with-udp (a :host "127.0.0.1")
    (let ((r (timed (udp-open :host "127.0.0.1" :port (udp-socket-local-port a)))))
      (ok (typep r 'io-socket-error) (format nil "~a" r))
      (ok (text-address-p r "127.0.0.1") (format nil "~a" r)))))

(deftest connect-refused-ipv6-has-a-code
  (cond
    #+ecl ((skip "ECL: IPv6 is io-unimplemented (ecl-ipv6-is-unimplemented)"))
    ((not (ipv6-loopback-p))
     (skip "no IPv6 loopback on this host"))
    (t
     (let ((r (timed (socket-connect "::1" (closed-port "::1") :connect-timeout 5))))
       (ok (typep r 'io-socket-error) (format nil "~a" r))
       (when (typep r 'io-socket-error)
         (ok (and (integerp (io-socket-error-code r)) (plusp (io-socket-error-code r)))
             (format nil "code ~s" (io-socket-error-code r)))
         (ok (not (typep (io-socket-error-cause r) 'usocket:ns-error))
             (format nil "cause ~s" (type-of (io-socket-error-cause r))))
         (ok (text-address-p r "::1") (format nil "~a" r)))))))

(deftest ecl-ipv6-is-unimplemented
  #-ecl (skip "ECL only: elsewhere IPv6 works")
  #+ecl
  (flet ((unimplemented-p (r)
           (and (typep r 'io-protocol:io-unimplemented)
                (not (typep r 'io-socket-error)))))
    (macrolet ((check (form)
                 `(let ((r (timed ,form)))
                    (when (typep r 'udp-socket) (udp-close r))
                    (ok (unimplemented-p r) (format nil "~s → ~s ~a" ',form (type-of r) r)))))
      (check (udp-open :host "::1"))
      (check (udp-open :host "::"))
      (check (udp-open :family :ipv6))
      (check (udp-open :connect-host "::1" :connect-port 9))
      (check (socket-connect "::1" 9 :connect-timeout 2))
      (check (socket-listen "::1" 0)))))
