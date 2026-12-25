(in-package #:io-socket/tests)

;;; io-protocol#46, #48: host names, address literals and resolver failures.
;;; The resolver is stubbed: no name lookup leaves the machine.

(defun call-with-resolver (resolver fn)
  "Call FN with USOCKET:GET-HOSTS-BY-NAME replaced by RESOLVER."
  (let ((old (fdefinition 'usocket:get-hosts-by-name)))
    (unwind-protect
         (progn (setf (fdefinition 'usocket:get-hosts-by-name) resolver)
                (funcall fn))
      (setf (fdefinition 'usocket:get-hosts-by-name) old))))

(defmacro with-resolver ((resolver) &body body)
  `(call-with-resolver ,resolver (lambda () ,@body)))

(defun unknown-host-resolver (name)
  (error 'usocket:ns-host-not-found-error :host-or-ip name))

(deftest host-names-of-4-and-16-characters-are-resolved
  (let ((asked '())
        (l (listener)))
    (unwind-protect
         (with-resolver ((lambda (name)
                           (push name asked)
                           (list (coerce #(127 0 0 1) '(vector (unsigned-byte 8))))))
           (dolist (name '("abcd" "abcdefghijklmnop"))
             (let ((r (timed (let ((s (socket-connect name (listener-port l)
                                                      :connect-timeout 5)))
                               (close s :abort t)
                               :connected))))
               (ok (eq :connected r) (format nil "~a: ~a" name r)))))
      (usocket:socket-close l))
    (ok (equal '("abcd" "abcdefghijklmnop")
               ;; Outside SBCL, CCL and ECL io-socket hands usocket the resolved
               ;; address as text; usocket may look that literal up again (Miser
               ;; does). Only the names matter here (io-protocol#77).
               (remove-if (lambda (name)
                            (or (find #\: name)
                                (every (lambda (c) (or (digit-char-p c) (char= c #\.))) name)))
                          (reverse asked)))
        (format nil "lookups: ~s" (reverse asked)))))

(deftest bad-address-literals-are-socket-errors
  (with-resolver (#'unknown-host-resolver)
    (dolist (host (list "1.2.3.999" "1..2.3" "1:2:3"
                        (format nil "~c.0.0.1" (code-char #x661))))
      (let ((r (timed (socket-connect host 9 :connect-timeout 1))))
        (ok (typep r 'io-socket-error) (format nil "~s: ~a" host r))))))

(deftest unknown-host-is-a-socket-error
  ;; io-protocol#85: one message for every call, from %RESOLVE
  (with-resolver (#'unknown-host-resolver)
    (dolist (call (list (lambda () (socket-connect "no-such-host.test" 9 :connect-timeout 1))
                        (lambda () (socket-listen "no-such-host.test" 0))
                        (lambda () (udp-open :host "no-such-host.test"))
                        (lambda () (udp-open :connect-host "no-such-host.test" :connect-port 9))))
      (let ((r (timed (funcall call))))
        (ok (typep r 'io-socket-error) (format nil "~a" r))
        (ok (and (typep r 'io-socket-error)
                 (typep (io-socket-error-cause r) 'usocket:ns-error)))
        (ok (and (typep r 'io-socket-error)
                 (search "cannot resolve no-such-host.test" (princ-to-string r)))
            (format nil "message: ~a" r))))))
