(in-package #:io-socket/tests)

;;; TLS: cl+ssl gets the raw descriptor of a deadline-stream (socket BIO), and
;;; WITH-IO-DEADLINE bounds its waits (SB-SYS:WITH-DEADLINE underneath).

(defun tls-ready-p ()
  "→ T, or a reason string when cl+ssl cannot work here."
  (handler-case
      (progn (cl-stack-ssl:ensure-ssl) t)
    (error (e) (format nil "cl+ssl not usable: ~a" e))))

(deftest tls-handshake-against-deaf-listener-is-bounded
  (let ((ready (tls-ready-p)))
    (cond
      ((not (eq ready t)) (skip ready))
      #-sbcl
      (t (skip "WITH-IO-DEADLINE bounds foreign waits on SBCL only"))
      #+sbcl
      (t
       (with-peer (port) #'deaf-peer
         (with-stream (s port)
           (multiple-value-bind (r secs)
               (timed (with-io-deadline (1)
                        (cl+ssl:make-ssl-client-stream (deadline-stream-fd s)
                                                       :hostname "localhost"
                                                       :verify nil)))
             (ok (typep r 'io-timeout) (format nil "~a" r))
             (ok (typep r 'io-protocol:io-error))
             (ok (<= 0.9 secs (+ 1 *slack*)) (format nil "~,3f s" secs)))))))))
