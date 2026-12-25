(in-package #:io-socket/tests)

;;; SBCL deadlines under WITH-IO-DEADLINE (io-protocol#10): SBCL may fire the
;;; deadline WITH-IO-DEADLINE set while GET-INTERNAL-REAL-TIME (a coarse clock
;;; on Linux) is still short of *IO-DEADLINE*. It must still become IO-TIMEOUT,
;;; never a bare SB-SYS:DEADLINE-TIMEOUT.

(defun outcome (thunk)
  "→ :IO-TIMEOUT, :DEADLINE-TIMEOUT, :VALUE, or the other condition."
  (handler-case (progn (funcall thunk) :value)
    (io-timeout () :io-timeout)
    #+sbcl
    (sb-sys:deadline-timeout () :deadline-timeout)
    (serious-condition (c) c)))

(defun outcomes (n thunk)
  "Run THUNK under 1–3 ms deadlines N times. → an alist (outcome . count)."
  (let ((counts '()))
    (dotimes (i n counts)
      (let* ((o (outcome (lambda ()
                           (with-io-deadline ((/ (+ 1 (random 3)) 1000))
                             (funcall thunk)))))
             (cell (assoc o counts :test #'equal)))
        (if cell (incf (cdr cell)) (push (cons o 1) counts))))))

#+sbcl
(deftest sbcl-deadline-just-short-of-io-deadline-is-translated
  ;; The deadline fires while *IO-DEADLINE* is 1 µs (and, separately, a whole
  ;; second) in the future: the condition carries our deadline's seconds.
  (dolist (ahead (list 1 internal-time-units-per-second))
    (let* ((io-socket::*io-deadline* (+ (get-internal-real-time) ahead))
           (io-socket::*io-deadline-seconds* 2)
           (io-socket::*io-sbcl-deadline-seconds* 1.999987d0)
           (r (handler-case
                  (io-socket::%translate-sbcl-deadline
                   (make-condition 'sb-sys:deadline-timeout :seconds 1.999987d0))
                (io-timeout (c) c))))
      (ok (typep r 'io-timeout) (format nil "~d tick(s) ahead: ~a" ahead r))
      (ok (and (typep r 'io-timeout) (eql 2 (io-timeout-seconds r))))))
  ;; Someone else's deadline (other seconds) before *IO-DEADLINE*: declined.
  (let ((io-socket::*io-deadline* (+ (get-internal-real-time)
                                     internal-time-units-per-second))
        (io-socket::*io-sbcl-deadline-seconds* 1.999987d0))
    (ok (null (io-socket::%translate-sbcl-deadline
               (make-condition 'sb-sys:deadline-timeout :seconds 0.5))))))

#+sbcl
(deftest waits-ending-at-the-io-deadline-only-signal-io-timeout
  (let ((n 1000))
    (let ((r (outcomes n (lambda () (sleep 1)))))
      (ok (equal r (list (cons :io-timeout n))) (format nil "sleep: ~s" r)))
    ;; cl+ssl's socket BIO waits like this on the raw descriptor.
    (with-peer (port) #'silent-peer
      (with-stream (s port)
        ;; Windows SBCL: HANDLE-LISTEN answers T when select() fails (socket_input_available
        ;; → 0), so the wait can return early on a silent peer (io-protocol#80, ~1.5 % on
        ;; a busy machine). cl+ssl then reads, gets WANT_READ and waits again: do the
        ;; same, so only the deadline ends the wait.
        (let* ((fd (deadline-stream-fd s))
               (r (outcomes n (lambda ()
                                (loop (sb-sys:wait-until-fd-usable fd :input nil nil))))))
          (ok (equal r (list (cons :io-timeout n)))
              (format nil "wait-until-fd-usable: ~s" r)))))))

#+sbcl
(deftest extend-deadline-interactively-on-an-sbcl-wait
  ;; the SBCL deadline path (%TRANSLATE-SBCL-DEADLINE) has the same prompt
  (let* ((asked 0)
         (r (outcome (lambda ()
                       (handler-bind ((io-timeout
                                        (lambda (c)
                                          (incf asked)
                                          (let ((*query-io* (query-io-from ":x 0.5")))
                                            (invoke-restart-interactively
                                             (find-restart 'extend-deadline c))))))
                         (with-io-deadline (0.2) (sleep 0.4)))))))
    (ok (eq :value r) (format nil "~s" r))
    (ok (= 1 asked))))

#+sbcl
(deftest earlier-foreign-sbcl-deadline-is-not-ours
  (ok (eq :deadline-timeout
          (outcome (lambda ()
                     (sb-sys:with-deadline (:seconds 0.05)
                       (with-io-deadline (5) (sleep 1))))))))

#+sbcl
(deftest extend-deadline-restart-on-an-sbcl-wait
  (let* ((extended 0)
         (r (outcome (lambda ()
                       (handler-bind ((io-timeout
                                        (lambda (c)
                                          (when (< (incf extended) 2)
                                            (extend-deadline 0.5 c)))))
                         (with-io-deadline (0.05) (sleep 0.2)))))))
    (ok (eq :value r) (format nil "~a" r))
    (ok (= 1 extended))))

#+sbcl
(deftest extend-deadline-handler-inside-does-not-see-a-wait-timeout
  ;; README: the :WAIT IO-TIMEOUT is signalled from io-socket's own handler,
  ;; where only handlers bound outside WITH-IO-DEADLINE are active.
  (let* ((inside 0)
         (r (outcome (lambda ()
                       (with-io-deadline (0.05)
                         (handler-bind ((io-timeout
                                          (lambda (c)
                                            (incf inside)
                                            (extend-deadline 0.5 c))))
                           (sleep 0.2)))))))
    (ok (eq :io-timeout r) (format nil "~a" r))
    (ok (= 0 inside))))
