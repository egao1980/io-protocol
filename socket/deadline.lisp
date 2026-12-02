(in-package #:io-socket)

;;;; Absolute deadlines. *IO-DEADLINE* is an internal-real-time; NIL means none.
;;;; Every wait of a DEADLINE-STREAM ends at the earlier of its idle window and
;;;; *IO-DEADLINE*. On SBCL WITH-IO-DEADLINE also binds SB-SYS:WITH-DEADLINE, so
;;;; waits inside SBCL itself (cl+ssl's socket BIO, mutexes) are bounded too.

(defvar *io-deadline* nil
  "Absolute deadline (an INTERNAL-REAL-TIME) for every deadline-stream wait in
this thread, or NIL. Bind it with WITH-IO-DEADLINE.")

(defvar *io-deadline-seconds* nil
  "The seconds given to the WITH-IO-DEADLINE that set *IO-DEADLINE*.")

(declaim (inline %now %seconds->ticks %ticks->seconds))

(defun %now ()
  (get-internal-real-time))

(defun %seconds->ticks (seconds)
  (round (* seconds internal-time-units-per-second)))

(defun %ticks->seconds (ticks)
  (/ (float ticks 1d0) internal-time-units-per-second))

(defun io-deadline-remaining ()
  "Seconds left before *IO-DEADLINE* (0 when passed), or NIL without one."
  (and *io-deadline*
       (max 0d0 (%ticks->seconds (- *io-deadline* (%now))))))

(defun %earliest (a b)
  "The earlier of two absolute times, either of which may be NIL."
  (cond ((null a) b)
        ((null b) a)
        (t (min a b))))

(defun %extend-io-deadline (seconds)
  "Move the innermost *IO-DEADLINE* (and SBCL's deadline, when one is pending)
to SECONDS from now."
  (setf *io-deadline* (+ (%now) (%seconds->ticks seconds))
        *io-deadline-seconds* seconds)
  #+sbcl
  (when sb-impl::*deadline*
    ;; SBCL 2.5+: a DEADLINE struct; older releases kept the internal time.
    (setf sb-impl::*deadline*
          (if (integerp sb-impl::*deadline*)
              *io-deadline*
              (sb-impl::make-deadline *io-deadline* seconds)))))

#+sbcl
(defun %translate-sbcl-deadline (condition)
  "SB-SYS:DEADLINE-TIMEOUT reached while *IO-DEADLINE* has passed → IO-TIMEOUT.
A deadline someone else set (an outer SB-SYS:WITH-DEADLINE) is declined."
  (when (and *io-deadline* (>= (%now) *io-deadline*))
    (restart-case
        (error 'io-timeout :operation :wait :seconds *io-deadline-seconds*)
      (extend-deadline (seconds)
        :report "Extend the IO deadline by a number of seconds."
        :interactive (lambda ()
                       (format *query-io* "Seconds: ")
                       (force-output *query-io*)
                       (list (read *query-io*)))
        (%extend-io-deadline seconds)
        (let ((defer (find-restart 'sb-sys:defer-deadline condition)))
          (when defer
            (invoke-restart defer seconds)))))))

(defun call-with-io-deadline (seconds thunk)
  "Call THUNK with *IO-DEADLINE* at most SECONDS from now. A nested call never
extends an outer deadline: the earliest wins."
  (check-type seconds (real 0))
  (let* ((new (+ (%now) (%seconds->ticks seconds)))
         (keep (and *io-deadline* (<= *io-deadline* new)))
         (*io-deadline* (if keep *io-deadline* new))
         (*io-deadline-seconds* (if keep *io-deadline-seconds* seconds)))
    #+sbcl
    (handler-bind ((sb-sys:deadline-timeout #'%translate-sbcl-deadline))
      (sb-sys:with-deadline (:seconds (io-deadline-remaining))
        (funcall thunk)))
    #-sbcl
    (funcall thunk)))

(defmacro with-io-deadline ((seconds) &body body)
  "Run BODY with an absolute IO deadline SECONDS from now (see *IO-DEADLINE*).
Deadline-stream waits past it signal IO-TIMEOUT subclasses; on SBCL other
deadline-aware waits (cl+ssl over a raw descriptor) signal IO-TIMEOUT with
operation :WAIT. Both offer the EXTEND-DEADLINE restart."
  `(call-with-io-deadline ,seconds (lambda () ,@body)))
