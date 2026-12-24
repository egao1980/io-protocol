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

(defvar *io-sbcl-deadline-seconds* nil
  "SBCL: the SECONDS of the SB-SYS deadline that WITH-IO-DEADLINE put in force
for *IO-DEADLINE*, or NIL when the SBCL deadline in force is someone else's.
SB-SYS:SIGNAL-DEADLINE copies the firing deadline's seconds into the
DEADLINE-TIMEOUT, so this identifies our deadline without reading the clock.")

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

(defun %seconds-left (end)
  "Seconds to the earlier of END (an absolute time or NIL) and *IO-DEADLINE*;
NIL when neither is set. Negative once passed."
  (let ((stop (%earliest end *io-deadline*)))
    (and stop (%ticks->seconds (- stop (%now))))))

(defun %extend-io-deadline (seconds)
  "Move the innermost *IO-DEADLINE* (and SBCL's deadline, when one is pending)
to SECONDS from now."
  (setf *io-deadline* (+ (%now) (%seconds->ticks seconds))
        *io-deadline-seconds* seconds)
  #+sbcl
  (progn
    ;; Either the struct below or SBCL's DEFER-DEADLINE restart (invoked with
    ;; the same SECONDS) carries SECONDS: the extended deadline is still ours.
    (setf *io-sbcl-deadline-seconds* seconds)
    (when sb-impl::*deadline*
      ;; SBCL 2.5+: a DEADLINE struct; older releases kept the internal time.
      (setf sb-impl::*deadline*
            (if (integerp sb-impl::*deadline*)
                *io-deadline*
                (sb-impl::make-deadline *io-deadline* seconds))))))

#+sbcl
(defun %translate-sbcl-deadline (condition)
  "SB-SYS:DEADLINE-TIMEOUT from the deadline WITH-IO-DEADLINE set → IO-TIMEOUT.
A deadline someone else set (an earlier outer or inner SB-SYS:WITH-DEADLINE)
is declined, unless *IO-DEADLINE* has passed as well."
  ;; Ownership is decided by deadline identity, not by the clock alone
  ;; (io-protocol#10). On Linux GET-INTERNAL-REAL-TIME reads
  ;; CLOCK_MONOTONIC_COARSE (one jiffy, up to 10 ms of lag), while SLEEP and
  ;; SERVE-EVENT signal the deadline right after a precise nanosleep/poll that
  ;; was clamped to it, without re-reading the clock. So SBCL can fire OUR
  ;; deadline while (%NOW) is still a tick or a jiffy short of *IO-DEADLINE*;
  ;; a clock test then declined it and the bare DEADLINE-TIMEOUT (not an
  ;; ERROR) escaped every HANDLER-CASE ERROR. SIGNAL-DEADLINE puts the firing
  ;; deadline's seconds into the condition; CALL-WITH-IO-DEADLINE made that
  ;; deadline with a seconds value it remembers in *IO-SBCL-DEADLINE-SECONDS*,
  ;; so a match means SBCL fired the deadline we set — no tolerance to tune.
  (when (and *io-deadline*
             (or (and *io-sbcl-deadline-seconds*
                      (eql (sb-kernel::timeout-seconds condition)
                           *io-sbcl-deadline-seconds*))
                 (>= (%now) *io-deadline*)))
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
    (let ((outer sb-impl::*deadline*)
          (remaining (io-deadline-remaining)))
      (handler-bind ((sb-sys:deadline-timeout #'%translate-sbcl-deadline))
        (sb-sys:with-deadline (:seconds remaining)
          ;; WITH-DEADLINE either kept an earlier deadline already in force
          ;; (still ours only if an enclosing WITH-IO-DEADLINE set it) or bound
          ;; a new one whose seconds are REMAINING.
          (let ((*io-sbcl-deadline-seconds*
                  (if (eql sb-impl::*deadline* outer)
                      *io-sbcl-deadline-seconds*
                      remaining)))
            (funcall thunk)))))
    #-sbcl
    (funcall thunk)))

(defmacro with-io-deadline ((seconds) &body body)
  "Run BODY with an absolute IO deadline SECONDS from now (see *IO-DEADLINE*).
Deadline-stream waits past it signal IO-TIMEOUT subclasses; on SBCL other
deadline-aware waits (cl+ssl over a raw descriptor) signal IO-TIMEOUT with
operation :WAIT. Both offer the EXTEND-DEADLINE restart. The :WAIT timeout is
signalled from a handler this macro binds, so only handlers bound outside it
see that one."
  `(call-with-io-deadline ,seconds (lambda () ,@body)))
