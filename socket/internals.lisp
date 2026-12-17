(in-package #:io-socket)

;;;; Unexported symbols of other systems that io-socket uses (io-protocol#49).
;;;; Each one breaks when usocket or the Lisp changes it, so the list is
;;;; checked when io-socket compiles and loads: a missing one fails the build,
;;;; not a connection. Kinds: :FUNCTION (fbound, macros too), :VARIABLE
;;;; (bound), :CLASS (a class or condition type). Keep it in step with the
;;;; code; the way out is an export in the owning system.

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defparameter *foreign-internals*
    '((usocket::make-stream-socket :function)
      (usocket::make-stream-server-socket :function)
      (usocket::make-datagram-socket :function)
      #+(and sbcl) (sb-bsd-sockets::socket-error-errno :function)
      #+sbcl (sb-impl::*deadline* :variable)
      #+sbcl (sb-impl::make-deadline :function)
      #+sbcl (sb-kernel::timeout-seconds :function)
      #+(and sbcl win32) (sb-bsd-sockets::with-socket-fd-and-addr :function)
      #+(and sbcl win32) (sockint::connect :function)
      #+(and sbcl win32) (sb-bsd-sockets::make-sockaddr-for :function)
      #+(and sbcl win32) (sb-bsd-sockets::free-sockaddr-for :function)
      #+(and sbcl win32) (sb-bsd-sockets::size-of-sockaddr :function)
      #+(and sbcl win32) (sb-bsd-sockets::bits-of-sockaddr :function)
      #+(and sbcl win32) (sb-bsd-sockets::socket-namestring :function)
      #+(and sbcl win32) (sb-bsd-sockets::socket-peerstring :function)
      #+(and sbcl (not win32)) (sockint::size-of-sockaddr-un :variable)
      #+ccl (ccl::%unix-file-kind :function)
      #+ccl (ccl::socket-address-family :function)
      #+ccl (ccl::input-timeout :class)
      #+ccl (ccl::output-timeout :class)
      #+ccl (ccl::process-input-wait :function)
      #+ccl (ccl::stream-device :function)
      #+ccl (ccl::socket-device :function)
      #+ccl (ccl::int-getsockopt :function)
      #+ccl (ccl::int-setsockopt :function)
      #+ccl (ccl::%stack-block :function)
      #+ccl (ccl::%get-unsigned-byte :function)
      #+ccl (ccl::%get-errno :function)
      #+ccl (ccl::%strerror :function)
      #+ccl (ccl::fd-close :function)
      #+ecl (si::file-kind :function))
    "(symbol kind) of each internal of another system that io-socket uses.")

  (let ((missing (loop for (symbol kind) in *foreign-internals*
                       unless (ecase kind
                                (:function (fboundp symbol))
                                (:variable (boundp symbol))
                                (:class (find-class symbol nil)))
                         collect symbol)))
    (when missing
      (error "io-socket: internals of other systems are gone (io-protocol#49): ~{~s~^, ~}"
             missing))))
