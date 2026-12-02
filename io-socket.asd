(defsystem "io-socket"
  :version "0.2.1"
  :description "Deadline-bounded binary socket streams for cl-stack: idle timeouts, absolute deadlines, io-protocol conditions"
  :author "egao1980"
  :license "MIT"
  :depends-on ("io-protocol" "usocket" "trivial-gray-streams")
  :serial t
  :pathname "socket"
  :components ((:file "package")
               (:file "conditions")
               (:file "deadline")
               (:file "platform")
               (:file "stream")
               (:file "connect"))
  :in-order-to ((test-op (test-op "io-socket/tests"))))

(defsystem "io-socket/tests"
  :depends-on ("io-socket" "rove" "bordeaux-threads" "cl-stack-ssl")
  :pathname "tests/socket"
  :serial t
  :components ((:file "package")
               (:file "helpers")
               (:file "socket-test")
               (:file "tls-test")
               (:file "deadline-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))

(defsystem "io-socket/bench"
  :description "Benchmark: deadline-stream vs usocket's fd-stream (not run by test-op)"
  :depends-on ("io-socket" "bordeaux-threads")
  :pathname "bench"
  :components ((:file "bench"))
  :perform (test-op (o c)
             (symbol-call :io-socket/bench :run)))
