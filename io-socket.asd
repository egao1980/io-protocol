(defsystem "io-socket"
  :version "0.11.0"
  :description "Deadline-bounded binary socket streams for cl-stack: idle timeouts, absolute deadlines, io-protocol conditions"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "io-protocol" "0.3.0") (:version "ip-protocol" "0.2.1")
               "usocket" "trivial-gray-streams" "babel")
  :serial t
  :pathname "socket"
  :components ((:file "package")
               (:file "internals")
               (:file "conditions")
               (:file "deadline")
               (:file "platform")
               (:file "stream")
               (:file "connect")
               (:file "listen")
               (:file "portable")
               (:file "udp")
               (:file "unix")
               (:file "pipe"))
  :in-order-to ((test-op (test-op "io-socket/tests"))))

(defsystem "io-socket/tls"
  :description "TLS-STREAM: cl+ssl over a deadline-stream, shared by a reader and a writer thread (SBCL)"
  :depends-on ("io-socket" (:version "cl-stack-ssl" "3.5.9.9") "bordeaux-threads")
  :pathname "socket"
  :components ((:file "tls")))

(defsystem "io-socket/tests"
  ;; io-socket/tls and its tests are SBCL only (README, Limits)
  :depends-on ("io-socket" (:feature :sbcl "io-socket/tls") "rove" "bordeaux-threads"
               (:feature :sbcl "cl-stack-ssl"))
  :pathname "tests/socket"
  :serial t
  :components ((:file "package")
               (:file "helpers")
               (:file "socket-test")
               (:file "tls-test" :if-feature :sbcl)
               (:file "tls-stress-test" :if-feature :sbcl)
               (:file "connect-stress-test")
               (:file "deadline-test")
               (:file "listen-test")
               (:file "tls-eof-test" :if-feature :sbcl)
               (:file "udp-test")
               (:file "ipv6-test")
               (:file "unix-test")
               (:file "pipe-test")
               (:file "resolve-test")
               (:file "object-stream-test"))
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
