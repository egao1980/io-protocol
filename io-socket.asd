(defsystem "io-socket"
  :version "0.15.0"
  :description "Deadline-bounded binary socket streams for cl-stack: idle timeouts, absolute deadlines, io-protocol conditions"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "io-protocol" "0.3.0") (:version "ip-protocol" "0.2.1")
               (:version "atomic-protocol" "0.2.0")
               (:version "usocket" "0.9.0.4") "trivial-gray-streams" "babel")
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
  :description "TLS over a deadline-stream: cl+ssl's Lisp BIO with io-socket timeouts, and a shared reader/writer TLS stream"
  :depends-on ("io-socket" (:version "cl-stack-ssl" "3.5.9.20") "bordeaux-threads")
  :pathname "socket"
  :components ((:file "bio") (:file "tls")))

(defsystem "io-socket/tests"
  ;; ABCL cannot load OpenSSL 3 yet (cl-stack-ssl#65).
  :depends-on ("io-socket" (:feature (:not :abcl) "io-socket/tls") (:version "rove" "0.15.1")
               (:version "rove-fixtures" "0.1.2") "bordeaux-threads")
  :pathname "tests/socket"
  :serial t
  :components ((:file "package")
               (:file "helpers")
               (:file "socket-test")
               (:file "tls-test" :if-feature (:not :abcl))
               (:file "tls-stress-test" :if-feature (:not :abcl))
               (:file "connect-stress-test")
               (:file "deadline-test")
               (:file "listen-test")
               (:file "tls-eof-test" :if-feature (:not :abcl))
               (:file "tls-client-test" :if-feature (:not :abcl))
               (:file "udp-test")
               (:file "ipv6-test")
               (:file "unix-test")
               (:file "peer-test")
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
