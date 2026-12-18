(defsystem "io-protocol"
  :version "0.3.2"
  :description "CLOS object streams for cl-stack — ObjectInput/Output: prin1 out, safe read in (no #., no interning)"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ("trivial-gray-streams" "babel"
               (:version "encoding-protocol" "0.12.3")
               (:version "serdes-protocol" "0.5.0")
               (:version "sexp-protocol" "0.9.0"))

  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "protocol"))
  :in-order-to ((test-op (test-op "io-protocol/tests"))))

(defsystem "io-protocol/tests"
  :depends-on ("io-protocol" "babel" "rove")
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "io-test"))
  :perform (test-op (o c)
                    (unless (symbol-call :rove :run c)
                      (error "tests failed for ~A" (component-name c)))))
