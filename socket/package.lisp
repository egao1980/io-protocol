(defpackage #:io-socket
  (:use #:cl)
  (:nicknames #:stack-io-socket)
  (:import-from #:io-protocol #:io-error #:io-error-message)
  (:export
   ;; streams
   #:deadline-stream
   #:socket-connect
   #:wrap-socket
   #:deadline-stream-socket
   #:deadline-stream-fd
   #:deadline-stream-read-timeout
   #:deadline-stream-write-timeout
   #:wait-readable
   #:deadline-stream-buffered-input
   #:deadline-stream-pending-input
   ;; deadlines
   #:*io-deadline*
   #:with-io-deadline
   #:call-with-io-deadline
   #:io-deadline-remaining
   ;; conditions and restarts
   #:io-timeout
   #:io-timeout-operation
   #:io-timeout-seconds
   #:io-read-timeout
   #:io-write-timeout
   #:io-connect-timeout
   #:io-close-timeout
   #:io-socket-error
   #:io-socket-error-code
   #:extend-deadline
   #:deadline-stream-shutdown
   #:tls-stream
   #:wrap-tls
   #:tls-stream-raw
   #:tls-stream-ssl-stream))

(in-package #:io-socket)
