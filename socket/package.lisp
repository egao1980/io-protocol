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
   ;; listeners
   #:socket-listener
   #:socket-listen
   #:socket-accept
   #:close-listener
   #:with-listener
   #:open-listener-p
   #:socket-listener-socket
   #:socket-listener-fd
   #:socket-listener-host
   #:socket-listener-port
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
   #:io-accept-timeout
   #:io-socket-error
   #:io-socket-error-code
   #:io-socket-error-cause
   #:extend-deadline
   #:deadline-stream-shutdown
   #:tls-stream
   #:wrap-tls
   #:tls-stream-raw
   #:tls-stream-ssl-stream
   #:tls-accept))

(in-package #:io-socket)
