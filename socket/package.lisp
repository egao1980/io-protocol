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
   #:socket-listener-path
   ;; Unix-domain sockets
   #:unix-connect
   #:unix-listen
   #:with-unix-listener
   #:socket-peer-credentials
   ;; Windows named pipes
   #:pipe-connect
   #:pipe-listen
   #:pipe-listener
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
   #:with-tls-io
   #:tls-stream
   #:wrap-tls
   #:tls-stream-raw
   #:tls-stream-ssl-stream
   #:tls-accept
   #:tls-stream-ragged-eof-p
   #:tls-stream-info
   #:*tls-strict-eof*
   #:tls-error
   #:tls-io-error
   #:tls-ragged-eof-error
   #:tls-handshake-error
   ;; UDP
   #:udp-socket
   #:udp-open
   #:udp-connect
   #:udp-send
   #:udp-receive
   #:udp-close
   #:with-udp-socket
   #:udp-socket-open-p
   #:udp-socket-connected-p
   #:udp-socket-socket
   #:udp-socket-fd
   #:udp-socket-local-host
   #:udp-socket-local-port
   #:udp-socket-read-timeout
   #:udp-socket-write-timeout
   #:udp-broadcast
   #:udp-join-group
   #:udp-leave-group
   #:udp-set-multicast
   #:tls-close-notify
   #:deadline-stream-peer-host
   #:deadline-stream-peer-port
   #:wrap-tls-client
   #:tls-connect
   #:wrap-tls-server
   #:with-io-cancel
   #:call-with-io-cancel))

(in-package #:io-socket)
