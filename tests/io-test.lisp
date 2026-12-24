(in-package #:io-protocol/tests)

(deftest character-round-trip
  (let ((raw (with-output-to-string (o)
               (let ((out (make-object-output-stream o)))
                 (write-object out '(:a 1))
                 (write-object out "hi")))))
    (ok (search "(:A 1)" raw))
    (with-input-from-string (i raw)
      (let ((in (make-object-input-stream i)))
        (ok (equal '(:a 1) (read-object in)))
        (ok (string= "hi" (read-object in)))
        (ok (eq :eof (read-object in)))))))

(deftest gray-pass-through-char
  (let* ((sink (make-string-output-stream))
         (out (make-object-output-stream sink)))
    (ok (char= #\Z (write-char #\Z out)))
    (write-object out 42)
    (ok (string= "Z42 " (get-output-stream-string sink))))
  (with-input-from-string (i "Z 99 ")
    (let ((in (make-object-input-stream i)))
      (ok (listen in))
      (let ((char (read-char in)))
        (unread-char char in)
        (ok (char= #\Z (read-char in))))
      (ok (= 99 (read-object in))))))

(defclass %column-probe (trivial-gray-streams:fundamental-character-output-stream) ())

(defmethod trivial-gray-streams:stream-write-char ((s %column-probe) char) char)

(defmethod trivial-gray-streams:stream-line-column ((s %column-probe)) 7)

(deftest line-column-of-the-stream-below
  ;; io-protocol#67: no IGNORE-ERRORS; a non-Gray stream below gives NIL
  (ok (null (trivial-gray-streams:stream-line-column
             (make-object-output-stream (make-string-output-stream)))))
  (ok (eql 7 (trivial-gray-streams:stream-line-column
              (make-object-output-stream (make-instance '%column-probe))))))

(defclass %byte-vector-output-stream
    (trivial-gray-streams:fundamental-binary-output-stream)
  ((buffer :initform (make-array 0 :element-type '(unsigned-byte 8)
                                 :adjustable t :fill-pointer 0)
           :accessor %buf)))

(defmethod stream-element-type ((s %byte-vector-output-stream))
  '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-write-byte ((s %byte-vector-output-stream) byte)
  (vector-push-extend byte (%buf s))
  byte)

(defclass %byte-vector-input-stream
    (trivial-gray-streams:fundamental-binary-input-stream)
  ((buffer :initarg :buffer :reader %buf)
   (pos :initform 0 :accessor %pos)))

(defmethod stream-element-type ((s %byte-vector-input-stream))
  '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-read-byte ((s %byte-vector-input-stream))
  (if (>= (%pos s) (length (%buf s)))
      :eof
      (prog1 (aref (%buf s) (%pos s))
        (incf (%pos s)))))

(defmethod trivial-gray-streams:stream-read-sequence
    ((s %byte-vector-input-stream) seq start end &key)
  (loop for i from start below end
        for b = (trivial-gray-streams:stream-read-byte s)
        until (eq b :eof)
        do (setf (aref seq i) b)
        finally (return i)))

(defclass flush-probe (trivial-gray-streams:fundamental-output-stream)
  ((calls :initform nil :accessor flush-calls)))

(defmethod trivial-gray-streams:stream-finish-output ((s flush-probe))
  (push :finish (flush-calls s))
  nil)

(defmethod trivial-gray-streams:stream-force-output ((s flush-probe))
  (push :force (flush-calls s))
  nil)

(deftest gray-output-forwarding
  (dolist (type '(character (unsigned-byte 8)))
    (let* ((sink (make-instance 'flush-probe))
           (out (make-object-output-stream sink :element-type type)))
      (force-output out)
      (finish-output out)
      (ok (equal '(:finish :force) (flush-calls sink))))))

(deftest gray-pass-through-byte
  (let* ((sink (make-instance '%byte-vector-output-stream))
         (out (make-object-output-stream sink :element-type '(unsigned-byte 8))))
    (ok (= 255 (write-byte 255 out)))
    (ok (equalp #(255) (%buf sink)))))

(deftest binary-round-trip
  (let ((sink (make-instance '%byte-vector-output-stream)))
    (let ((out (make-object-output-stream sink :element-type '(unsigned-byte 8))))
      (write-object out '(:x 2))
      (write-object out 7))
    (let* ((bytes (copy-seq (%buf sink)))
           (src (make-instance '%byte-vector-input-stream :buffer bytes))
           (in (make-object-input-stream src :element-type '(unsigned-byte 8))))
      (ok (equal '(:x 2) (read-object in)))
      (ok (= 7 (read-object in)))
      (ok (eq :eof (read-object in))))))

(defclass %unimplemented-out (character-object-output-stream) ())

(defmethod write-object ((s %unimplemented-out) object &key)
  (declare (ignore object))
  (error 'io-unimplemented :message "disabled"))

(deftest unimplemented-signals
  (ok (signals (write-object (make-instance '%unimplemented-out
                                            :underlying (make-string-output-stream))
                             1)
               'io-unimplemented)))

;;; io-protocol#45: no #. and no interning

(defvar *evaluated* nil)

(defun %octets (text)
  (coerce (babel:string-to-octets text :encoding :utf-8)
          '(vector (unsigned-byte 8))))

(defun %binary-in (text &key symbols (class '%byte-vector-input-stream))
  (make-object-input-stream (make-instance class :buffer (%octets text))
                            :element-type '(unsigned-byte 8) :symbols symbols))

(defun %char-in (text &key symbols)
  (make-object-input-stream (make-string-input-stream text) :symbols symbols))

(deftest read-eval-is-refused
  (dolist (make (list #'%char-in #'%binary-in))
    (setf *evaluated* nil)
    (ok (signals (read-object (funcall make "#.(error \"x\") ")) 'io-read-error))
    (ok (signals (read-object (funcall make "#.(setf io-protocol/tests::*evaluated* t) "))
                 'io-read-error))
    (ok (null *evaluated*))))

(deftest symbols-are-not-interned
  (dolist (make (list #'%char-in #'%binary-in))
    (ok (signals (read-object (funcall make "io-protocol::zzz-attacker-sym-45 "))
                 'io-read-error))
    (ok (signals (read-object (funcall make "zzz-attacker-sym-45 ")) 'io-read-error))
    (ok (signals (read-object (funcall make ":zzz-attacker-kw-45 ")) 'io-read-error))
    (ok (null (find-symbol "ZZZ-ATTACKER-SYM-45" :io-protocol)))
    (ok (null (find-symbol "ZZZ-ATTACKER-SYM-45" :cl-user)))
    (ok (null (find-symbol "ZZZ-ATTACKER-KW-45" :keyword)))))

(deftest allowed-symbols-and-existing-keywords
  (dolist (make (list #'%char-in #'%binary-in))
    (let ((in (funcall make "(:a nil t allowed-sym) ; note" :symbols '(allowed-sym))))
      (ok (equal '(:a nil t allowed-sym) (read-object in)))
      (ok (eq :eof (read-object in))))))

(deftest-parametrize object-reader-boundaries
    ((make-input) :ids ("character" "binary")
     (#'%char-in)
     (#'%binary-in))
  (let ((in (funcall make-input "(1) #| outer #| inner |# |# nil #| done |#")))
    (ok (equal '(1) (read-object in)))
    (ok (null (read-object in)))
    (ok (eq :eof (read-object in))))
  (dolist (bad (list "#| unfinished" "#3000000(0)" (make-string 10001 :initial-element #\1)))
    (ok (signals (read-object (funcall make-input bad)) 'io-read-error))))

(deftest incomplete-object-at-eof-is-a-read-error
  (dolist (make (list #'%char-in #'%binary-in))
    (ok (signals (read-object (funcall make "(1 2")) 'io-read-error))))

;;; io-protocol#47: binary refill boundaries and blocking

(defun %spaces-then (n text)
  (concatenate 'string (make-string n :initial-element #\Space) text))

(defun %read-all (in)
  (loop for x = (read-object in)
        collect x
        until (eq x :eof)))

(deftest binary-token-across-a-refill
  (ok (equal '(123456 789 :eof)
             (%read-all (%binary-in (%spaces-then 4093 "123456 789 "))))))

(deftest binary-utf-8-across-a-refill
  (let ((e-acute (string (code-char 233))))
    (ok (equal (list e-acute :eof)
               (%read-all (%binary-in (%spaces-then 4094 (format nil "~s " e-acute))))))))

(defclass %trickle-input-stream (%byte-vector-input-stream) ()
  (:documentation "One octet per read; never LISTEN-ready."))

(defmethod trivial-gray-streams:stream-read-sequence
    ((s %trickle-input-stream) seq start end &key)
  (let ((b (if (< start end) (trivial-gray-streams:stream-read-byte s) :eof)))
    (if (eq b :eof)
        start
        (progn (setf (aref seq start) b) (1+ start)))))

(defmethod trivial-gray-streams:stream-listen ((s %trickle-input-stream))
  nil)

(defclass %live-input-stream (%byte-vector-input-stream) ()
  (:documentation "A peer that sent BUFFER and waits: a read past it is an error."))

(defmethod trivial-gray-streams:stream-read-byte ((s %live-input-stream))
  (if (>= (%pos s) (length (%buf s)))
      (error "read past the octets sent: would block")
      (call-next-method)))

(defmethod trivial-gray-streams:stream-listen ((s %live-input-stream))
  (< (%pos s) (length (%buf s))))

(deftest binary-one-octet-per-read
  (let ((e-acute (string (code-char 233))))
    (ok (equal (list '(:a 1) 123456 e-acute :eof)
               (%read-all (%binary-in (format nil "(:a 1) 123456 ~s " e-acute)
                                      :class '%trickle-input-stream))))))

(deftest binary-reader-keeps-lookahead
  (let ((in (%binary-in "42(1)()#| done |#" :class '%trickle-input-stream)))
    (ok (equal '(42 (1) nil :eof) (%read-all in))))
  (let* ((source (make-instance '%byte-vector-input-stream
                                :buffer #(34 226 34 32 49)))
         (in (make-object-input-stream source :element-type '(unsigned-byte 8))))
    ;; An incomplete UTF-8 sequence must not swallow the closing quote.
    (ok (string= (string (code-char #xfffd)) (read-object in)))
    (ok (= 1 (read-object in)))))

(deftest binary-large-list-one-byte-at-a-time
  (let* ((count 10000)
         (text (with-output-to-string (out)
                 (write-char #\( out)
                 (dotimes (i count) (write-string "1 " out))
                 (write-char #\) out)))
         (in (%binary-in text :class '%trickle-input-stream))
         (start (get-internal-real-time))
         (values (read-object in)))
    (ok (= count (length values)))
    (ok (every (lambda (value) (eql 1 value)) values))
    (ok (< (- (get-internal-real-time) start) (* 5 internal-time-units-per-second)))
    (ok (eq :eof (read-object in)))))

(deftest binary-read-returns-with-what-was-sent
  (let ((in (%binary-in "(:a 1) (:b 2)" :class '%live-input-stream)))
    (ok (equal '(:a 1) (read-object in)))
    (ok (equal '(:b 2) (read-object in)))))
