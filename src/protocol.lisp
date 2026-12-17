(in-package #:io-protocol)

;;;; Object streams — Gray pass-through + default prin1/read (no serdes).

(defclass object-input-stream ()
  ((underlying :initarg :underlying :reader underlying-stream)
   (symbols :initarg :symbols :initform nil :reader object-input-stream-symbols
            :documentation "Symbols READ-OBJECT may return besides NIL, T and keywords that exist.")))

(defclass object-output-stream ()
  ((underlying :initarg :underlying :reader underlying-stream)))

(defclass character-object-input-stream
    (object-input-stream trivial-gray-streams:fundamental-character-input-stream)
  ())

(defclass character-object-output-stream
    (object-output-stream trivial-gray-streams:fundamental-character-output-stream)
  ())

(defclass binary-object-input-stream
    (object-input-stream trivial-gray-streams:fundamental-binary-input-stream)
  ((pending :initform "" :accessor %binary-pending)
   (decoder :initform (encoding-protocol:make-utf-8-decoder) :reader %binary-decoder)
   (eof :initform nil :accessor %binary-eof)))

(defclass binary-object-output-stream
    (object-output-stream trivial-gray-streams:fundamental-binary-output-stream)
  ())

;;; Gray pass-through — character

(defmethod trivial-gray-streams:stream-read-char ((s character-object-input-stream))
  (read-char (underlying-stream s) nil :eof))

(defmethod trivial-gray-streams:stream-unread-char ((s character-object-input-stream) char)
  (unread-char char (underlying-stream s)))

(defmethod trivial-gray-streams:stream-listen ((s character-object-input-stream))
  (listen (underlying-stream s)))

(defmethod trivial-gray-streams:stream-write-char ((s character-object-output-stream) char)
  (write-char char (underlying-stream s)))

(defmethod trivial-gray-streams:stream-line-column ((s character-object-output-stream))
  (ignore-errors (trivial-gray-streams:stream-line-column (underlying-stream s))))

(defmethod trivial-gray-streams:stream-finish-output ((s character-object-output-stream))
  (finish-output (underlying-stream s)))

(defmethod trivial-gray-streams:stream-force-output ((s character-object-output-stream))
  (force-output (underlying-stream s)))

(defmethod close ((s object-input-stream) &key abort)
  (close (underlying-stream s) :abort abort))

(defmethod close ((s object-output-stream) &key abort)
  (close (underlying-stream s) :abort abort))

;;; Gray pass-through — binary

(defmethod stream-element-type ((s binary-object-input-stream))
  '(unsigned-byte 8))

(defmethod stream-element-type ((s binary-object-output-stream))
  '(unsigned-byte 8))

(defmethod stream-element-type ((s character-object-input-stream))
  'character)

(defmethod stream-element-type ((s character-object-output-stream))
  'character)

(defmethod trivial-gray-streams:stream-read-byte ((s binary-object-input-stream))
  (read-byte (underlying-stream s) nil :eof))

(defmethod trivial-gray-streams:stream-write-byte ((s binary-object-output-stream) byte)
  (write-byte byte (underlying-stream s)))

(defmethod trivial-gray-streams:stream-finish-output ((s binary-object-output-stream))
  (finish-output (underlying-stream s)))

(defmethod trivial-gray-streams:stream-force-output ((s binary-object-output-stream))
  (force-output (underlying-stream s)))

;;; Object I/O

(defgeneric write-object (stream object &key)
  (:documentation "Write OBJECT. Default: prin1 + space separator."))

(defgeneric read-object (stream &key)
  (:documentation "Read one object; :EOF at end of stream. Default: the safe
S-expression reader of sexp-protocol: no #., no interning. Symbols read as
NIL, T, keywords that already exist and the stream's
OBJECT-INPUT-STREAM-SYMBOLS; any other symbol, refused syntax, bad input or
input that ends inside an object signals IO-READ-ERROR."))

(defmethod write-object ((s character-object-output-stream) object &key)
  (let ((u (underlying-stream s)))
    (prin1 object u)
    (write-char #\Space u)
    object))

(defun %blank-char-p (char)
  (member char '(#\Space #\Tab #\Newline #\Return #\Page)))

(defun %skip-blank (in)
  "Skip whitespace and ; comments on character stream IN. → T at end of input."
  (loop
    (let ((c (peek-char nil in nil nil)))
      (cond ((null c) (return t))
            ((%blank-char-p c) (read-char in))
            ((char= c #\;) (read-line in nil nil))
            (t (return nil))))))

(defun %unknown-symbol (name keywordp)
  "Unknown-symbol policy of READ-OBJECT: a keyword that already exists, else
IO-READ-ERROR. Never interns."
  (or (and keywordp (find-symbol name :keyword))
      (error 'io-read-error
             :message (format nil "symbol ~:[~;:~]~a is not allowed" keywordp name))))

(defun %read-safe (in symbols)
  "One object from character stream IN, never interning or evaluating.
→ (values object nil), or (values nil :incomplete) when input ends inside it."
  (handler-case
      (values (sexp-protocol:safe-read-sexp in :symbols symbols
                                               :unknown-symbol #'%unknown-symbol)
              nil)
    (serdes-protocol:serdes-error (e)
      (let ((cause (serdes-protocol:serdes-error-cause e)))
        (cond ((typep cause 'end-of-file) (values nil :incomplete))
              ((typep cause 'io-error) (error cause))
              (t (error 'io-read-error :message (princ-to-string e))))))))

(defmethod read-object ((s character-object-input-stream) &key)
  (let ((in (underlying-stream s)))
    (if (%skip-blank in)
        :eof
        (multiple-value-bind (object state)
            (%read-safe in (object-input-stream-symbols s))
          (if state
              (error 'io-read-error :message "incomplete object at end of stream")
              object)))))

(defun %binary-write-text (stream text)
  (let ((octets (babel:string-to-octets text :encoding :utf-8))
        (u (underlying-stream stream)))
    (loop for b across octets do (write-byte b u))))

(defmethod write-object ((s binary-object-output-stream) object &key)
  (let ((text (with-output-to-string (o)
                (prin1 object o)
                (write-char #\Space o))))
    (%binary-write-text s text)
    object))

(defun %octet-ready-p (stream)
  "True when an octet can be read from STREAM without waiting. A stream with no
LISTEN method counts as not ready."
  (handler-case (listen stream)
    (error () nil)))

(defun %delimiter-octet-p (octet)
  "Space, tab, LF, FF, CR, ) or \": an object can end at OCTET."
  (member octet '(32 9 10 12 13 41 34)))

(defun %binary-refill (s)
  "Read octets from the underlying stream and append their text to PENDING:
at least one, then on while more are ready or until a delimiter octet (no
object can be accepted without one), at most 4096. UTF-8 sequences cut by the
chunk end complete with the next refill. Sets EOF at end of stream."
  (let ((u (underlying-stream s))
        (chunk (make-array 4096 :element-type '(unsigned-byte 8)))
        (n 0))
    (loop
      (let ((b (read-byte u nil nil)))
        (unless b
          (setf (%binary-eof s) t)
          (return))
        (setf (aref chunk n) b)
        (incf n)
        (when (or (= n (length chunk))
                  (and (%delimiter-octet-p b) (not (%octet-ready-p u))))
          (return))))
    (let ((text (encoding-protocol:utf-8-decoder-feed
                 (%binary-decoder s) chunk :end n :final (%binary-eof s))))
      (setf (%binary-pending s) (concatenate 'string (%binary-pending s) text)))))

(defun %object-ended-p (text end object)
  "True when OBJECT, read from TEXT up to END, cannot go on with more input:
text follows it, it ended at whitespace, or it is a list, vector or string
closed by its last character."
  (or (< end (length text))
      (and (plusp end)
           (let ((c (char text (1- end))))
             (or (%blank-char-p c)
                 (and (member c '(#\) #\")) (typep object '(or cons array))))))))

(defmethod read-object ((s binary-object-input-stream) &key)
  (loop
    (let ((text (%binary-pending s)))
      (with-input-from-string (in text)
        (if (%skip-blank in)
            (progn
              ;; Blanks only: drop them, unless a comment is still open.
              (unless (find #\; text)
                (setf (%binary-pending s) ""))
              (when (%binary-eof s)
                (setf (%binary-pending s) "")
                (return :eof)))
            (multiple-value-bind (object state)
                (handler-case (%read-safe in (object-input-stream-symbols s))
                  (io-read-error (e)
                    ;; A refusal of the last token may be a token cut short
                    ;; (a prefix of an allowed name): wait for the rest.
                    (if (or (%binary-eof s) (< (file-position in) (length text)))
                        (error e)
                        (values nil :incomplete))))
              (let ((end (file-position in)))
                (cond ((and (null state)
                            (or (%binary-eof s) (%object-ended-p text end object)))
                       (setf (%binary-pending s) (subseq text end))
                       (return object))
                      ((and state (%binary-eof s))
                       (error 'io-read-error
                              :message "incomplete object at end of stream")))))))
      (unless (%binary-eof s)
        (%binary-refill s)))))

;;; Factories

(defun make-object-output-stream (underlying &key (element-type 'character))
  "Wrap UNDERLYING as an object-output-stream.
ELEMENT-TYPE is CHARACTER (default) or (UNSIGNED-BYTE 8)."
  (cond
    ((subtypep element-type 'character)
     (make-instance 'character-object-output-stream :underlying underlying))
    ((equal element-type '(unsigned-byte 8))
     (make-instance 'binary-object-output-stream :underlying underlying))
    (t
     (error 'io-error
            :message (format nil "unsupported element-type ~S" element-type)))))

(defun make-object-input-stream (underlying &key (element-type 'character) symbols)
  "Wrap UNDERLYING as an object-input-stream. SYMBOLS: the symbols READ-OBJECT
may return besides NIL, T and keywords that already exist."
  (cond
    ((subtypep element-type 'character)
     (make-instance 'character-object-input-stream :underlying underlying
                                                   :symbols symbols))
    ((equal element-type '(unsigned-byte 8))
     (make-instance 'binary-object-input-stream :underlying underlying
                                                :symbols symbols))
    (t
     (error 'io-error
            :message (format nil "unsupported element-type ~S" element-type)))))
