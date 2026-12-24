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
  ((characters :accessor %binary-characters)))

(defclass binary-object-output-stream
    (object-output-stream trivial-gray-streams:fundamental-binary-output-stream)
  ())

(defmacro define-stream-forwarders (class &body operations)
  "Each (GRAY-METHOD FUNCTION &rest ARGS) forwards ARGS followed by the
underlying stream. The Gray method takes the wrapper first."
  (let ((stream (gensym "STREAM")))
    `(progn
       ,@(loop for (method function . args) in operations
               collect `(defmethod ,method ((,stream ,class) ,@args)
                          (,function ,@args (underlying-stream ,stream)))))))

;;; Gray pass-through — character

(defmethod trivial-gray-streams:stream-read-char ((s character-object-input-stream))
  (read-char (underlying-stream s) nil :eof))

(define-stream-forwarders character-object-input-stream
  (trivial-gray-streams:stream-unread-char unread-char char)
  (trivial-gray-streams:stream-listen listen))

(define-stream-forwarders character-object-output-stream
  (trivial-gray-streams:stream-write-char write-char char)
  (trivial-gray-streams:stream-finish-output finish-output)
  (trivial-gray-streams:stream-force-output force-output))

(defmethod trivial-gray-streams:stream-line-column ((s character-object-output-stream))
  ;; a column is known only from a Gray stream below; else NIL (unknown)
  (let ((u (underlying-stream s)))
    (and (typep u 'trivial-gray-streams:fundamental-character-output-stream)
         (trivial-gray-streams:stream-line-column u))))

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

(define-stream-forwarders binary-object-output-stream
  (trivial-gray-streams:stream-write-byte write-byte byte)
  (trivial-gray-streams:stream-finish-output finish-output)
  (trivial-gray-streams:stream-force-output force-output))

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

(defun %unknown-symbol (name keywordp)
  "Unknown-symbol policy of READ-OBJECT: a keyword that already exists, else
IO-READ-ERROR. Never interns."
  (or (and keywordp (find-symbol name :keyword))
      (error 'io-read-error
             :message (format nil "symbol ~:[~;:~]~a is not allowed" keywordp name))))

(defun %read-safe (in symbols &key preserve-whitespace)
  "Read one complete object. Return :EOF at a clean end between objects."
  (handler-case
      (sexp-protocol:safe-read-sexp in :symbols symbols
                                       :unknown-symbol #'%unknown-symbol
                                       :preserve-whitespace preserve-whitespace
                                       :eof-error-p nil :eof-value :eof)
    (serdes-protocol:serdes-error (condition)
      (let ((cause (serdes-protocol:serdes-error-cause condition)))
        (typecase cause
          (io-error (error cause))
          (end-of-file
           (error 'io-read-error :message "incomplete object at end of stream"))
          (t (error 'io-read-error :message (princ-to-string condition))))))))

(defmethod read-object ((s character-object-input-stream) &key)
  (%read-safe (underlying-stream s) (object-input-stream-symbols s)))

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

(defclass %utf-8-input-stream (trivial-gray-streams:fundamental-character-input-stream)
  ((source :initarg :source :reader %octet-source)
   (decoder :initform (encoding-protocol:make-utf-8-decoder))
   (pending-byte :initform nil)
   (pushed-char :initform nil))
  (:documentation "Character view shared across READ-OBJECT calls. The reader can
unread a delimiter, and the UTF-8 decoder can hand back a byte to reprocess."))

(defmethod initialize-instance :after ((s binary-object-input-stream) &key)
  (setf (%binary-characters s)
        (make-instance '%utf-8-input-stream :source (underlying-stream s))))

(defmethod trivial-gray-streams:stream-unread-char ((s %utf-8-input-stream) char)
  (setf (slot-value s 'pushed-char) char)
  nil)

(defmethod trivial-gray-streams:stream-read-char ((s %utf-8-input-stream))
  (with-slots (decoder pending-byte pushed-char) s
    (or (shiftf pushed-char nil)
        (loop for byte = (or (shiftf pending-byte nil)
                             (read-byte (%octet-source s) nil nil))
              do (unless byte
                   (let ((code (encoding-protocol:utf-8-decoder-flush decoder)))
                     (return (if code (code-char code) :eof))))
                 (multiple-value-bind (code reprocess)
                     (encoding-protocol:utf-8-decoder-byte decoder byte)
                   (when reprocess (setf pending-byte byte))
                   (when code (return (code-char code))))))))

(defmethod read-object ((s binary-object-input-stream) &key)
  ;; A peer may wait for our reply immediately after the closing delimiter.
  (%read-safe (%binary-characters s) (object-input-stream-symbols s)
              :preserve-whitespace t))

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
