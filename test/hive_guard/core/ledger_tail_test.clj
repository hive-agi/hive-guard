(ns hive-guard.core.ledger-tail-test
  "Characterization of the bounded external-tail byte cursor."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [hive-guard.core.ledger :as gl]))

(def ^:private read-tail! @#'gl/read-external-tail!)
(def ^:private stamp-file @#'gl/file-stamp)
(def ^:private empty-counts @#'gl/empty-tallies)

(defn- tmp-path []
  (str (System/getProperty "java.io.tmpdir")
       "/guard-core-ledger-tail-test-" (System/nanoTime) ".ednl"))

(defn- line [at]
  (str (pr-str {:rule-id :guard/unjudged :at at}) "\n"))

(defn- append! [file text]
  (spit file text :append true))

(defn- cursor [file offset]
  (atom {:offset offset :stamp (stamp-file file)}))

(defmacro with-temp-ledger [[file] & body]
  `(let [path# (tmp-path)
         ~file (io/file path#)]
     (try
       ~@body
       (finally (io/delete-file ~file true)))))

(deftest a-missing-or-unchanged-file-leaves-the-cursor-alone
  (with-temp-ledger [file]
    (let [original {:offset 7 :stamp :old}
          c (atom original)]
      (is (= empty-counts (read-tail! file c)))
      (is (identical? original @c)))
    (spit file (line 10))
    (let [end (.length file)
          c (cursor file end)]
      (is (= empty-counts (read-tail! file c)))
      (is (= end (:offset @c))))))

(deftest complete-lines-filter-entries-and-count-damage-in-file-order
  (with-temp-ledger [file]
    (spit file (str (line 40) "\n" (line 10) "{broken\n"))
    (append! file (str (pr-str {:rule-id :guard/unjudged :at 5
                                :ledger/internal? true}) "\n"))
    (append! file (str (pr-str {:rule-id :guard/other :at 1}) "\n" (line 20)))
    (let [c (cursor file 0)]
      (is (= (assoc empty-counts
                    :by-rule {:guard/unjudged 3}
                    :unjudged 3 :unreadable 1 :since 10)
             (read-tail! file c)))
      (is (= {:offset (.length file) :stamp (stamp-file file)} @c))
      (is (= empty-counts (read-tail! file c))))))

(deftest an-incomplete-line-waits-at-its-start-until-a-newline-arrives
  (with-temp-ledger [file]
    (spit file (line 10))
    (let [end (.length file)
          c (cursor file end)]
      (append! file "{:rule-id :guard/unjudged :at 20")
      (is (= (+ end (count "{:rule-id :guard/unjudged :at 20"))
             (count (slurp file))) "the fixture is ASCII: bytes and characters agree")
      (is (= empty-counts (read-tail! file c)))
      (is (= end (:offset @c)))
      (append! file "}\n")
      (is (= (assoc empty-counts
                    :by-rule {:guard/unjudged 1} :unjudged 1 :since 20)
             (read-tail! file c)))
      (is (= (.length file) (:offset @c))))))

(deftest multibyte-content-uses-byte-offsets-not-character-counts
  (with-temp-ledger [file]
    (spit file (str (pr-str {:rule-id :guard/unjudged :reason "é" :at 10}) "\n"))
    (let [c (cursor file 0)
          end (.length file)]
      (is (= 1 (:unjudged (read-tail! file c))))
      (is (= end (:offset @c)))
      (append! file (line 20))
      (is (= 20 (:since (read-tail! file c))))
      (is (= (.length file) (:offset @c))))))

(deftest a-crlf-line-is-complete-and-an-empty-final-line-is-ignored
  (with-temp-ledger [file]
    (spit file (str (str/trim-newline (line 10)) "\r\n\n"))
    (let [c (cursor file 0)]
      (is (= 10 (:since (read-tail! file c))))
      (is (= (.length file) (:offset @c))))))

(deftest truncation-resets-the-cursor-but-an-older-stamp-rescans-the-window
  (with-temp-ledger [file]
    (spit file (line 10))
    (let [c (cursor file 0)
          _ (read-tail! file c)]
      (spit file (line 2))
      (is (= 2 (:since (read-tail! file c))))
      (let [end (:offset @c)
            older (atom {:offset end :stamp :not-the-current-file})]
        (is (= 2 (:since (read-tail! file older))))
        (is (= {:offset end :stamp (stamp-file file)} @older))))))

(deftest a-foreign-positive-cursor-rescans-from-the-file-start
  (with-temp-ledger [file]
    (spit file (line 10))
    (let [c (atom {:offset 5 :stamp :not-the-current-file})]
      (is (= 10 (:since (read-tail! file c))))
      (is (= (.length file) (:offset @c))))))

(deftest a-file-exactly-one-window-long-reads-from-zero
  (with-temp-ledger [file]
    (let [window @#'gl/rotate-bytes
          prefix-bytes (.getBytes "prefix-without-a-newline\n" "ISO-8859-1")
          entry-bytes (.getBytes (line 10) "ISO-8859-1")
          boundary-bytes (byte-array (repeat (- window
                                                (alength prefix-bytes)
                                                (alength entry-bytes))
                                             (byte 120)))]
      (with-open [out (io/output-stream file)]
        (.write out prefix-bytes)
        (.write out boundary-bytes)
        (.write out entry-bytes))
      (is (= window (.length file)))
      (let [c (cursor file 0)]
        (is (= 2 (:unreadable (read-tail! file c)))
            "both lines are read from offset zero and counted as unreadable")
        (is (= (.length file) (:offset @c)))))))

(deftest a-partial-line-cut-by-a-positive-window-start-is-dropped
  (with-temp-ledger [file]
    (let [window @#'gl/rotate-bytes
          suffix-bytes (.getBytes (line 99) "ISO-8859-1")
          prefix-bytes (.getBytes "prefix-without-a-newline\n" "ISO-8859-1")
          entry-bytes (.getBytes (line 10) "ISO-8859-1")
          boundary-bytes (byte-array (repeat (- window
                                                (alength prefix-bytes)
                                                (alength entry-bytes))
                                             (byte 120)))]
      (with-open [out (io/output-stream file)]
        (.write out prefix-bytes)
        (.write out boundary-bytes)
        (.write out entry-bytes)
        (.write out suffix-bytes))
      (is (= (+ window (alength suffix-bytes)) (.length file)))
      (let [c (cursor file 0)
            result (read-tail! file c)]
        (is (= 1 (:unjudged result)))
        (is (= 99 (:since result))
            "the window starts inside the filler, so the filler line with entry 10 glued to it is dropped as partial; the next complete entry is read")
        (is (= (.length file) (:offset @c)))
        (append! file (line 20))
        (is (= 20 (:since (read-tail! file c))))))))

(deftest a-mid-line-window-start-retains-the-following-complete-line
  (with-temp-ledger [file]
    (let [window @#'gl/rotate-bytes
          prefix-bytes (.getBytes "prefix\n" "ISO-8859-1")
          entry-bytes (.getBytes (line 10) "ISO-8859-1")
          boundary-bytes (byte-array (repeat (- window
                                                (alength prefix-bytes)
                                                (alength entry-bytes))
                                             (byte 120)))]
      (with-open [out (io/output-stream file)]
        (.write out prefix-bytes)
        (.write out boundary-bytes)
        (.write out entry-bytes))
      (is (= (- window (alength entry-bytes))
             (+ (alength prefix-bytes) (alength boundary-bytes)))
          "before the append the file is exactly one window, and entry 10 follows the filler with no newline, so the two form one line")
      (append! file (line 20))
      (let [c (cursor file 0)]
        (is (= 20 (:since (read-tail! file c))))
        (is (= (.length file) (:offset @c)))))))

(deftest a-complete-line-starting-exactly-at-the-window-start-is-dropped
  (with-temp-ledger [file]
    (let [window @#'gl/rotate-bytes
          before (.getBytes (line 1) "ISO-8859-1")
          at-start (.getBytes (line 10) "ISO-8859-1")
          after (.getBytes (line 20) "ISO-8859-1")
          filler (byte-array (repeat (- window (alength at-start) (alength after) 1)
                                     (byte 120)))]
      (with-open [out (io/output-stream file)]
        (.write out before) (.write out at-start) (.write out filler)
        (.write out (int 10)) (.write out after))
      (is (= (alength before) (- (.length file) window)))
      (let [c (cursor file 0)]
        (is (= (assoc empty-counts :by-rule {:guard/unjudged 1}
                      :unjudged 1 :unreadable 1 :since 20)
               (read-tail! file c)))
        (is (= (.length file) (:offset @c)))))))

(defn- compile-under-probe-ns!
  "Compile the ledger source text under the throwaway namespace `probe`, then
   remove it and drop it from `*loaded-libs*`. A plain `load-file` would
   redefine the LIVE FileLedger record and IGuardLedger protocol, so code
   compiled against the old class (runtime's `instance?` check for the ledger
   path) would stop recognising new ledgers. The classes the probe defines
   (e.g. `hive_guard.core.ledger_reflection_probe.FileLedger`) cannot be
   unloaded and stay resolvable by name for the life of the JVM."
  [^java.io.File source probe]
  (let [header "(ns hive-guard.core.ledger\n"
        text (slurp source)]
    (assert (str/includes? text header) "ledger.clj no longer opens with its ns form")
    (try
      (clojure.lang.Compiler/load
       (java.io.StringReader. (str/replace-first text header (str "(ns " probe "\n")))
       (.getPath source) (.getName source))
      (finally
        (remove-ns probe)
        (dosync (alter @#'clojure.core/*loaded-libs* disj probe))))))

(deftest ledger-source-loads-without-random-access-file-reflection
  (let [source (io/file (io/resource "hive_guard/core/ledger.clj"))
        diagnostics (java.io.StringWriter.)
        live-record (clojure.lang.RT/classForName "hive_guard.core.ledger.FileLedger")
        live-protocol gl/IGuardLedger]
    (binding [*warn-on-reflection* true
              *err* diagnostics]
      (compile-under-probe-ns! source 'hive-guard.core.ledger-reflection-probe))
    (let [warnings (str diagnostics)]
      (is (not (str/includes? warnings "Reflection warning")))
      (is (not (str/includes? warnings "RandomAccessFile"))))
    (is (identical? live-record
                    (clojure.lang.RT/classForName "hive_guard.core.ledger.FileLedger"))
        "the check leaves the live FileLedger record class in place")
    (is (identical? live-protocol gl/IGuardLedger)
        "the check leaves the live IGuardLedger protocol in place")))

(deftest a-read-failure-is-contained-and-does-not-change-the-cursor
  (let [directory (io/file (tmp-path))
        original {:offset 0 :stamp nil}
        c (atom original)]
    (try
      (is (.mkdir directory) "a real directory has a positive length, so the read is attempted")
      (is (pos? (.length directory)))
      (is (= empty-counts (read-tail! directory c)))
      (is (identical? original @c))
      (finally (io/delete-file directory true)))))
