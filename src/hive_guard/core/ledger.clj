;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.ledger
  "Durable record of the moments the guard refused.

   Moved from hive-knowledge.guard.ledger (plan step-5) so the open core keeps
   its own evidence with no hive host present.

   Strata:
     PURE      `digest12`, `ledger-entry`, `tally`, the line codecs
               (`encode-line`, `decode-line`) and `fold-lines`.
     PORT      `IGuardLedger`. A runtime holds one and never names a file.
     BOUNDARY  `noop-ledger`, `file-ledger`, `open-ledger`, `migrate-file!`:
               the only code here that touches disk.

   FORMAT. One entry per line. Two codecs, chosen by `:format`:
     :edn    (default) `prn-str` of the entry map. Byte-compatible with the
             ledger hive-knowledge has written since 2026-08 at
             ~/.config/hive-mcp/guard-ledger.ednl, so pointing the core at that
             file keeps every count it already holds.
     :jsonl  One JSON object per line, for consumers outside Clojure. Keywords
             are written as their name without the colon (`guard/no-x`) and
             read back as keywords for the keys that carry them.
   The READER detects the codec per line, so one file may hold both and a
   switch of `:format` never costs the history. `migrate-file!` rewrites a
   file into one codec explicitly.

   OFF THE HOT PATH. `record!` updates the counts, hands the entry to a bounded
   queue, and returns. A full queue DROPS and counts the drop, because a tool
   call must never wait on a ledger write. The writer is a daemon thread.

   NO PAYLOADS ON DISK. A command line can carry a token and this file is not a
   secret store, so an entry keeps the tool name and a short DIGEST of the
   input."
  (:require [cheshire.core :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.caller :as caller]
            [taoensso.timbre :as log]
            [clojure.walk :as walk])
  (:import (java.io File)
           (java.security MessageDigest)
           (java.util.concurrent ArrayBlockingQueue)))

;;; ===========================================================================
;;; Port
;;; ===========================================================================

(defprotocol IGuardLedger
  (record! [this entry]
    "Append one refusal or unjudged event. Never blocks, never throws; returns nil.")
  (tallies [this]
    "{:by-rule {rule-id n} :denied n :shadowed n :unjudged n :dropped n :unreadable n
      :since epoch-ms}, accumulated across every run that wrote to this ledger.")
  (close! [this]
    "Stop the writer and let it drain. Idempotent."))

;;; ===========================================================================
;;; Pure
;;; ===========================================================================

(def formats
  "The line codecs a file ledger can write."
  #{:edn :jsonl})

(def empty-tallies
  {:by-rule {} :denied 0 :shadowed 0 :unjudged 0 :dropped 0 :unreadable 0 :since nil})

(def digest-inline-chars
  "Characters of one string `digest12` prints as itself. A longer string is
   printed as a stand-in naming its length and its own SHA-256, so the digest
   of a 14 MB payload costs a byte hash, not a char-by-char `pr-str` (which
   took ~0.75 s and sat on the refusal's hot path, where the hook dispatcher
   allows unjudged after 5 s). Every input with no longer string digests
   exactly as before."
  65536)

(defn- sha256-hex
  "The full SHA-256 of `s`'s UTF-8 bytes, as hex."
  [^String s]
  (->> (.getBytes s "UTF-8")
       (.digest (MessageDigest/getInstance "SHA-256"))
       (map #(format "%02x" %))
       (apply str)))

(defn- long-string? [x]
  (and (string? x) (> (count x) digest-inline-chars)))

(defn- digest-form
  "`x` with every string longer than `digest-inline-chars` replaced by a
   stand-in; `x` itself (identical, so printed identically) when it holds
   none."
  [x]
  (if (some long-string? (tree-seq coll? seq x))
    (walk/postwalk #(if (long-string? %)
                      (str "#sha256:" (count %) ":" (sha256-hex %))
                      %)
                   x)
    x))

(defn digest12
  "First 12 hex characters of the SHA-256 of `x` printed.

   Correlates repeats of one payload without keeping the payload. Truncated on
   purpose: this identifies, it does not authenticate. A string longer than
   `digest-inline-chars` is printed as its own digest (`digest-form`), so the
   cost is linear in bytes and never a char-by-char print."
  [x]
  (->> (.getBytes (pr-str (digest-form x)) "UTF-8")
       (.digest (MessageDigest/getInstance "SHA-256"))
       (take 6)
       (map #(format "%02x" %))
       (apply str)))

(defn ledger-entry
  "The durable ledger entry for refusing `event` with `decision`. Pure.

   Attribution is the event's RESOLVED caller (see hive-guard.core.caller):
   `:agent-id` is the transport-stamped or verified caller id whenever one
   exists, and only falls back to the model-supplied `agent_id` argument with
   `:agent-source :args` and the `agent-unverified` tag. `:tags` ADDS
   `agent-session:<id>` / `agent-verified` / `agent-unverified` and keeps the
   legacy `agent:<claimed>` tag, never rewriting it.

   A decision that failed closed on a throwing rule stage carries `:faults`:
   per fault the rule id, stage, predicate and exception class (no message,
   no payload)."
  [decision event shadow?]
  (let [a      {:id      (:agent/id event)
                :source  (:agent/id-source event)
                :claimed (:agent/claimed-id event)}
        tags   (caller/attribution-tags a)
        faults (seq (:guard/faults decision))]
    (cond-> {:rule-id   (:guard/rule-id decision)
             :shadowed? shadow?
             :harness   (:guard/harness event)
             :phase     (:guard/phase event)
             :tool      (:tool/name event)
             :input-sha (digest12 (:tool/input event))}
      (:id a)      (assoc :agent-id (:id a))
      (:source a)  (assoc :agent-source (:source a))
      (:claimed a) (assoc :agent-claimed (:claimed a))
      (seq tags)   (assoc :tags tags)
      faults       (assoc :faults (mapv #(select-keys % [:rule/id :fault/stage :fault/pred :fault/class])
                                        faults)))))

(defn- earlier
  "The earlier of two epoch stamps, either of which may be nil."
  [a b]
  (cond (nil? a) b (nil? b) a :else (min a b)))

(defn tally
  "Fold one entry into the counts. Pure."
  [t {:keys [rule-id shadowed? at]}]
  (-> t
      (update :by-rule update rule-id (fnil inc 0))
      (update (cond (= rule-id :guard/unjudged) :unjudged
                    shadowed? :shadowed
                    :else :denied) (fnil inc 0))
      (update :since earlier at)))

(def ^:private keyword-valued
  "Entry keys whose values are keywords in EDN, and so come back from JSON as
   strings that must be keywordized again."
  #{:rule-id :harness :phase :agent-source})

(defn- kw-name
  "`:guard/x` -> \"guard/x\"; anything else unchanged."
  [v]
  (if (keyword? v) (subs (str v) 1) v))

(defn encode-line
  "One entry as one line of `fmt` (:edn or :jsonl), newline-terminated. Pure."
  [fmt entry]
  (case fmt
    :edn   (prn-str entry)
    :jsonl (str (json/generate-string
                 (into {} (map (fn [[k v]] [(kw-name k) (kw-name v)])) entry))
                "\n")))

(defn- json-line? [line]
  (str/starts-with? (str/triml line) "{\""))

(defn decode-line
  "Read one ledger line of EITHER codec into an entry map, or nil when the line
   is blank or does not read. Pure; never throws."
  [line]
  (try
    (when-not (str/blank? line)
      (let [e (if (json-line? line)
                (reduce (fn [m k]
                          (cond-> m
                            (string? (get m k)) (update k keyword)))
                        (json/parse-string line true)
                        keyword-valued)
                (edn/read-string line))]
        (when (map? e) e)))
    (catch Exception _ nil)))

(defn fold-lines
  "Fold ledger lines into tallies. A line that does not read is skipped and
   COUNTED under :unreadable: a process killed mid-append leaves a truncated
   last line, and one bad line must not cost the whole file; a silent skip
   would make a damaged ledger read as a short one. Blank lines are ignored."
  [lines]
  (reduce (fn [t line]
            (cond
              (str/blank? line)          t
              :else (if-let [e (decode-line line)]
                      (tally t e)
                      (update t :unreadable inc))))
          empty-tallies
          lines))

;;; ===========================================================================
;;; Boundary
;;; ===========================================================================

(def ^:private queue-capacity 1024)

(def ^:private rotate-bytes
  "Move the ledger aside past this size. One generation is kept: the goal is a
   bounded file, not an archive."
  (* 8 1024 1024))

(def ^:private poison ::stop)

(defn- read-tallies
  "Fold an existing ledger file into counts, so they ACCUMULATE across restarts."
  [^File file]
  (if-not (.exists file)
    empty-tallies
    (try
      (with-open [r (io/reader file)]
        (fold-lines (line-seq r)))
      (catch Exception e
        (log/warn e "guard ledger: could not read; starting a fresh count"
                  {:path (.getPath file)})
        empty-tallies))))

(defn- file-stamp
  "The file's identity (fileKey), so a replaced file is not read from an old
   offset; nil when it does not exist."
  [^File file]
  (when (.exists file)
    (.fileKey (java.nio.file.Files/readAttributes
               (.toPath file) java.nio.file.attribute.BasicFileAttributes
               ^"[Ljava.nio.file.LinkOption;" (make-array java.nio.file.LinkOption 0)))))

(defn- external-tail-start
  "The byte offset at which a ledger tail is still authoritative."
  [size offset stamp old-stamp]
  (let [start (if (or (< size offset) (not= stamp old-stamp)) 0 offset)]
    (max start (- size rotate-bytes))))

(defn- fold-external-line
  "Collect one complete line, promoting only external unjudged events."
  [result line]
  (cond
    (str/blank? line) result
    :else
    (if-let [entry (decode-line line)]
      (if (and (= :guard/unjudged (:rule-id entry))
               (not (:ledger/internal? entry)))
        (tally result entry)
        result)
      (update result :unreadable inc))))

(defn- consume-external-tail!
  "Boundary: consume the byte tail and promote the cursor past complete lines."
  [^File file {:keys [start offset stamp cursor*]}]
  (with-open [raf (java.io.RandomAccessFile. file "r")]
    (.seek raf start)
    (when (and (pos? start) (not= start offset)) (.readLine raf))
    (loop [result empty-tallies]
      (let [position (.getFilePointer raf)
            line (.readLine raf)]
        (if (nil? line)
          (do (reset! cursor* {:offset position :stamp stamp}) result)
          (let [end (.getFilePointer raf)]
            (.seek raf (dec end))
            (if (not= 10 (.read raf))
              (do (reset! cursor* {:offset position :stamp stamp}) result)
              (do (.seek raf end)
                  (recur (fold-external-line result line))))))))))

(defn- read-external-tail!
  "Fold newly appended complete EXTERNAL lines only; never scan more than one
   rotation window. The cursor resets after file replacement or truncation.
   Lines this ledger's own writer appended carry :ledger/internal? and are
   skipped, since `tallies*` already counted them. Called under the file lock
   shared with the internal writer. Either codec is read (`decode-line`)."
  [^File file cursor*]
  (let [size (if (.exists file) (.length file) 0)
        stamp (file-stamp file)
        {:keys [offset] old-stamp :stamp} @cursor*
        start (external-tail-start size offset stamp old-stamp)]
    (if (<= size start)
      empty-tallies
      (try
        (consume-external-tail! file
                                {:start start :offset offset
                                 :stamp stamp :cursor* cursor*})
        (catch Exception e
          (log/warn e "guard ledger: external tail read failed")
          empty-tallies)))))

(defn- rotate-when-large! [^File file]
  (when (and (.exists file) (> (.length file) rotate-bytes))
    (.renameTo file (io/file (str (.getPath file) ".1")))))

(defn- ingest-external!
  "Consume only external additions since the cursor, then apply the same
   rotation rule whether status or the writer was first to see the growth."
  [file cursor* external*]
  (let [delta (read-external-tail! file cursor*)]
    (swap! external* (fn [t] (-> t
                                 (update :unjudged + (:unjudged delta))
                                 (update-in [:by-rule :guard/unjudged] (fnil + 0) (:unjudged delta))
                                 (update :unreadable + (:unreadable delta))
                                 (update :since earlier (:since delta)))))
    (when (rotate-when-large! file)
      (reset! cursor* {:offset 0 :stamp nil}))))

(defn- writer-loop [^ArrayBlockingQueue q ^File file fmt cursor* external*]
  (loop []
    (let [e (.take q)]
      (when-not (= poison e)
        (try
          (locking file
            (ingest-external! file cursor* external*)
            (with-open [w (io/writer file :append true)]
              (.write w ^String (encode-line fmt (assoc e :ledger/internal? true))))
            (reset! cursor* {:offset (.length file) :stamp (file-stamp file)}))
          (catch Exception ex
            (log/warn ex "guard ledger: append failed" {:path (.getPath file)})))
        (recur)))))

(defn noop-ledger
  "A ledger that records nothing. The default where no path is configured."
  []
  (reify IGuardLedger
    (record! [_ _] nil)
    (tallies [_] empty-tallies)
    (close! [_] nil)))

(defrecord FileLedger [file fmt queue thread tallies* cursor* external*]
  IGuardLedger
  (record! [_ entry]
    (try
      (let [e (assoc entry :at (or (:at entry) (System/currentTimeMillis)))]
        (swap! tallies* tally e)
        (when-not (.offer ^ArrayBlockingQueue queue e)
          (swap! tallies* update :dropped inc)))
      (catch Exception ex
        (log/warn ex "guard ledger: record failed")))
    nil)
  (tallies [_]
    (locking file
      (ingest-external! file cursor* external*)
      (let [cached @tallies*
            ext @external*]
        (cond-> (-> cached
                    (update :unjudged + (:unjudged ext))
                    (update :unreadable + (:unreadable ext))
                    (update :since earlier (:since ext)))
          (pos? (:unjudged ext))
          (update-in [:by-rule :guard/unjudged] (fnil + 0) (:unjudged ext))))))
  (close! [_]
    (.offer ^ArrayBlockingQueue queue poison)
    (when thread (.join ^Thread thread 2000))
    nil))

(defn file-ledger
  "A ledger appending one entry per line to `path`, in `:format` (:edn by
   default, see the ns docstring).

   Counts are REHYDRATED from the file at open, whichever codec wrote it, so
   `tallies` spans every run that wrote to it. Later status reads consume only
   a bounded increment of lines appended by OTHER writers (unjudged events a
   hook process appends), rather than rereading the whole file. Throws ex-info
   {:error :guard/invalid-ledger-format} for an unknown format: a ledger that
   silently picked another codec would split one history across two readers."
  ([path] (file-ledger path {}))
  ([path {:keys [format] :or {format :edn}}]
   (when-not (contains? formats format)
     (throw (ex-info "guard ledger: unknown format"
                     {:error :guard/invalid-ledger-format :format format
                      :known formats})))
   (let [file (io/file path)
         _    (io/make-parents file)
         q    (ArrayBlockingQueue. queue-capacity)
         t    (atom (read-tallies file))
         cursor (atom {:offset (if (.exists file) (.length file) 0)
                       :stamp (file-stamp file)})
         external (atom empty-tallies)
         th   (doto (Thread. ^Runnable #(writer-loop q file format cursor external)
                             "guard-ledger-writer")
                (.setDaemon true)
                (.start))]
     (->FileLedger file format q th t cursor external))))


(defn open-ledger
  "The ledger a normalized config's `:ledger` asks for
   ({:enabled? bool :path string|nil :format kw}, see hive-guard.core.mode).

   Disabled -> `noop-ledger`. Enabled with no path -> `default-path`, which the
   caller supplies: the core has its own default, a host keeps its own.

   Never throws. An unusable path costs the durable record, not the guard."
  [{:keys [enabled? path format] :or {enabled? true format :edn}} default-path]
  (if-not enabled?
    (noop-ledger)
    (let [p (or path default-path)]
      (try
        (if p
          (file-ledger p {:format format})
          (noop-ledger))
        (catch Exception e
          (log/warn e "guard: ledger unavailable; refusals will not be recorded"
                    {:path p :format format})
          (noop-ledger))))))

(defn migrate-file!
  "EXPLICIT migration: rewrite every readable entry of the ledger at `from`
   into `to` in codec `fmt`. Unreadable lines are not copied and are counted.
   Returns {:written n :unreadable n}. `from` is left untouched."
  [from to fmt]
  (when-not (contains? formats fmt)
    (throw (ex-info "guard ledger: unknown format"
                    {:error :guard/invalid-ledger-format :format fmt :known formats})))
  (io/make-parents (io/file to))
  (with-open [r (io/reader (io/file from))
              w (io/writer (io/file to))]
    (reduce (fn [acc line]
              (cond
                (str/blank? line) acc
                :else (if-let [e (decode-line line)]
                        (do (.write w ^String (encode-line fmt e))
                            (update acc :written inc))
                        (update acc :unreadable inc))))
            {:written 0 :unreadable 0}
            (line-seq r))))
