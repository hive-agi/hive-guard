(ns hive-guard.core.pred.size
  "`:pred/input-lines-over`, a guard predicate that judges SIZE: the one property
   of a write that a regex over its text cannot see.

   It exists for the file-size ceiling (every file under 400 lines, ideally under
   200: one stratum per file, SRP per file, DDD per module). A textual rule can say
   what a file CONTAINS; only a count can say it has grown past the point where it
   holds one responsibility.

   Match spec, one entry per input key, conjunctive across keys like
   `:pred/input-kv-re`:

     {:match/pred :pred/input-lines-over
      :match/input-lines-over
      {:file_path {:re \"(?s).*\\\\.(go|py)\" :over 400 :of :file}}}

     :re    regex SOURCE the key's value must full-match (optional)
     :over  the counted lines must be strictly greater than this (optional)
     :of    :value (default) counts the lines of the value itself, e.g. a Write's
            :content; :file counts the lines of the file the value names, e.g. an
            Edit's :file_path, and an absent or unreadable file matches nothing.

   Total, like its siblings: a missing key, a regex that will not parse, and a file
   that cannot be read each match nothing rather than throwing.

   Registered from `register-preds!` through an init hook, so adding it was a
   registration, not an edit to `hive-knowledge.guard.match`."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.match :as match]))

;; ---------------------------------------------------------------------------
;; Pure

(defn- full-match?
  "Throws on an unparseable source; the engine fails the rule closed."
  [src text]
  (boolean (re-matches (match/rule-pattern src) text)))

(defn text-lines
  "Lines in `s`, the way an editor numbers them. Blank string counts 0."
  [s]
  (if (str/blank? s) 0 (count (str/split-lines s))))

(defn entry-holds?
  "Does one spec entry hold for `text`? `count-file` is the effect, injected so
   this stays pure: (fn [path] -> line count or nil)."
  [text {:keys [re over of]} count-file]
  (boolean
   (and (or (nil? re) (full-match? re text))
        (or (nil? over)
            (when-let [n (if (= :file of) (count-file text) (text-lines text))]
              (> n over))))))

;; ---------------------------------------------------------------------------
;; Boundary

(defn file-lines
  "Line count of the regular file at `path`, or nil when there is none or it
   cannot be read."
  [path]
  (try
    (let [f (io/file path)]
      (when (.isFile f)
        (with-open [r (io/reader f)]
          (count (line-seq r)))))
    (catch Exception _unreadable nil)))

(defn net-growth
  "Lines an edit adds: the lines of its new text minus the lines of the old
   text it replaces. `grows` is {:old key :new key} naming the two input keys.
   nil when `in` carries neither key (the edit's growth is unknown)."
  [in {:keys [old new]}]
  (when (or (contains? in old) (contains? in new))
    (- (text-lines (str (get in new))) (text-lines (str (get in old))))))

(defn pred-input-lines-over
  "`:match/pred` implementation: every entry of `:match/input-lines-over` holds
   for a key the event's input carries.

   `:match/input-grows {:old k1 :new k2}` adds one conjunct: the edit's net
   growth (`net-growth`) must be positive. A net-neutral or shrinking edit of an
   oversized file is a fix, not growth, and the warning it would draw prescribes
   a split that is wrong for it. An edit
   whose growth is unknown (neither key present) is still judged."
  [event match-spec]
  (let [in (:tool/input event)]
    (boolean
     (when-let [kvs (seq (:match/input-lines-over match-spec))]
       (and (every? (fn [[k entry]]
                      (and (contains? in k)
                           (entry-holds? (str (get in k)) entry file-lines)))
                    kvs)
            (if-let [grows (:match/input-grows match-spec)]
              (let [g (net-growth in grows)]
                (or (nil? g) (pos? g)))
              true))))))

(defn register-preds!
  "Install `:pred/input-lines-over` in the guard's predicate registry."
  []
  (match/register-pred! :pred/input-lines-over #'pred-input-lines-over))
