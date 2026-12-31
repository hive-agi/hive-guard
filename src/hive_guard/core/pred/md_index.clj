(ns hive-guard.core.pred.md-index
  "`:pred/md-content-write`, a guard predicate that keeps the markdown files an
   agent loads as standing context (MEMORY.md, CLAUDE.md, AGENTS.md, GEMINI.md)
   an INDEX: one line per pointer, never the content itself.

   Knowledge lives in hive memory and the KG, where it is scoped, searchable and
   decays. A fact pasted into one of these files is loaded into every session
   forever, unscoped and unreviewed. The file may only say where to look.

   WHAT IS JUDGED. Only the lines a write ADDS: a Write's `:content`, or the file
   an Edit / MultiEdit would leave behind, minus the lines the file already
   holds. Removing legacy content always passes; adding content never does.

   AN INDEX LINE is one of:
     - blank
     - a heading, `#`..`######`, at most `max-heading` characters
     - a one-line list item (`-`, `*`, `+`, `1.`, `1)`) of at most `max-line`
       characters that carries a pointer: a markdown link `[t](target)`, a
       wiki link `[[slug]]`, a hive memory id `YYYYMMDDhhmmss-xxxxxxxx`, or an
       inline code span (a command that fetches the content)
   Anything else (prose, a code fence, a table, an over-long bullet) is content.

   Match spec:

     {:match/pred :pred/md-content-write
      :match/md-names #{\"memory.md\" \"claude.md\"}}   ; optional

   `:match/md-names` is the set of lower-cased file names judged; it defaults
   to `default-names`. Plain string scans, no regex: the classification is
   small enough to read as code. Total: a non-map input, no path and an
   unreadable file each degrade rather than throw."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.match :as match]))

;; ---------------------------------------------------------------------------
;; Pure

(def default-names
  "Agent standing-context markdown, by lower-cased file name."
  #{"memory.md" "claude.md" "claude.local.md" "agents.md" "gemini.md"})

(def max-line
  "Longest list item an index line may be."
  200)

(def max-heading
  "Longest heading an index line may be."
  80)

(defn- heading?
  "`#`..`######`, a space, then text."
  [l]
  (let [hashes (count (take-while #(= \# %) l))
        rest-l (subs l hashes)]
    (and (<= 1 hashes 6)
         (str/starts-with? rest-l " ")
         (not (str/blank? rest-l)))))

(defn- item-body
  "The text after a list marker, or nil when `l` is not a list item."
  [l]
  (let [digits (count (take-while #(Character/isDigit (char %)) l))]
    (cond
      (some #(str/starts-with? l %) ["- " "* " "+ "]) (subs l 2)
      (and (pos? digits)
           (some #(str/starts-with? (subs l digits) %) [". " ") "]))
      (subs l (+ digits 2))
      :else nil)))

(defn- md-link? [s]
  (when-let [i (str/index-of s "](")]
    (and (str/index-of s "[") (< (str/index-of s "[") i)
         (str/index-of s ")" (+ i 2)))))

(defn- wiki-link? [s]
  (when-let [i (str/index-of s "[[")]
    (str/index-of s "]]" (+ i 2))))

(defn- code-span? [s]
  (when-let [i (str/index-of s "`")]
    (str/index-of s "`" (inc i))))

(defn- hex? [c] (or (Character/isDigit (char c)) (<= (int \a) (int c) (int \f))))

(defn memory-id?
  "Is `token` a hive memory id, 14 digits, a dash, 8 lower hex digits?"
  [token]
  (and (= 23 (count token))
       (every? #(Character/isDigit (char %)) (subs token 0 14))
       (= \- (nth token 14))
       (every? hex? (subs token 15))))

(defn- has-memory-id?
  "Does `s` hold a hive memory id anywhere?"
  [s]
  (some #(memory-id? (subs s % (+ % 23))) (range (- (count s) 22))))

(defn- pointer? [s]
  (boolean (or (md-link? s) (wiki-link? s) (code-span? s) (has-memory-id? s))))

(defn index-line?
  "Is `line` blank, a short heading, or a one-line pointer bullet?"
  [line]
  (let [l (str/trim (str line))]
    (boolean
     (or (str/blank? l)
         (and (heading? l) (<= (count l) max-heading))
         (when-let [body (item-body l)]
           (and (not (str/blank? body))
                (<= (count l) max-line)
                (pointer? body)))))))

(defn- field
  "String value of `k` in a map whose keys may be keywords or strings."
  [m k]
  (when (map? m)
    (let [v (get m k (get m (name k)))]
      (when (string? v) v))))

(defn- replace-in
  "`s` with `old` replaced by `new`, once or everywhere."
  [s old new all?]
  (cond
    (str/blank? old) (str s new)
    all?             (str/replace s old new)
    :else            (if-let [i (str/index-of s old)]
                       (str (subs s 0 i) new (subs s (+ i (count old))))
                       s)))

(defn- edits-of
  "The edit maps the input carries: an Edit's own fields, or a MultiEdit's."
  [in]
  (let [multi (or (get in :edits) (get in "edits"))]
    (if (sequential? multi) multi [in])))

(defn resulting-text
  "The text the write leaves at its path, given the file's `original` text
   (nil when absent or unreadable). A Write is its `:content`; an Edit applies
   its replacements to `original`, or, with no original, is its new strings."
  [in original]
  (if-let [content (field in :content)]
    content
    (let [es (edits-of in)]
      (if (nil? original)
        (str/join "\n" (keep #(field % :new_string) es))
        (reduce (fn [s e]
                  (replace-in s (or (field e :old_string) "")
                              (or (field e :new_string) "")
                              (true? (or (get e :replace_all) (get e "replace_all")))))
                original es)))))

(defn added-lines
  "Lines of `after` that `before` does not already hold, compared trimmed."
  [before after]
  (let [held (into #{} (map str/trim) (str/split-lines (or before "")))]
    (remove #(contains? held (str/trim %)) (str/split-lines (or after "")))))

(defn content-lines
  "The added lines that are not index lines. `read-text` is the effect,
   injected so this stays pure: (fn [path] -> text or nil)."
  [in path read-text]
  (let [original (read-text path)]
    (vec (remove index-line? (added-lines original (resulting-text in original))))))

(defn path-of
  "The file the input writes, under whichever key its tool spells it."
  [in]
  (or (field in :file_path) (field in :path)))

(defn judged-path?
  "Is `path` one of `names` (lower-cased file names)?"
  [path names]
  (contains? (set names) (str/lower-case (.getName (io/file path)))))

;; ---------------------------------------------------------------------------
;; Boundary

(defn file-text
  "Text of the regular file at `path`, or nil when there is none or it cannot
   be read."
  [path]
  (try
    (let [f (io/file path)]
      (when (.isFile f) (slurp f)))
    (catch Exception _unreadable nil)))

(defn pred-md-content-write
  "`:match/pred` implementation: the event writes an agent markdown file and
   adds at least one line that is not an index line."
  [event match-spec]
  (let [in (:tool/input event)]
    (boolean
     (when (map? in)
       (when-let [path (path-of in)]
         (and (judged-path? path (or (:match/md-names match-spec) default-names))
              (seq (content-lines in path file-text))))))))

(defn register-preds!
  "Install `:pred/md-content-write` in the guard's predicate registry."
  []
  (match/register-pred! :pred/md-content-write #'pred-md-content-write))
