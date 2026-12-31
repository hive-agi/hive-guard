;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.diff-preview
  "A unified diff of the change an edit call would make, for the question the
   operator reads.

   The guard projects a call as the raw tool input (`:file_path`, `:old_string`,
   `:content`, or an `apply_patch` text). An operator asked to approve an edit
   reads a diff, not a JSON blob: opencode builds one for its permission prompt
   (`packages/cli/src/acp/permission.ts`, `withCompletedDiffs`) and this is the
   hive equivalent, from the guard's own patch parse.

   WHERE IT RIDES. The live seam (`hive-knowledge.guard.addon/decide`) calls
   `hive-guard.core.runtime/evaluate` then `apply-mode!`, never `judge`; so
   `attach` is called inside `apply-mode!` and the preview is on every `:ask`
   and `:deny` the seam encodes.

   FAIL OPEN, ALWAYS. `preview` catches Throwable (an Error is not an
   exception to the rule that a harness must not break) and answers
   `{:unavailable reason}`; `attach` catches Throwable and returns the
   decision with NO preview. A preview that cannot be built keeps today's text,
   gains one line naming the reason, and never changes a verdict.

   NEVER A SECRET IN THE PROMPT. A path the guard's own credential-path pattern
   names (`hive-guard.core.pred.credential-text/secret-path?`) is never
   previewed, and credential-shaped values are scrubbed from any diff as
   defence in depth.

   BOUNDED. The file read is capped (`max-read-bytes`), a NUL byte in the first
   `binary-sniff-bytes` makes the file binary, and either answers
   `{:unavailable ...}`.

   Pure apart from `*read-file*` (the default reads disk)."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.pred.credential-text :as credential-text]
            [cheshire.core :as json]))

(def max-read-bytes
  "Bytes of a file this preview will read. A larger file is not previewed:
   256 KiB covers any source file and cannot OOM the shared coordinator JVM."
  262144)

(def binary-sniff-bytes
  "Bytes inspected for a NUL byte, which marks the file binary."
  8192)

(def default-max-chars
  "Character bound of the diff text one preview carries. What is cut is stated
   as a count, never left to look like the whole change."
  4000)

(def max-aligned-lines
  "Per-side line bound of the middle the LCS aligns. A larger middle renders as
   one replacement hunk: still a unified diff, just not minimal."
  1500)

(def context-lines
  "Unchanged lines shown on each side of a change."
  3)

(def max-path-chars
  "Characters of a path the preview will look at. Longer (a file_path, or a
   path an apply_patch header names) answers `{:unavailable ...}` BEFORE any
   regex runs: the credential-path pattern backtracks super-linearly on a long
   segment, and PATH_MAX is 4096 anyway."
  4096)

(def max-edits
  "MultiEdit edits, or apply_patch hunks or file operations, one call may
   carry and still be previewed."
  100)

(def max-match-steps
  "Line comparisons one apply_patch hunk may spend locating its old side
   (file lines x hunk lines), and, for a whole Update op, file lines x (hunks
   + old lines of every hunk): each hunk rebuilds the file once and matches
   its old side against it. Past it the op is not placed and the preview is
   unavailable."
  4000000)

(def max-patch-chars
  "Characters the before and after sides of ALL the ops of one apply_patch
   may hold together. Twice `max-read-bytes`: one Update of a file at the read
   cap fits; repeating a large file across ops does not."
  (* 2 max-read-bytes))

(defn- own-ex
  "An ex-info this namespace throws to refuse a preview: its message is a
   fixed reason written here, safe to show the operator. `preview` shows the
   message of ONLY these (`own-reason`); any foreign exception (a Jackson
   parse error quoting the file's first token, say) answers a fixed reason."
  ([msg] (own-ex msg {}))
  ([msg data] (ex-info msg (assoc data ::own true))))

(defn- own-reason
  "The reason `preview` shows for Throwable `e`: its message when `own-ex`
   built it, else a fixed string naming only the exception class."
  [^Throwable e]
  (if (::own (ex-data e))
    (ex-message e)
    (str "the preview could not be built (" (.getSimpleName (class e)) ")")))

(defn- grown-past-cap!
  "Throw when intermediate content of `n` chars would pass `max-read-bytes`:
   an edit that grows the file (a replace_all doubling it, say) is abandoned
   before the string is built."
  [n]
  (when (> (long n) (long max-read-bytes))
    (throw (own-ex (str "the edited content would grow past " max-read-bytes
                         " chars; no diff preview") {}))))

(defn- occurrence-count
  "Non-overlapping occurrences of `sub` in `s`, left to right, as
   `String.replace` counts them (an empty `sub` occurs between every char)."
  [^String s ^String sub]
  (if (zero? (.length sub))
    (inc (.length s))
    (loop [i 0 n 0]
      (let [j (.indexOf s sub (int i))]
        (if (neg? j) n (recur (+ j (.length sub)) (inc n)))))))

;;; ===========================================================================
;;; Bounded, binary-aware file read
;;; ===========================================================================

(defn- over-cap?
  "True when `out` already holds more than `max-read-bytes`."
  [^java.io.ByteArrayOutputStream out]
  (> (.size out) max-read-bytes))

(defn- pump
  "Read `in` into `out` in 8 KiB chunks. Answers `:too-large` as soon as the
   cap is crossed, else `out`."
  [^java.io.InputStream in ^java.io.ByteArrayOutputStream out]
  (let [buf (byte-array 8192)]
    (loop []
      (let [n (.read in buf)]
        (cond
          (neg? n) (if (over-cap? out) :too-large out)
          (pos? n) (do (.write out buf 0 n)
                       (if (over-cap? out) :too-large (recur)))
          :else out)))))

(defn- read-limited
  "The bytes of regular file `f` up to `max-read-bytes`, or :too-large, or nil
   when `f` is not a readable regular file."
  [^java.io.File f]
  (try
    (when (.isFile f)
      (with-open [in (java.io.FileInputStream. f)]
        (let [r (pump in (java.io.ByteArrayOutputStream.))]
          (if (= :too-large r) :too-large (.toByteArray ^java.io.ByteArrayOutputStream r)))))
    (catch Throwable _nil nil)))

(defn- binary-bytes?
  "True when `bs` holds a NUL byte anywhere. The whole buffer is sniffed: it
   is already capped at `max-read-bytes`, and a NUL past the first page is as
   binary as one on it."
  [^bytes bs]
  (let [n (alength bs)]
    (loop [i 0]
      (cond
        (>= i n) false
        (zero? (aget bs i)) true
        :else (recur (inc i))))))

(defn- decode-file
  "The text of `path` through the bounded read, or :too-large, :binary,
   :unreadable, or nil when the file is absent."
  [path]
  (let [bs (read-limited (io/file (str path)))]
    (cond
      (nil? bs)         nil
      (= :too-large bs) :too-large
      (binary-bytes? bs) :binary
      :else (try (String. ^bytes bs java.nio.charset.StandardCharsets/UTF_8)
                 (catch Throwable _ :unreadable)))))

(def ^:dynamic *read-file*
  "`(fn [path] -> string | nil | :too-large | :binary | :unreadable)`.
   The default performs the bounded, binary-aware read above. Bound in tests."
  decode-file)

(defn- read-file
  "`path` read through `*read-file*`, normalised to
   `{:content string-or-nil}` or `{:unavailable reason}`. Total."
  [path]
  (let [v (try (*read-file* path) (catch Throwable _ :unreadable))]
    (cond
      (string? v)        {:content v}
      (nil? v)           {:content nil}
      (= :too-large v)   {:unavailable (str "the file is larger than " max-read-bytes " bytes")}
      (= :binary v)      {:unavailable "the file looks binary (NUL bytes)"}
      :else              {:unavailable "the file could not be read"})))

;;; ===========================================================================
;;; Unified diff — edit script over lines, hunks, headers
;;; ===========================================================================

(defn- lines
  "The lines of `s`; a nil or empty content has none."
  [s]
  (if (or (nil? s) (= "" s)) [] (str/split-lines s)))

(defn- common-prefix
  "Length of the shared leading run of `a` and `b`."
  [a b]
  (let [n (min (count a) (count b))]
    (loop [i 0]
      (if (and (< i n) (= (nth a i) (nth b i)))
        (recur (inc i))
        i))))

(defn- common-suffix
  "Shared trailing lines of `a` and `b` beyond the first `prefix` lines."
  [a b prefix]
  (let [n (min (- (count a) prefix) (- (count b) prefix))]
    (loop [i 0]
      (if (and (< i n)
               (= (nth a (- (count a) 1 i)) (nth b (- (count b) 1 i))))
        (recur (inc i))
        i))))

(defn- lcs-table
  "The LCS length table of `xs` and `ys`, as a packed int array of width
   `(inc (count ys))`."
  [xs ys]
  (let [n (count xs)
        m (count ys)
        w (inc m)
        t (int-array (* (inc n) w))
        cell (fn ^long [^long i ^long j] (aget t (+ (* i w) j)))]
    (doseq [i (range (dec n) -1 -1)
            j (range (dec m) -1 -1)]
      (aset t (+ (* i w) j)
            (int (if (= (nth xs i) (nth ys j))
                   (inc (cell (inc i) (inc j)))
                   (max (cell (inc i) j) (cell i (inc j)))))))
    [t w]))

(defn- lcs-cell
  "The LCS table length at cell [i j] of the `ctx` table."
  [ctx i j]
  (let [{:keys [t w]} ctx]
    (aget ^ints t (+ (* i w) j))))

(defn- lcs-step
  "One traceback step: the next state `{:i :j :acc}` for `ctx`, or
   `{:done script}` at the end of both strings."
  [ctx {:keys [i j acc]}]
  (let [{:keys [xs ys]} ctx
        n (count xs)
        m (count ys)
        xi (nth xs i nil)
        yj (nth ys j nil)]
    (cond
      (and (= i n) (= j m)) {:done (persistent! acc)}
      (= i n) {:i i :j (inc j) :acc (conj! acc [:+ yj])}
      (= j m) {:i (inc i) :j j :acc (conj! acc [:- xi])}
      (= xi yj) {:i (inc i) :j (inc j) :acc (conj! acc [:= xi])}
      (>= (lcs-cell ctx (inc i) j) (lcs-cell ctx i (inc j)))
      {:i (inc i) :j j :acc (conj! acc [:- xi])}
      :else {:i i :j (inc j) :acc (conj! acc [:+ yj])})))

(defn- lcs-script
  "Edit script `[[:= line] [:- line] [:+ line] ...]` turning `xs` into `ys`,
   by longest common subsequence over the two middle runs."
  [xs ys]
  (let [[t w] (lcs-table xs ys)
        ctx {:xs xs :ys ys :t t :w w}]
    (loop [st {:i 0 :j 0 :acc (transient [])}]
      (let [r (lcs-step ctx st)]
        (if (contains? r :done) (:done r) (recur r))))))

(defn- replace-script
  "Every line of `xs` removed, every line of `ys` added."
  [xs ys]
  (into (mapv (fn [l] [:- l]) xs) (map (fn [l] [:+ l])) ys))

(defn edit-script
  "Edit script turning the lines of `before` into the lines of `after`."
  [before after]
  (let [a (lines before)
        b (lines after)
        p (common-prefix a b)
        s (common-suffix a b p)
        mid-a (subvec a p (- (count a) s))
        mid-b (subvec b p (- (count b) s))]
    (-> (mapv (fn [l] [:= l]) (subvec a 0 p))
        (into (if (or (> (count mid-a) max-aligned-lines)
                      (> (count mid-b) max-aligned-lines))
                (replace-script mid-a mid-b)
                (lcs-script mid-a mid-b)))
        (into (map (fn [l] [:= l])) (subvec a (- (count a) s))))))

(defn- hunk-ranges
  "`[start end)` index ranges of `script` around its changes, padded by
   `ctx` unchanged lines (default `context-lines`) and merged when their
   contexts would touch. `ctx` 0 keeps the changed lines alone."
  ([script] (hunk-ranges script context-lines))
  ([script ctx]
   (let [ctx     (long ctx)
         changes (keep-indexed (fn [i [kind _]] (when (not= := kind) i)) script)
         groups  (reduce (fn [gs i]
                           (let [g (peek gs)]
                             (if (and g (<= (- i (peek g)) (max 1 (* 2 ctx))))
                               (conj (pop gs) (conj g i))
                               (conj gs [i]))))
                         []
                         changes)]
     (mapv (fn [g]
             [(max 0 (- (first g) ctx))
              (min (count script) (+ (peek g) ctx 1))])
           groups))))

(defn- old-line? [[kind _]] (not= :+ kind))
(defn- new-line? [[kind _]] (not= :- kind))

(defn- hunk-header
  [before-old before-new old-n new-n]
  (str "@@ -" (if (zero? old-n) before-old (inc before-old)) "," old-n
       " +" (if (zero? new-n) before-new (inc before-new)) "," new-n " @@"))

(defn- render-hunk
  [script [start end]]
  (let [prior (subvec script 0 start)
        body (subvec script start end)]
    (into [(hunk-header (count (filter old-line? prior))
                        (count (filter new-line? prior))
                        (count (filter old-line? body))
                        (count (filter new-line? body)))]
          (map (fn [[kind line]]
                 (str (case kind := " " :- "-" :+ "+") line)))
          body)))

(defn- header-lines
  "The `---` / `+++` pair naming `path` under `a/` and `b/`, with `/dev/null`
   for the side that is absent."
  [path before after]
  (let [rel (str/replace (str path) #"^/+" "")]
    [(str "--- " (if (nil? before) "/dev/null" (str "a/" rel)))
     (str "+++ " (if (nil? after) "/dev/null" (str "b/" rel)))]))

(defn unified-diff
  "Unified diff text of `path` going from `before` to `after`, each a string
   or nil for an absent file, with `ctx` context lines (default
   `context-lines`). nil when they are equal."
  ([path before after] (unified-diff path before after context-lines))
  ([path before after ctx]
   (when (not= before after)
     (let [script (edit-script (or before "") (or after ""))]
       (str/join "\n"
                 (into (header-lines path before after)
                       (mapcat #(render-hunk script %))
                       (hunk-ranges script ctx)))))))

;;; ===========================================================================
;;; Scrubbing credential-shaped values (defence in depth)
;;; ===========================================================================

(def ^:private key-block-re
  "A PEM private key block, BEGIN to END. A block with no END (cut by the
   preview window, or never closed) is redacted to the end of the text.
   Linear: the label is bounded and the body is consumed once."
  #"(?s)-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]{0,64}PRIVATE KEY-----|.*+)")

(def ^:private secret-key-words
  "Key words that say the value after them is a secret. Case-insensitive at
   every use, so camelCase spellings (`apiKey`, `clientSecret`,
   `refreshToken`, `privateKey`) match too. `pass` alone must not be glued
   to a letter before it (`bypass`, `compass`); `_key` catches any
   snake_case `*_key` (`stripe_key`). A fixed alternation of literals: one
   attempt per start position, linear."
  "(?:secret(?:_key)?|token|password|passwd|(?<![a-z])pass|(?<=[a-z])pass(?:word|phrase)|(?<=[a-z])(?<!by)(?<!com)(?<!sur)(?<!tres)(?<!encom)pass(?=[\\\"']?\\s*+[=:])|pwd|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential|auth|aws_secret_access_key|aws_access_key_id|_key)")

(def ^:private secret-quoted-assignment-re
  "A secret-sounding key assigned a QUOTED value, the quotes and everything
   between them taken as one unit (`SECRET_KEY = 'x'`, `password = \"two
   words\"`): group 1 the key and separator, group 2 the opening quote. The
   value runs to the matching quote on the same line; possessive, so linear."
  (re-pattern (str "(?i)((?:" secret-key-words ")[\"']?\\s*+[=:]\\s*+)(?:\"[^\"\\n]*+\"|'[^'\\n]*+')")))

(def ^:private secret-assignment-re
  (re-pattern (str "(?i)((?:" secret-key-words ")[\"']?\\s*+[=:]\\s*+)(?![\"'])[^\\s\"',]++")))

(def ^:private secret-map-entry-re
  (re-pattern (str "(?i)(:" secret-key-words "[\"']?\\s++)\"[^\"]*+\"")))

(def ^:private userinfo-re
  "user:password@ in a URL of ANY scheme (postgres, redis, amqp, mongodb+srv,
   https, ...). The user may be EMPTY (`redis://:pw@host`).

   Linear: the scheme run may only START where no scheme character precedes
   it (the lookbehind), and every run is possessive, so a long run of letters
   is scanned once, not once per start position."
  #"(?<![A-Za-z0-9+.\-])([A-Za-z0-9+.\-]*+)://[^/\s:@]*+:[^/\s@]++@")

(def ^:private env-secret-re
  "An UPPER_SNAKE name assigned a value: group 1 the name, group 2 the
   separator, group 3 the value, a quoted value taken whole (quotes and
   spaces included) or a bare token. Whether the name says it holds a secret
   is `env-secret-name-re`'s question, asked of the matched name alone.

   Linear: the name is one possessive run that starts at a word boundary, so
   a long run of capitals is scanned once. Searching for the keyword INSIDE
   the regex (`[A-Z0-9_]*KEY[A-Z0-9_]*`) backtracked quadratically."
  #"\b([A-Z][A-Z0-9_]*+)([\"']?\s*+[=:]\s*+)(\"[^\"\n]*+\"|'[^'\n]*+'|[^\s\"',]++)")

(def value-shape-res
  "Credential VALUES recognised by their shape alone, whatever name they sit
   under: `[pattern replacement]`, applied in order. Every run is possessive;
   the JWT, whose match needs a `.` after a run that may hold `-`, starts
   only where no token character precedes it, so a long `-eyJ-eyJ...` run is
   scanned once."
  [[#"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}+" "REDACTED"]
   [#"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}+" "sk-REDACTED"]
   [#"\b(?:gh[pousr]_[A-Za-z0-9]{20,}+|github_pat_[A-Za-z0-9_]{20,}+)" "gh-REDACTED"]
   [#"\bglpat-[A-Za-z0-9_\-]{16,}+" "glpat-REDACTED"]
   [#"\bxox[abposr]-[A-Za-z0-9\-]{10,}+" "xox-REDACTED"]
   [#"\bhf_[A-Za-z0-9]{20,}+" "hf_REDACTED"]
   [#"\bAIza[0-9A-Za-z_\-]{30,}+" "AIzaREDACTED"]
   [#"\bSG\.[A-Za-z0-9_\-]{16,}+\.[A-Za-z0-9_\-]{16,}+" "SG.REDACTED"]
   [#"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}+\.[A-Za-z0-9_\-]{8,}+\.[A-Za-z0-9_\-]{8,}+" "JWT-REDACTED"]
   [#"AKIA[0-9A-Z]{16}" "AKIAREDACTED"]])

(def ^:private env-secret-name-re
  "An UPPER_SNAKE name that says it holds a secret (`SENDGRID_KEY`,
   `STRIPE_SECRET`, `DB_PASSWORD`, `SENTRY_DSN`, ...). Asked of a name
   `env-secret-re` already isolated, never of the whole text."
  #"(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|CREDENTIALS?|DSN)")

(defn- redact-env-secret
  "The replacement for one `env-secret-re` match: the value REDACTED (a
   quoted value as one quoted unit) when the name says it holds a secret,
   else the match unchanged."
  [[whole name sep value]]
  (cond
    (not (re-find env-secret-name-re name)) whole
    (re-find #"^[\"']" value) (str name sep "\"REDACTED\"")
    :else (str name sep "REDACTED")))

(def ^:private secret-key-re
  "A key that says its value is a secret, asked of a key `keyed-value-re`
   already isolated (64 chars at most), never of the whole text."
  (re-pattern (str "(?i)" secret-key-words)))

(def ^:private keyed-value-re
  "A KEY followed by a QUOTED value: a quoted key (JSON `\"password\": \"x\"`,
   EDN `{\"password\" \"x\"}`, python `{'password': 'x'}`) or a keyword with an
   optional namespace (`:db/password \"x\"`). Group 1 the key, group 2 the
   separator, group 3 the value. Whether the key names a secret is
   `secret-key-re`'s question, asked of group 1 alone.

   Linear: every run is possessive AND bounded (key 64, value 512), so one
   attempt costs a constant, and `redact-keyed-values` never rescans text."
  #"(\"[^\"\n]{1,64}+\"|'[^'\n]{1,64}+'|:[A-Za-z0-9_.*+!?/\-]{1,64}+)(\s*+[:=]?\s*+)(\"[^\"\n]{0,512}+\"|'[^'\n]{0,512}+')")

(defn- redact-keyed-values
  "`text` with the quoted value of every `keyed-value-re` entry whose key
   names a secret replaced by `\"REDACTED\"`. A key that names no secret is
   passed over and the search resumes right AFTER that key, not after its
   value: in `\"a\" \"password\" \"x\"` the pair `\"a\" \"password\"` must not
   swallow the key that follows."
  [^String text]
  (let [m  (re-matcher keyed-value-re text)
        sb (StringBuilder.)
        n  (count text)]
    (loop [pos 0]
      (if (and (< pos n) (.find m (int pos)))
        (if (re-find secret-key-re (.group m 1))
          (do (.append sb text (int pos) (.start m 3))
              (.append sb "\"REDACTED\"")
              (recur (.end m)))
          (do (.append sb text (int pos) (.end m 1))
              (recur (.end m 1))))
        (str (.append sb text (int pos) (int n)))))))

(def ^:private authorization-re
  "An Authorization header (`Authorization: Basic ...`, `authorization=
   Bearer ...`, quoted or not): group 1 the name and separator, the whole
   value to the end of the line or quote redacted. Possessive, linear."
  #"(?i)\b(authorization[\"']?\s*+[:=]\s*+[\"']?)[^\"'\n]++")

(def ^:private aws-secret-value-re
  "A bare 40-char AWS secret access key: a run of exactly 40 base64 chars,
   not part of a longer run. Linear: the lookbehind lets only a run's first
   char start an attempt, which reads at most 41 chars."
  #"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}+(?![A-Za-z0-9/+=])")

(defn- redact-aws-line
  "`line` with every bare 40-char AWS secret key in it redacted, when the
   line says `aws` (any case): a key word sits next to the value."
  [line]
  (if (str/includes? (str/lower-case line) "aws")
    (str/replace line aws-secret-value-re "AWS-SECRET-REDACTED")
    line))

(defn scrub
  "`text` with credential-shaped values replaced by REDACTED: private key
   blocks, Authorization headers, values under a secret-sounding key (JSON,
   EDN, python and namespaced keys, camelCase names, `token =`,
   `SENDGRID_KEY=`), URL userinfo of any scheme (an empty user too), values
   recognised by shape alone (`value-shape-res`: Stripe, OpenAI, Anthropic,
   GitHub, GitLab, Slack, Hugging Face, Google, SendGrid, JWT, AWS), and a
   bare 40-char AWS secret on a line that says `aws`. Defence in depth: a
   credential-bearing FILE is never previewed at all (`credential-file?`),
   and a diff whose text trips any of these loses its context lines
   (`shown-diff`).

   LINEAR in `(count text)`: every pattern is possessive, bounded or anchored
   on a delimiter, so no input makes it backtrack quadratically. `preview`
   also hands it only a window of the diff (`scrub-window-chars`)."
  [text]
  (str/replace
   (reduce (fn [t [re rep]] (str/replace t re rep))
           (-> text
               (str/replace key-block-re "[PRIVATE KEY REDACTED]")
               (str/replace authorization-re "$1REDACTED")
               (redact-keyed-values)
               (str/replace secret-map-entry-re "$1\"REDACTED\"")
               (str/replace secret-quoted-assignment-re "$1\"REDACTED\"")
               (str/replace secret-assignment-re "$1REDACTED")
               (str/replace env-secret-re redact-env-secret)
               (str/replace userinfo-re "$1://REDACTED@")
               (str/replace #"(?i)\b(bearer|token)\s++[A-Za-z0-9._\-]{10,}+" "$1 REDACTED"))
           value-shape-res)
   #"(?m)^[^\n]*+"
   redact-aws-line))

;;; ===========================================================================
;;; Credential-path refusal
;;; ===========================================================================

(def credential-path-re
  "The guard's own credential-path pattern, verbatim (the
   :guard/no-secret-path-argument rule, which `:pred/input-kv-re` compares
   with `re-matches`, so it FULL-matches a whole path). Kept beside the
   preview so the two cannot drift: a path the guard refuses as a credential
   is a path the preview refuses to read."
  (str "(?i).*("
       "/\\.ssh/(?![^/]*(\\.pub|known_hosts|authorized_keys))[^/]+"
       "|/\\.gnupg/.*|/\\.password-store/.*"
       "|/\\.aws/credentials|/\\.kube/config|/\\.docker/config\\.json"
       "|/\\.m2/settings\\.xml"
       "|/\\.(netrc|pgpass|my\\.cnf)"
       "|/id_(rsa|dsa|ecdsa|ed25519)"
       "|/\\.env(rc)?(\\.[A-Za-z0-9_-]+)?"
       "|.*\\.(pem|p12|pfx|jks|keystore|ppk|kdbx)"
       "|.*\\.key"
       ")"))

(def ^:private credential-match
  "The `:match/credential-input` spec the guard's own path rule carries, run
   through the guard's own `:pred/input-credential-path` so the preview
   refuses exactly the paths that predicate refuses (a JSON `.pfx` manifest is
   exempt through `hive-guard.core.pred.credential-text/text-file?`)."
  {:match/credential-input {:file_path credential-path-re}})

(defn- resolve-path
  "`path` resolved against `cwd` when relative."
  [cwd path]
  (if (or (str/blank? (str cwd)) (nil? path) (.isAbsolute (io/file (str path))))
    path
    (str (io/file (str cwd) (str path)))))

(defn- rooted
  "`path` resolved against `cwd`, then rooted at `/` when it is still
   relative, so the credential pattern's leading `/` anchors match `.env`,
   `.aws/credentials` and `id_rsa` given with no `cwd`."
  [cwd path]
  (let [p (str (resolve-path cwd (str path)))]
    (if (.isAbsolute (io/file p)) p (str "/" p))))

(def preview-deny-re
  "Paths the PREVIEW refuses on top of the guard's own credential rule
   (`credential-match`): a superset, because refusing to show a diff costs
   nothing while refusing the call would. Matched with `re-find` against the
   rooted path (see `rooted`)."
  #"(?i)(?:/\.aws/config$|/\.npmrc$|/\.pypirc$|/\.git-credentials$|/\.htpasswd$|/\.vault-token$|/gh/hosts\.ya?ml$|/\.claude/\.credentials\.json$|/application_default_credentials\.json$|service[-_]account[^/]*\.json$|\.tfvars(?:\.json)?$|/secrets?\.ya?ml$|/credentials\.yml\.enc$)")

(defn- canonical-path
  "The real path of absolute `p`: symlinks followed and `.`/`..` removed
   (`toRealPath`). A file that does not exist yet is its parent's real path
   joined with its name; when the parent is absent too, `p` normalised.
   nil when `p` cannot be judged at all."
  [^String p]
  (try
    (let [path (.normalize (.toAbsolutePath (java.nio.file.Paths/get p (make-array String 0))))
          real (fn [^java.nio.file.Path x]
                 (try (.toRealPath x (make-array java.nio.file.LinkOption 0))
                      (catch java.io.IOException _ nil)))]
      (str (or (real path)
               (when-let [parent (.getParent path)]
                 (when-let [rp (real parent)]
                   (.resolve ^java.nio.file.Path rp (.getFileName path))))
               path)))
    (catch Throwable _ nil)))

(defn- credential-path?
  "True when rooted path `p` is one the guard's credential-path predicate
   names, or one `preview-deny-re` names."
  [cwd p]
  (or (boolean (re-find preview-deny-re p))
      (credential-text/pred-input-credential-path
       {:cwd cwd :tool/input {:file_path p}}
       credential-match)))

(defn credential-file?
  "True when `path` (resolved against `cwd`, and judged as if rooted at `/`
   when still relative: see `rooted`) is a file the guard's own
   credential-path predicate names, or one `preview-deny-re` names: it is
   never previewed. Judged on BOTH the path as written and its canonical
   form (`canonical-path`), so a symlink to `~/.kube/config` or a
   `/.kube/./config` spelling is refused like the file it reaches. Fails
   CLOSED to true on anything that throws, because a path that could not be
   judged is a path that must not be read into a prompt, and on a path
   longer than `max-path-chars`, which no regex is ever run over."
  [cwd path]
  (try
    (let [p (rooted cwd path)]
      (or (> (count p) (long max-path-chars))
          (credential-path? cwd p)
          (let [c (canonical-path p)]
            (or (nil? c)
                (> (count c) (long max-path-chars))
                (and (not= c p) (credential-path? cwd c))))))
    (catch Throwable _ true)))

;;; ===========================================================================
;;; Tool calls -> file operations
;;; ===========================================================================

(defn- tool-key
  "`tool-name` as a case-folded string when it is a Named (string, keyword,
   symbol), else nil. Total: a non-Named `:tool/name` never throws."
  [tool-name]
  (cond
    (string? tool-name)   (str/lower-case tool-name)
    (instance? clojure.lang.Named tool-name) (str/lower-case (name tool-name))
    :else nil))

(def tool-aliases
  "Every spelling of an edit tool this preview reads, case-folded and with
   any `mcp__<server>__` prefix dropped, mapped to the op it previews:
   Claude Code (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`), the MCP floor
   and basic-tools (`file_write`, `write_file`, `edit`), opencode (`write`,
   `edit` with camelCase keys), Anthropic's text editor tool
   (`str_replace_based_edit_tool`, `str_replace_editor`) and codex
   (`apply_patch`)."
  {"write"                       :write
   "file_write"                  :write
   "write_file"                  :write
   "edit"                        :edit
   "edit_file"                   :edit
   "multiedit"                   :edit
   "notebookedit"                :notebook
   "str_replace_based_edit_tool" :text-editor
   "str_replace_editor"          :text-editor
   "apply_patch"                 :patch
   "patch"                       :patch})

(defn canonical-tool
  "The op keyword (`tool-aliases`) `tool-name` previews as, or nil. Total for
   any `tool-name`."
  [tool-name]
  (when-let [k (tool-key tool-name)]
    (get tool-aliases (str/replace k #"^mcp__.+?__" ""))))

(defn edit-tool?
  "True when `tool-name` names an edit whose change can be previewed, under
   any spelling `tool-aliases` lists. Total for any `tool-name`, including a
   non-Named value."
  [tool-name]
  (some? (canonical-tool tool-name)))

(def ^:private input-key-aliases
  "Input key spellings folded onto the snake_case keys the ops read, in
   priority order: the canonical key wins when both are present."
  [[:file_path [:filePath :path :notebook_path :notebookPath]]
   [:old_string [:oldString :old_str]]
   [:new_string [:newString :new_str]]
   [:replace_all [:replaceAll]]
   [:content [:file_text]]])

(defn normalize-input
  "Tool input `in` with every alias in `input-key-aliases` folded onto its
   canonical key (`:filePath` -> `:file_path`, `:old_str` -> `:old_string`,
   ...). A canonical key already present is kept."
  [in]
  (reduce (fn [m [k alts]]
            (if (contains? m k)
              m
              (if-let [a (first (filter #(contains? m %) alts))]
                (assoc m k (get m a))
                m)))
          (if (map? in) in {})
          input-key-aliases))

(defn- unavailable
  "The fail-open answer of a preview that cannot be built, under `reason`."
  [reason]
  {:unavailable (str reason)})

(defn- replaced!
  "`content` with `old` replaced by `new` — every occurrence when `all?`, else
   the first. Throws when `old` is absent, and BEFORE building the result
   when it would be longer than `max-read-bytes` (`grown-past-cap!`)."
  [content old new all?]
  (cond
    (not (string? content)) (throw (own-ex "file is not readable" {}))
    (not (string? old))     (throw (own-ex "old_string is missing" {}))
    (not (str/includes? content old)) (throw (own-ex "old_string not found in the file" {}))
    :else
    (let [new   (str new)
          times (if all? (occurrence-count content old) 1)]
      (grown-past-cap! (+ (count content) (* times (- (count new) (count old)))))
      (if all?
        (str/replace content old new)
        (str/replace-first content old new)))))

(defn- write-op
  "The op a Write call makes: the whole file replaced by `:content`."
  [cwd in]
  (let [p (resolve-path cwd (:file_path in))]
    (when-not (string? p) (throw (own-ex "Write carries no file_path" {})))
    (if-let [u (:unavailable (read-file p))]
      (throw (own-ex u {}))
      {:path p :before (:content (read-file p)) :after (or (:content in) "")})))

(defn- edit-op
  "The op an Edit/MultiEdit call makes: `old_string` -> `new_string` on the
   file as it is on disk. MultiEdit applies its `:edits` in order; more than
   `max-edits` of them, or any intermediate content past `max-read-bytes`
   (`replaced!`), is not previewed."
  [cwd in]
  (let [p (resolve-path cwd (:file_path in))]
    (when-not (string? p) (throw (own-ex "Edit carries no file_path" {})))
    (if-let [u (:unavailable (read-file p))]
      (throw (own-ex u {}))
      (let [before (:content (read-file p))
            edits (or (:edits in)
                      [{:old_string (:old_string in)
                        :new_string (:new_string in)
                        :replace_all (:replace_all in)}])
            _     (when (> (count edits) (long max-edits))
                    (throw (own-ex (str "more than " max-edits " edits; no diff preview") {})))
            after (reduce (fn [content {:keys [old_string new_string replace_all]}]
                            (replaced! content old_string new_string replace_all))
                          before
                          edits)]
        {:path p :before before :after after}))))

;;; --- apply_patch hunks (context-aware) ------------------------------------

(def ^:private file-header-re
  #"^\*\*\* (Add File|Update File|Delete File|Move to): (.+)$")

(defn- op-of
  "The patch op keyword a header kind names."
  [kind]
  (case kind "Add File" :add "Update File" :update "Delete File" :delete "Move to" :move))

(defn- blank-op
  "A freshly started op for `kind` at `path`."
  [kind path]
  {:op (op-of kind) :path (str/trim path) :hunks [[]]})

(defn- hunk-line
  "The `[kind line]` a hunk body line is: `+` added, `-` removed, anything
   else (leading space, or a header line) context."
  [l]
  (cond
    (str/starts-with? l "+") [:+ (subs l 1)]
    (str/starts-with? l "-") [:- (subs l 1)]
    (str/starts-with? l " ") [:= (subs l 1)]
    (str/starts-with? l "@@") nil
    (str/starts-with? l "***") nil
    :else [:= l]))

(defn- push-hunk-line
  "`acc` with `l` appended to the current op's current hunk, or a new hunk on
   a `@@` divider."
  [acc l]
  (let [cur (peek acc)]
    (cond
      (nil? cur) acc
      (str/starts-with? l "@@")
      (conj (pop acc) (update cur :hunks conj []))
      :else
      (if-let [hl (hunk-line l)]
        (conj (pop acc) (update-in cur [:hunks (dec (count (:hunks cur)))] conj hl))
        acc))))

(defn- push-patch-line
  "`acc` (vector of ops) with patch text line `l` folded in."
  [acc l]
  (if-let [[_ kind path] (re-matches file-header-re l)]
    (if (= "Move to" kind)
      (conj (pop acc) (assoc (peek acc) :move-to (str/trim path)))
      (conj acc (blank-op kind path)))
    (push-hunk-line acc l)))

(defn patch-hunks
  "The file operations of apply_patch text `text`, each with its hunks kept as
   ordered `[kind line]` lines so context locates the change."
  [text]
  (reduce push-patch-line
          []
          (str/split-lines (or text ""))))

(defn- hunk-sides
  "`{:old [lines] :new [lines]}` of one hunk: context plus removed on the old
   side, context plus added on the new side."
  [hunk]
  {:old (into [] (comp (filter old-line?) (map second)) hunk)
   :new (into [] (comp (filter new-line?) (map second)) hunk)})

(defn- occurrences
  "Every start index of contiguous `block` in vector `v`."
  [v block]
  (let [n (count block)
        m (count v)]
    (when (and (seq block) (<= n m))
      (into []
            (keep (fn [i] (when (= block (subvec v i (+ i n))) i)))
            (range (inc (- m n)))))))

(defn- apply-hunk
  "`content` with one hunk applied where its old side occurs. Throws when the
   old side is missing, or matches more than one place: an ambiguous match is
   never resolved to the first occurrence. A hunk with no old side at all (no
   context, nothing removed) places only into an empty file: anywhere else its
   position is a guess. Throws BEFORE any work when locating the hunk would
   cost more than `max-match-steps`, or when the result would be longer than
   `max-read-bytes` (`grown-past-cap!`)."
  [content {:keys [old new]}]
  (grown-past-cap! (+ (count content) (count new) (reduce + 0 (map count new))))
  (let [v    (vec (lines content))
        _    (when (> (* (count v) (count old)) (long max-match-steps))
               (throw (own-ex "the patch hunk is too costly to place; no diff preview" {})))
        hits (cond
               (seq old)  (occurrences v old)
               (empty? v) [0]
               :else      (throw (own-ex "the patch hunk has no context lines to place it" {})))]
    (cond
      (empty? hits) (throw (own-ex "the patch hunk does not match the file" {}))
      (> (count hits) 1) (throw (own-ex (str "the patch hunk matches " (count hits)
                                              " places in the file; refusing to guess") {}))
      :else
      (let [i (first hits)
            n (count old)]
        (str/join "\n" (concat (subvec v 0 i) new (subvec v (+ i n))))))))

(defn- read-before
  "`path`'s content, or throws when the read answered `:unavailable`."
  [path]
  (let [r (read-file path)]
    (if-let [u (:unavailable r)] (throw (own-ex u {})) (:content r))))

(defn- patch-new-text
  "The new text of one parsed patch op: the hunks' `:new` sides, joined. The
   `:add` op joins its single hunk; a `:move` joins every hunk."
  [sides]
  (str/join "\n" (map #(str/join "\n" (:new %)) sides)))

(defn- line-count
  "Lines of `s` as `lines` would split it, counted without splitting."
  [^String s]
  (if (or (nil? s) (zero? (.length s)))
    0
    (loop [i 0 n 1]
      (let [j (.indexOf s "\n" (int i))]
        (if (or (neg? j) (= j (dec (.length s)))) n (recur (inc j) (inc n)))))))

(defn- placing-past-cap!
  "Throw BEFORE any hunk is placed when placing `sides` into `before` would
   cost more than `max-match-steps`: every hunk rebuilds the file's line
   vector once and matches its old side against it, so the cost is file
   lines x (hunks + old lines of all hunks)."
  [before sides]
  (let [per-file (reduce + (count sides) (map (comp count :old) sides))]
    (when (> (* (long (line-count before)) (long per-file)) (long max-match-steps))
      (throw (own-ex "the patch is too costly to place; no diff preview" {})))))

(defn- patch-op->op
  "The op one parsed apply_patch file operation makes, its hunks located by
   their context lines in the file on disk (`read`, path -> content: the
   caller's read-once cache). An empty hunk (the one a file header opens
   before its first `@@`) changes nothing and is skipped. A `:delete` reads
   the file it removes; `:add` and `:move` write theirs. An `:update` whose
   placing would pass `max-match-steps` is refused before any hunk is placed
   (`placing-past-cap!`)."
  [cwd read {:keys [op path hunks move-to]}]
  (let [p      (resolve-path cwd path)
        before (read p)
        sides  (map hunk-sides (filter seq hunks))]
    (case op
      :add    {:path p :before nil :after (patch-new-text sides)}
      :delete (if (nil? before)
                (throw (own-ex "the file to delete could not be read" {}))
                {:path p :before before :after nil})
      :update (do (placing-past-cap! before sides)
                  {:path (if move-to (resolve-path cwd move-to) p)
                   :before before
                   :after (reduce apply-hunk (or before "") sides)})
      :move   {:path p :before before :after (patch-new-text sides)})))

(defn- read-once
  "A `read-before` that reads each path at most once per patch: a path named
   by several ops is read once and its content shared, never re-read."
  []
  (let [seen (atom {})]
    (fn [p]
      (let [k (str p)]
        (if (contains? @seen k)
          (get @seen k)
          (let [c (read-before p)] (swap! seen assoc k c) c))))))

(defn- op-chars
  "Characters an op's before and after sides hold."
  [{:keys [before after]}]
  (+ (count before) (count after)))

(defn- patch-ops
  "The ops of `parsed` (already checked against the credential pattern),
   built in order through one `read-once` cache. The before and after chars
   of every op are summed as it is built, and past `max-patch-chars` the
   patch is abandoned before the next op reads anything: repeating a large
   file across ops can never multiply the bounded read."
  [cwd parsed]
  (let [read (read-once)]
    (first
     (reduce (fn [[ops total] parsed-op]
               (let [op    (patch-op->op cwd read parsed-op)
                     total (+ (long total) (long (op-chars op)))]
                 (when (> total (long max-patch-chars))
                   (throw (own-ex (str "the patch touches more than " max-patch-chars
                                       " chars of files; no diff preview") {})))
                 [(conj ops op) total]))
             [[] 0]
             parsed))))

(defn- refuse-credential!
  "Throw when `path` (resolved against `cwd`) is a file the guard's credential
   pattern names: it is never previewed. A path over `max-path-chars` throws
   first, before any regex sees it."
  [cwd path]
  (when (string? path)
    (when (> (count path) (long max-path-chars))
      (throw (own-ex (str "the path is longer than " max-path-chars " chars; no diff preview") {})))
    (when (credential-file? cwd (resolve-path cwd path))
      (throw (own-ex "the file may hold credentials; no diff preview" {})))))

(defn- patch-ops-of
  "The ops an apply_patch/patch call makes, each path checked against the
   credential pattern before any file is read."
  [cwd in]
  (let [text (or (:command in) (:patch in) (:input in))]
    (when-not (string? text) (throw (own-ex "apply_patch carries no patch text" {})))
    (let [parsed (patch-hunks text)]
      (run! #(refuse-credential! cwd (:path %)) parsed)
      (patch-ops cwd parsed))))

(defn- for-file
  "The parsed patch ops of `parsed` that touch `file` (resolved against
   `cwd`), as source or as move destination. All of them when `file` is nil."
  [cwd file parsed]
  (if-not (string? file)
    parsed
    (let [target (str (resolve-path cwd file))
          hit?   (fn [p] (and (string? p) (= target (str (resolve-path cwd p)))))]
      (filterv #(or (hit? (:path %)) (hit? (:move-to %))) parsed))))

(defn- carried-patch-ops
  "The ops of the ORIGINAL apply_patch text a codex call carried as
   `:tool/patch`, narrowed to the file this (possibly split) piece addresses.
   The restated Edit's `old_string` drops the hunk's context lines, so it is
   never used to place a change when the patch itself is at hand."
  [cwd in patch]
  (let [parsed (for-file cwd (:file_path in) (patch-hunks patch))]
    (when (empty? parsed)
      (throw (own-ex "the carried patch names no operation on this file" {})))
    (run! #(refuse-credential! cwd (:path %)) parsed)
    (run! #(refuse-credential! cwd (:move-to %)) parsed)
    (patch-ops cwd parsed)))

(defn- cell-source
  "A notebook cell's `source` (a string or a vector of line strings) as one
   string."
  [cell]
  (let [s (get cell "source")]
    (if (sequential? s) (apply str s) (str s))))

(defn- notebook-cell
  "The cell with id `id` in notebook JSON text `nb`; throws when there is
   none."
  [nb id]
  (or (when (and (string? nb) id)
        (some #(when (= id (get % "id")) %) (get (json/parse-string nb) "cells")))
      (throw (own-ex "the notebook holds no such cell" {}))))

(defn- notebook-op
  "The op a NotebookEdit makes, as a diff of the ONE cell it touches:
   `edit_mode` replace (default) swaps the cell's source for `new_source`,
   insert adds a cell, delete removes one. The notebook is read through the
   bounded reader and parsed as JSON; a cell id it does not hold throws."
  [cwd in]
  (let [p (resolve-path cwd (:file_path in))]
    (when-not (string? p) (throw (own-ex "NotebookEdit carries no notebook_path" {})))
    (case (str (or (:edit_mode in) "replace"))
      "insert" {:path p :before nil :after (str (:new_source in))}
      "delete" {:path p :before (cell-source (notebook-cell (read-before p) (:cell_id in))) :after nil}
      {:path p
       :before (cell-source (notebook-cell (read-before p) (:cell_id in)))
       :after (str (:new_source in))})))

(defn- insert-after-line
  "`content` with `text` inserted after its line `n` (0 = at the top). Throws
   BEFORE building it when the result would be longer than `max-read-bytes`
   (`grown-past-cap!`)."
  [content n text]
  (grown-past-cap! (+ (count content) (count text) 1))
  (let [v (vec (lines content))
        n (max 0 (min (count v) (long n)))]
    (str/join "\n" (concat (subvec v 0 n) (lines text) (subvec v n)))))

(defn- text-editor-op
  "The op Anthropic's text editor tool (`str_replace_based_edit_tool`) makes,
   by its `command`: str_replace is an edit, create a write, insert adds
   `new_str` after `insert_line`. view and undo_edit change nothing the
   preview can show."
  [cwd in]
  (case (str (:command in))
    "str_replace" (edit-op cwd in)
    "create"      (write-op cwd in)
    "insert"      (let [p (resolve-path cwd (:file_path in))]
                    (when-not (string? p) (throw (own-ex "insert carries no path" {})))
                    {:path p :before (read-before p)
                     :after (insert-after-line (or (read-before p) "")
                                               (or (:insert_line in) 0)
                                               (str (or (:new_string in) (:insert_text in))))})
    (throw (own-ex (str "no diff preview for text editor command " (pr-str (:command in))) {}))))

(defn- ops-of
  "The file operations `event`'s edit call amounts to, in order. The tool
   name is read under any spelling `tool-aliases` lists and the input under
   any key spelling `input-key-aliases` lists. A path the guard's credential
   pattern names is never previewed. A call that carries its original
   apply_patch text (`:tool/patch`, set by the codex decoder) is previewed
   from that text, whatever tool name it was restated as."
  [event]
  (let [tool  (canonical-tool (:tool/name event))
        in    (normalize-input (:tool/input event))
        cwd   (:cwd event)
        patch (:tool/patch event)]
    (refuse-credential! cwd (:file_path in))
    (cond
      (string? patch) (carried-patch-ops cwd in patch)
      :else
      (case tool
        :write       [(write-op cwd in)]
        :edit        [(edit-op cwd in)]
        :notebook    [(notebook-op cwd in)]
        :text-editor [(text-editor-op cwd in)]
        :patch       (patch-ops-of cwd in)
        (throw (own-ex (str "no diff preview for tool " (pr-str (:tool/name event))) {}))))))

;;; ===========================================================================
;;; Preview
;;; ===========================================================================

(defn- safe-cut
  "The longest prefix of `s` of at most `n` chars that does not end on an
   unpaired high surrogate: cutting there would leave a string that is not
   valid UTF-8."
  [^String s ^long n]
  (let [s (if (> (count s) n) (subs s 0 n) s)]
    (if (and (pos? (count s))
             (Character/isHighSurrogate (.charAt s (dec (count s)))))
      (subs s 0 (dec (count s)))
      s)))

(defn- bound
  "`[text truncated?]`: `text` cut to `max-chars` on a code-point boundary,
   with an explicit closing marker stating how many characters were dropped.
   `unseen` counts characters already cut before `text` was scrubbed (see
   `scrub-window-chars`), so the marker states the whole of what is not shown."
  ([text max-chars] (bound text max-chars 0))
  ([text max-chars unseen]
   (let [max-chars (long max-chars)
         unseen    (long unseen)]
     (if (and (<= (count text) max-chars) (zero? unseen))
       [text false]
       (let [cut (safe-cut text max-chars)]
         [(str cut
               "\n... diff truncated: " (+ unseen (- (count text) (count cut)))
               " more char(s) not shown")
          true])))))

(def max-input-chars
  "Characters of new text one call may carry and still be previewed: the
   `:content` of a Write, the `old_string`/`new_string` of an Edit, every
   MultiEdit edit summed, an apply_patch text. A larger change answers
   `{:unavailable \"change too large ...\"}` BEFORE any diff or scrub work: the
   decision this preview rides on must never wait on the size of a payload a
   model chose."
  65536)

(def scrub-window-chars
  "Characters beyond `max-chars` of the raw diff handed to `scrub`. Only the
   first `max-chars` are shown; the extra window lets a credential that
   STARTS inside the shown part be recognised whole (its key, its shape)
   before the cut."
  512)

(defn- input-chars
  "Characters of text the edit call `event` carries: every string a
   previewed tool reads its change from (under any key spelling
   `normalize-input` folds), summed."
  [event]
  (let [in    (normalize-input (:tool/input event))
        len   (fn [s] (if (string? s) (count s) 0))
        edits (:edits in)]
    (+ (len (:content in)) (len (:old_string in)) (len (:new_string in))
       (len (:command in)) (len (:patch in)) (len (:input in))
       (len (:new_source in)) (len (:insert_text in))
       (len (:tool/patch event))
       (if (sequential? edits)
         (reduce + 0 (map #(if (map? %) (+ (len (:old_string %)) (len (:new_string %))) 0) edits))
         0))))

(def context-hidden-note
  "The line a preview carries when its context lines were dropped because
   the file text holds secrets (`shown-diff`)."
  "context hidden: file holds secrets")

(defn- scrubbed-window
  "`[raw window scrubbed]` of `ops` rendered with `ctx` context lines: the
   raw diff, its first `max-chars` + `scrub-window-chars`, and that window
   scrubbed."
  [ops ctx max-chars]
  (let [raw    (str/join "\n" (keep #(unified-diff (:path %) (:before %) (:after %) ctx) ops))
        window (safe-cut raw (+ (long max-chars) (long scrub-window-chars)))]
    [raw window (scrub window)]))

(def ^:dynamic *context-lines*
  "Unchanged lines of the file ON DISK shown around each change. 0, always,
   by default: a context line is text the call does not carry, so any secret
   syntax `scrub` does not know (a YAML `pw:`, an XML `<password>`, a
   .pgpass line, an `sshpass -p`) would reach the prompt verbatim. The +/-
   lines are what the operator approves; they stay, scrubbed."
  0)

(defn- shown-diff
  "`[raw window text hidden?]`: the diff of `ops` as the operator sees it,
   rendered with `*context-lines*` (0 by default: no disk context at all).
   When context is on and the window trips ANY secret pattern (`scrub`
   changed it), the diff is rendered again with NO context lines and
   `hidden?` is true so `preview` adds `context-hidden-note`. Each render is
   a bounded window of the same constant size."
  [ops max-chars]
  (let [ctx (long *context-lines*)
        [raw window text] (scrubbed-window ops ctx max-chars)]
    (if (or (zero? ctx) (= text window))
      [raw window text false]
      (let [[raw0 window0 text0] (scrubbed-window ops 0 max-chars)]
        [raw0 window0 text0 true]))))

(def ^:private key-marker-re
  "A BEGIN or END line of a private key block (PEM, OpenSSH, PGP). Literal
   prefix, bounded label: linear."
  #"-----(?:BEGIN|END) [A-Z0-9 ]{0,64}PRIVATE KEY")

(defn- key-marker?
  "True when string `s` holds a private key BEGIN/END marker."
  [s]
  (and (string? s) (boolean (re-find key-marker-re s))))

(defn- diff-preview-of
  "The preview map of `event`'s ops, its diff bounded to `max-chars`, or
   `{:unavailable ...}` when the call changes nothing. Throws as `ops-of`.
   A window, or a file on disk, holding a private key BEGIN or END marker is
   never shown: a key body cut from its BEGIN line is not recognisable as a
   secret line by line, so the whole preview answers `:unavailable`."
  [event max-chars]
  (let [ops (ops-of event)]
    (if (some (comp key-marker? :before) ops)
      (unavailable "the file holds a private key block; no diff preview")
      (let [[raw window text hidden?] (shown-diff ops max-chars)]
        (cond
          (key-marker? window)
          (unavailable "the change touches a private key block; no diff preview")

          (str/blank? text)
          (unavailable "the call changes nothing")

          :else
          (let [[bounded cut?] (bound text max-chars (- (count raw) (count window)))]
            (cond-> {:diff       (if hidden? (str context-hidden-note "\n" bounded) bounded)
                     :truncated? cut?
                     :files      (mapv :path ops)}
              hidden? (assoc :context-hidden? true))))))))

(defn- longer-than-path?
  "True when `s` is a string over `max-path-chars`."
  [s]
  (and (string? s) (> (count s) (long max-path-chars))))

(defn- line-over-path?
  "True when string `s` holds a line longer than `max-path-chars`. One
   `indexOf` pass, and nothing at all for a string shorter than the limit."
  [s]
  (and (longer-than-path? s)
       (let [^String s s]
         (loop [i 0]
           (let [j (.indexOf s "\n" (int i))
                 e (if (neg? j) (.length s) j)]
             (cond
               (> (- e i) (long max-path-chars)) true
               (neg? j) false
               :else (recur (inc j))))))))

(def ^:private patch-op-prefixes
  "The line starts that open an apply_patch file operation (`file-header-re`
   less `Move to`, which renames the op before it)."
  ["*** Add File:" "*** Update File:" "*** Delete File:"])

(defn patch-counts
  "`[ops hunks]` of apply_patch text `s`: lines opening a file operation
   (`patch-op-prefixes`) and lines opening a hunk (`@@`). One pass over the
   line starts, with no split, regex or parse: it runs BEFORE either."
  [s]
  (if-not (string? s)
    [0 0]
    (let [^String s s
          op? (fn [i] (some #(.startsWith s ^String % (int i)) patch-op-prefixes))]
      (loop [i 0 ops 0 hunks 0]
        (let [ops   (if (op? i) (inc ops) ops)
              hunks (if (.startsWith s "@@" (int i)) (inc hunks) hunks)
              j     (.indexOf s "\n" (int i))]
          (if (neg? j) [ops hunks] (recur (inc j) ops hunks)))))))

(defn- too-many-patch-parts?
  "True when patch text `s` opens more than `max-edits` file operations, or
   more than `max-edits` hunks (`patch-counts`). Each op reads a file of up to
   `max-read-bytes` and each hunk rebuilds the file it patches, so neither
   count may grow with the payload."
  [s]
  (let [[ops hunks] (patch-counts s)]
    (or (> (long ops) (long max-edits)) (> (long hunks) (long max-edits)))))

(defn- over-long-path?
  "True when the call names a path longer than `max-path-chars`: its
   `file_path` (any spelling) or, cheaply, any line of its patch text, or
   carries more than `max-edits` edits, patch file operations or patch hunks
   (`too-many-patch-parts?`). Checked before any regex runs (the
   credential-path pattern backtracks on a long segment) and before any file
   is read; a patch line that long can only be a header or a hunk line, and
   either way the call is not previewed."
  [event]
  (let [in      (normalize-input (:tool/input event))
        patches [(:command in) (:patch in) (:input in) (:tool/patch event)]]
    (boolean
     (or (longer-than-path? (:file_path in))
         (some line-over-path? patches)
         (some too-many-patch-parts? patches)
         (and (sequential? (:edits in)) (> (count (:edits in)) (long max-edits)))))))

(defn preview
  "The unified diff preview of the edit `event` carries:
   `{:diff string :truncated? bool :files [path]}` (plus
   `:context-hidden? true` when the file holds secrets: see `shown-diff`),
   or `{:unavailable reason}` when it cannot be built.

   BOUNDED WORK. A call carrying more than `max-input-chars` of text, a path
   (or patch line) over `max-path-chars`, or more than `max-edits` edits is
   not previewed at all, and only `max-chars` + `scrub-window-chars` of the
   raw diff is ever scrubbed: the work is bounded by constants, not by the
   payload. Each of these refusals is decided BEFORE any regex or diff work.

   TOTAL: catches Throwable (a guard must not break because a preview could
   not be built, and an Error is not an exception to that rule). A call whose
   tool is not an edit answers `{:unavailable \"no diff preview for tool ...\"}`
   rather than a silent nil."
  ([event] (preview event default-max-chars))
  ([event max-chars]
   (try
     (let [n (input-chars event)]
       (cond
         (not (edit-tool? (:tool/name event)))
         (unavailable (str "no diff preview for tool " (pr-str (:tool/name event))))

         (> n max-input-chars)
         (unavailable (str "change too large to preview (" n " chars, limit " max-input-chars ")"))

         (over-long-path? event)
         (unavailable (str "a path or edit count over the preview limit ("
                           max-path-chars " chars, " max-edits " edits)"))

         :else (diff-preview-of event max-chars)))
     (catch Throwable e
       (unavailable (own-reason e))))))

(defn text
  "The block appended to the question the operator reads for preview `p`.
   nil for a nil preview; a one-line reason when the preview could not be
   built."
  [p]
  (when p
    (if (:unavailable p)
      (str "\n\nDiff preview unavailable: " (:unavailable p))
      (str "\n\nDiff of the change this call would make:\n" (:diff p)))))

(def blocking-verdicts
  "Verdicts whose text the operator reads before deciding: an `:ask` and a
   `:deny`. An `:allow` or `:warn` attaches nothing, and an `:allow` is silence."
  #{:ask :deny})

(def ^:dynamic *preview*
  "`(fn [event] -> preview)`: the seam `attach` calls. Bound to `preview` by
   default; a test binds its own to inject a failure."
  nil)

(def preview-budget-ms
  "Wall-clock milliseconds `attach` waits for a preview. Past it the preview
   is abandoned (its future cancelled) and the decision carries
   `{:unavailable \"preview took too long\"}`: the hook dispatcher's own
   timeout is 5 s and a timeout there ALLOWS unjudged, so the decision must
   never wait on a preview."
  500)

(def preview-threads
  "Previews that may run at once, on `preview-pool`. A call that finds them
   all busy (an abandoned preview still finishing, say) answers
   `{:unavailable ...}` at once rather than queueing or adding a thread: a
   model can never grow the work the shared JVM does for previews."
  2)

(defonce ^:private preview-permits
  (java.util.concurrent.Semaphore. (int preview-threads)))

(defonce ^:private preview-pool
  (let [n (java.util.concurrent.atomic.AtomicLong. 0)]
    (java.util.concurrent.Executors/newFixedThreadPool
     (int preview-threads)
     (reify java.util.concurrent.ThreadFactory
       (newThread [_ r]
         (doto (Thread. ^Runnable r (str "hive-guard-diff-preview-" (.incrementAndGet n)))
           (.setDaemon true)))))))

(defn previews-in-flight
  "Previews still running on `preview-pool`, abandoned ones included."
  []
  (- (long preview-threads) (.availablePermits ^java.util.concurrent.Semaphore preview-permits)))

(defn- within-budget
  "`(build)` run on the bounded `preview-pool` and awaited at most
   `preview-budget-ms`; past it the task is cancelled and the answer is
   `{:unavailable ...}`. When every `preview-threads` permit is held the
   answer is `{:unavailable ...}` at once, before any work."
  [build]
  (let [^java.util.concurrent.Semaphore permits preview-permits]
    (if-not (.tryAcquire permits)
      (unavailable "previews are busy; no diff preview")
      (let [build (bound-fn* build)
            task  (fn [] (try (build) (finally (.release permits))))
            f    (try (.submit ^java.util.concurrent.ExecutorService preview-pool
                               ^java.util.concurrent.Callable task)
                      (catch Throwable e (.release permits) (throw e)))]
        (try
          (.get ^java.util.concurrent.Future f preview-budget-ms
                java.util.concurrent.TimeUnit/MILLISECONDS)
          (catch java.util.concurrent.TimeoutException _
            (.cancel ^java.util.concurrent.Future f true)
            (unavailable (str "preview took too long (over " preview-budget-ms " ms)")))
          (catch java.util.concurrent.ExecutionException e
            ;; rethrown as the preview threw it: `attach` answers the
            ;; decision UNCHANGED on any Throwable, as it did on a future
            (throw (or (.getCause e) e))))))))

(defn attach
  "`decision` with the diff preview of `event` attached, when the verdict is
   one the operator reads (`blocking-verdicts`) AND the event's tool is an
   edit (`edit-tool?`): the preview map under `:guard/diff-preview`, and its
   text (`text`) appended to `:guard/reason`.

   WHY THE REASON. Every encoder renders `:guard/reason`, and none of them
   has to know this namespace exists: hive-guard's own projections
   (`hive-guard.verdict-text`), hive-claude's private `ask-text` /
   `refusal-text` (Claude Code's prompt), and hive-knowledge's consent
   request (`:reason`, the MCP floor's question). A separate key reached only
   the encoders that were taught to read it, which left Claude Code and the
   consent channel without a diff.

   NEVER THE VERDICT, NEVER A THROW, NEVER A WAIT: `:guard/verdict`,
   `:guard/rule-id` and `:guard/citations` are kept exactly and the original
   reason stays the reason's prefix. A Throwable anywhere (an Error included)
   answers the decision UNCHANGED, with no preview: the ask still asks, the
   deny still denies; a failure can never turn either into an allow. The
   preview is built within `preview-budget-ms` (`within-budget`), so a slow
   one can never push the decision past the dispatcher's timeout either."
  [decision event]
  (try
    (if (and (map? decision)
             (contains? blocking-verdicts (:guard/verdict decision))
             (edit-tool? (:tool/name event)))
      (let [build (or *preview* preview)
            p     (or (within-budget #(build event))
                      (unavailable "no preview was built"))]
        (assoc decision
               :guard/diff-preview p
               :guard/reason (str (:guard/reason decision) (text p))))
      decision)
    (catch Throwable _ decision)))
