;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.match
  "Match evaluation for GuardRules — the two-stage filter behind the guard.

   Stage one is cheap and textual: `:match/tool`, `:match/tool-pattern`,
   `:match/input-pattern`. Stage two is `:match/pred`, a keyword naming a
   predicate in an OPEN registry, which confirms what a regex only suspects.

   The stages exist because a regex over a serialized tool input cannot tell a
   COMMAND from a MENTION of one: `git add -A`, `echo \"git add -A\"` and
   `clojure -e '\"git add -A\"'` are the same string to it. `:pred/argv-match`
   tokenizes the command with shell quoting in mind and matches only in head
   position, so a quoted blob collapses to a single token that matches nothing.

   A match spec is a CONJUNCTION over the keys it declares; an empty spec `{}`
   matches every event at the rule's phases. Predicate registration is the OCP
   seam: a new kind of matching is a `register-pred!`, never an edit here."
  (:require [clojure.string :as str]
            [hive-spi.guard.event :as ge]
            [hive-guard.core.interpreter-reads :as interpreter-reads]
            [hive-guard.core.argv :as argv]
            [hive-guard.core.ssh-proof :as ssh-proof]
            [hive-guard.core.shell-space :as shell-space]
            [taoensso.timbre :as log]
            [hive-guard.core.parse-cache :as parse-cache]
            [hive-guard.core.heredoc :as heredoc]
            [hive-guard.core.linear-find :as linear-find]))

;;; ===========================================================================
;;; Shell tokenization
;;; ---------------------------------------------------------------------------

(def ^:private separators #{\; \| \& \newline})

;;; ---------------------------------------------------------------------------
;;; The per-evaluation parse cache
;;; ---------------------------------------------------------------------------

(def ^:dynamic *parse-cache*
  "A mutable map holding the parses made during ONE guard evaluation, or nil.

   Every rule of an evaluation reads the same command, and a nested `sh -c`
   payload is re-read by every rule that follows nesting. With this bound,
   `tokenize`, `command-segments` and the textual stage parse each distinct
   text once per evaluation and hand the same value to every later reader.

   Bound by `with-parse-cache` (the engine's `decide` binds it), so it lives
   exactly as long as one evaluation in one binding frame: nothing carries
   over to the next evaluation or to another thread's. Unbound, every call
   parses afresh."
  nil)

(defn call-with-parse-cache
  "Call `f` with `*parse-cache*` bound to a fresh cache, unless one is
   already bound, in which case `f` shares it. The same map is bound as
   `hive-guard.core.parse-cache/*cache*`, so readers below `match` (argv)
   memoize into the one evaluation cache."
  [f]
  (if *parse-cache*
    (f)
    (let [c (java.util.HashMap.)]
      (binding [*parse-cache* c
                parse-cache/*cache* c]
        (f)))))

(defmacro with-parse-cache
  "Evaluate `body` with one parse cache shared by every parse inside it."
  [& body]
  `(call-with-parse-cache (fn [] ~@body)))

(defn memo-parse
  "The value of `(f)`, computed at most once per evaluation for the key
   `[kind k]`. `kind` names the parse (a keyword), `k` is its exact input.
   Without a bound `*parse-cache*` it simply calls `f`.

   The seam for host predicates: a predicate that derives its own reading of
   the command (hive-knowledge's test_jvm, the argv / ssh-proof readers) wraps
   it in `memo-parse` under its own `kind` and shares the evaluation's cache."
  [kind k f]
  (if-let [^java.util.HashMap c *parse-cache*]
    (let [key [kind k]]
      (if (.containsKey c key)
        (.get c key)
        (let [v (f)]
          (.put c key v)
          v)))
    (f)))

(defn- tokenize*
  "One left-to-right pass over `s`: token text accumulates in a
   StringBuilder, so the cost is linear in the length of `s`. The open quote
   is held as a primitive char code (0 when none), which keeps the quoted-span
   branch free of boxing.

   Words break ONLY where sh breaks them: on space and tab (newline is a
   separator already). Every other character, \\v, \\f, \\r, \\x1c-\\x1f,
   U+00A0, U+2003 and the rest of what `Character/isWhitespace` admits, stays
   inside its word, so a token is the argv word bash would run.

   Returns {:segs segments :open-quote? bool}: the segments `tokenize`
   answers, and whether the pass ended still inside a quoted span."
  [^String s]
  (let [n  (.length s)
        sb (StringBuilder.)
        flush (fn [toks]
                (if (pos? (.length sb))
                  (let [t (.toString sb)]
                    (.setLength sb 0)
                    (conj toks t))
                  toks))]
    (loop [i 0 q 0 toks [] segs (transient [])]
      (if (== i n)
        (let [toks (flush toks)]
          {:segs        (persistent! (if (seq toks) (conj! segs toks) segs))
           :open-quote? (not (zero? q))})
        (let [c  (.charAt s i)
              ci (int c)]
          (cond
            ;; inside a quoted span: only the matching close quote is special
            (not (zero? q)) (if (== ci q)
                              (recur (inc i) 0 toks segs)
                              (do (.append sb c) (recur (inc i) q toks segs)))
            (or (== ci 39) (== ci 34))
            (recur (inc i) (long ci) toks segs)
            (or (== ci 59) (== ci 124) (== ci 38) (== ci 10))
            (let [toks (flush toks)]
              (if (seq toks)
                (recur (inc i) 0 [] (conj! segs toks))
                (recur (inc i) 0 toks segs)))
            (or (== ci 32) (== ci 9))
            (recur (inc i) 0 (flush toks) segs)
            :else
            (do (.append sb c) (recur (inc i) 0 toks segs))))))))

(defn- token-pass
  "The memoized `tokenize*` pass over `s`, shared by `tokenize` and
   `open-quote?` so one evaluation scans each distinct text once."
  [s]
  (memo-parse ::tokenize s #(tokenize* s)))

(defn tokenize
  "Split a shell command string into segments of tokens.

   A segment is one command in a `;`/`|`/`&&`/newline sequence. Quoting is
   respected: a quoted span never splits, so `-e \"a b c\"` is two tokens, not
   four. Words break on space and tab only, as sh breaks them: \\v, \\r,
   U+2003 and the like are word characters. Returns a vector of token vectors
   (strings, quotes stripped).

   Not a shell parser. Command substitution `$(…)` and backslash escapes are
   treated as ordinary characters — see `argv-match?` for what that costs."
  [s]
  (if (shell-space/blank? s)
    []
    (:segs (token-pass s))))

(defn open-quote?
  "True when `tokenize` reaches the end of `s` still inside a quoted span, an
   unbalanced `'` or `\"`. sh would refuse such a command or read on past it,
   so its tokens are not the words sh runs. Read from the same memoized pass
   as `tokenize`, so asking costs no second scan. Pure."
  [s]
  (boolean (and (string? s)
                (not (shell-space/blank? s))
                (:open-quote? (token-pass s)))))

(def ^:private shell-heads #{"sh" "bash" "zsh" "dash" "ash" "ksh"})

(defn- basename
  [s]
  (if (str/includes? s "/") (last (str/split s #"/")) s))

(defn- nested-segments
  "Segments hidden inside `sh -c \"…\"`, and inside a flag value a tool runs as a
   command (`rsync -e CMD`, see `argv/nested-commands`). Without this, wrapping
   a command in a shell would evade every head-position match. A segment's
   leading `NAME=value` env prefixes are dropped before its head is read, so
   `FOO=1 sh -c \"cat K\"` is a shell too. Nesting is followed a few levels
   deep, so `rsync -e 'sh -c \"cat K\"'` reaches `cat K`."
  ([segments] (nested-segments segments 4))
  ([segments depth]
   (when (pos? depth)
     (let [found (mapcat (fn [toks]
                           (let [real    (argv/strip-env-prefix toks)
                                 head    (basename (or (first real) ""))
                                 payload (when (contains? shell-heads head)
                                           (second (drop-while #(not= "-c" %) real)))]
                             (mapcat tokenize (cond-> (vec (argv/nested-commands toks))
                                                payload (conj payload)))))
                         segments)]
       (concat found (nested-segments found (dec depth)))))))

(def ^:dynamic *cwd*
  "The working directory of the event being matched, or nil. `matches?` binds
   it, so a segment expander can resolve a relative path the command names."
  nil)

(defonce ^:private segment-expanders (atom {}))

(defn register-segment-expander!
  "Register `f` under `k` as a source of further command segments.
   `f` is (fn [command segments] -> seq of token vectors): the segments a
   command runs that its own text does not spell, such as the commands of a
   script file it executes. While a rule is matched, `*cwd*` holds the
   event's directory (nil when unknown). Returns k."
  [k f]
  (swap! segment-expanders assoc k f)
  k)

(defn unregister-segment-expander!
  "Remove the segment expander registered under `k`. Returns k."
  [k]
  (swap! segment-expanders dissoc k)
  k)

(defn registered-segment-expanders
  "The set of currently registered segment-expander keys."
  []
  (set (keys @segment-expanders)))

(defn- segment?
  [x]
  (and (sequential? x) (seq x) (every? string? x)))

(defn- expanded-segments
  "What the registered expanders add for `command`. An expander that throws, or
   answers something that is not a segment, contributes nothing."
  [command segments]
  (into []
        (mapcat (fn [[_ f]]
                  (try (into [] (comp (filter segment?) (map vec)) (f command segments))
                       (catch Throwable _ []))))
        @segment-expanders))

(defn- own-segments
  "`s`'s own segments followed by those nested inside `sh -c` and run-as-command
   flag values. Parsed once per evaluation for each distinct text."
  [s]
  (memo-parse ::own-segments s
              #(let [segs (tokenize s)]
                 (into (vec segs) (nested-segments segs)))))

(defn command-segments
  "All command segments in `s`: its own, those nested inside `sh -c`, and
   those the registered segment expanders contribute."
  [s]
  (memo-parse ::command-segments [s *cwd*]
              #(let [own (own-segments s)]
                 (into own (expanded-segments s own)))))

;;; ===========================================================================
;;; argv matching
;;; ---------------------------------------------------------------------------

(defn rule-pattern
  "The compiled regex for the rule-supplied pattern SOURCE `p`, compiled once
   per evaluation. THROWS on a source that does not parse: a malformed pattern
   is a rule that cannot judge, and `matches?` fails such a rule closed. It
   must never quietly read as \"matches nothing\", which would disarm a deny."
  [p]
  (memo-parse ::pattern p #(re-pattern p)))

(defn- token-matches?
  "Full-match of the rule-supplied pattern source against `text`. Throws on an
   unparseable source (see `rule-pattern`)."
  [pattern text]
  (boolean (re-matches (rule-pattern pattern) text)))

(defn- git-command-args
  [tokens]
  (loop [tokens (seq tokens)]
    (let [option (first tokens)]
      (cond
        (nil? option) nil
        (#{"-c" "-C" "--git-dir" "--work-tree" "--namespace" "--config-env"} option)
        (recur (nnext tokens))
        (some #(str/starts-with? option %) ["-c=" "-C=" "--git-dir="
                                                "--work-tree=" "--namespace="
                                                "--config-env="])
        (recur (next tokens))
        (#{"--bare" "--no-pager" "--paginate" "--no-replace-objects"
           "--literal-pathspecs" "--glob-pathspecs" "--noglob-pathspecs"
           "--icase-pathspecs"} option) (recur (next tokens))
        :else tokens))))

(defn argv-match?
  "True if any command segment of `command` invokes `argv`.

   `argv` is a vector whose FIRST element is the command name, compared
   exactly against the segment head's basename, and whose remaining elements
   are regex sources FULL-matched against the segment's other tokens, in any
   order. For git, a SECOND element naming a subcommand must match immediately
   after any global git options; subsequent patterns match remaining tokens in
   any order. A flag pattern (e.g. --no-verify) still matches any argument.
   So [\"git\" \"commit\" \"-(a|am|ma)\"] matches `git commit -am x` and
   `/usr/bin/git -c k=v commit -a`, and does NOT match `git stash push` when
   looking for [\"git\" \"push\"], or `echo 'git commit -a'` — the quoted blob
   is one token that full-matches nothing.

   Known limit: `$(…)` substitution is not expanded, so a command assembled at
   runtime is invisible here. That is what the textual pre-filter is for."
  [command argv]
  (let [[head & pats] argv]
    (boolean
     (some (fn [toks]
             (and (= head (basename (or (first toks) "")))
                  (let [more (rest toks)
                        [first-pat & remaining-pats] pats
                        [subcommand & git-args] (when (= head "git")
                                                  (git-command-args more))]
                    (if (and (= head "git") first-pat
                             (not (or (str/starts-with? first-pat "-")
                                      (str/starts-with? first-pat "(-"))))
                      (and (token-matches? first-pat (or subcommand ""))
                           (every? (fn [p] (some #(token-matches? p %) git-args))
                                   remaining-pats))
                      (every? (fn [p] (some #(token-matches? p %) more)) pats)))))
           (command-segments (or command ""))))))

;;; ===========================================================================
;;; Write targets — what a command puts bytes into
;;; ---------------------------------------------------------------------------

(def ^:private redirect-ops #{">" ">>" "1>" "2>" ">|"})

(def ^:private in-place-flags
  "Head basename -> the flag shape that turns that editor into a writer.
   DOTALL, so a word holding \\r or U+2028 still matches as the word it is."
  {"sed"  #"(?s)--in-place(=.*)?|-[a-zA-Z]*i.*"
   "perl" #"(?s)-[a-zA-Z]*i.*"
   "ruby" #"(?s)-[a-zA-Z]*i.*"})

(def ^:private dest-verbs
  "Commands whose LAST non-flag operand is the file they write."
  #{"cp" "mv" "install" "rsync" "ln"})

(def ^:private node-write-re
  "The method half of a node filesystem write, as a regex SOURCE: everything up
   to and including the opening paren, so a caller only has to spell what the
   first argument looks like.

   The RECEIVER is deliberately unpinned. `fs`, `fsp`, `fse` and
   `require('fs')` are all in use and an import can be named anything, so what
   carries the meaning is the METHOD name. Only methods whose FIRST argument is
   the DESTINATION are listed: `copyFile` is absent because its first argument
   is the source, and a bare `.write(` is absent because it is a socket's as
   often as a file's."
  (str "[\\w$)\\]]\\s*\\.\\s*"
       "(?:writeFileSync|writeFile|appendFileSync|appendFile"
       "|createWriteStream|outputFileSync|outputFile)"
       "\\s*\\(\\s*"))

(def ^:private interpreter-writes
  "Regexes whose group 1 is a path an interpreter opens for writing. Applied
   to the RAW command text, not to tokens: a heredoc body reaches the
   tokenizer as one flattened token with its quotes already stripped."
  [#"open\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"][^'\"]*[wax+][^'\"]*['\"]"
   #"\(\s*spit\s+\"([^\"]+)\""
   #"['\"]([^'\"]+)['\"]\s*\)?\s*\.write_text\("
   #"\bFile\.(?:write|binwrite)\s*\(\s*['\"]([^'\"]+)['\"]"
   (re-pattern (str node-write-re "['\"]([^'\"]+)['\"]"))])

(def ^:private join-call-re
  "Group 1 is the ARGUMENT LIST of a path-join call: `os.path.join(a, 'b')`,
   `posixpath.join(…)`, node's `path.join(…)`, `.joinpath(…)`.

   The QUALIFIER is required. A bare `join(` is `str.join` or
   `clojure.string/join` at least as often as it is a path, and a rule that
   fires on those is worse than one that misses a path."
  #"(?:os\.path|posixpath|path|Path)\s*\.\s*join(?:path)?\s*\(([^()]*)\)")

(def ^:private join-src (str join-call-re))

(defn- literal-join
  "The path a join ARGUMENT LIST spells, as far as its string literals go.

   Non-literal arguments are DROPPED rather than guessed, so
   `os.path.join(HOME, '.claude', 'settings.json')` reads as
   `.claude/settings.json`: a fragment `re-find` still recognizes, and one that
   claims nothing about where HOME points. nil when the list holds no literal
   at all, which is the honest answer for `join(a, b)`."
  [arglist]
  (let [parts (->> (re-seq #"['\"]([^'\"]*)['\"]" (or arglist ""))
                   (map second)
                   (remove str/blank?))]
    (when (seq parts)
      (str/replace (str/join "/" parts) #"/{2,}" "/"))))

(def ^:private written-name-res
  "Regexes whose group 1 is a NAME that receives bytes: the path is written
   THROUGH the name rather than spelled at the call site.

     p.write_text(x)    p.open('w')    open(p, 'w')    (spit p x)
     File.write(p, x)   fs.writeFileSync(p, x)

   `.open(` needs its MODE argument to count, unlike the unconditional write
   methods: opening a path for reading is not writing it."
  [#"\b([A-Za-z_]\w*)\s*\.\s*(?:write_text|write_bytes|writelines|write)\s*\("
   #"\b([A-Za-z_]\w*)\s*\.\s*open\s*\(\s*['\"][^'\"]*[wax+]"
   #"\b(?:io\.)?open\s*\(\s*([A-Za-z_]\w*)\s*,\s*['\"][^'\"]*[wax+]"
   #"\bFile\.(?:write|binwrite)\s*\(\s*([A-Za-z_]\w*)\s*[,)]"
   #"\(\s*spit\s+([A-Za-z_][\w*+!?<>-]*)"
   (re-pattern (str node-write-re "([A-Za-z_$][\\w$]*)\\s*[,)]"))])

(def ^:private written-join-res
  "Regexes whose group 1 is the argument list of a join call that IS the
   destination of a write, resolved through `literal-join`.

   Same discipline as `bound-path-writes`: locate the WRITE first, resolve the
   expression second. A join call on its own says nothing about writing, and
   scanning for joins and then asking what becomes of each is the order that
   shell quoting defeats."
  [(re-pattern (str "open\\s*\\(\\s*" join-src "\\s*,\\s*['\"][^'\"]*[wax+]"))
   (re-pattern (str join-src "\\s*\\)?\\s*\\.\\s*(?:write_text|write_bytes|writelines)\\s*\\("))
   (re-pattern (str node-write-re join-src))
   (re-pattern (str "\\(\\s*spit\\s+" join-src))])

(defn- name-bound-to
  "The path bound to the NAME `v` in `command`, or nil. Covers the binders that
   appear in practice: `v = Path('f')`, `v = 'f'`, `[v \"f\"]`, and a value
   ASSEMBLED by a path join, `v = os.path.join(HOME, 'f')`.

   Anchoring on the name is what keeps this precise. A free scan for any
   `name = 'string'` is defeated by shell quoting: the opening quote of a
   `-e '(...)'` argument reads as the start of a string literal, and the match
   swallows the region the real binding lives in. The join binder keeps that
   anchor and bounds its filler to one statement, so it cannot reach across a
   `;` into somebody else's join."
  [command v]
  (let [q (java.util.regex.Pattern/quote v)]
    (or (some #(second (re-find % command))
              [(re-pattern (str "\\b" q "\\s*=\\s*(?:pathlib\\.)?Path\\s*\\(\\s*['\\\"]([^'\\\"]+)['\\\"]"))
               (re-pattern (str "\\b" q "\\s*=\\s*['\\\"]([^'\\\"]+)['\\\"]"))
               (re-pattern (str "\\b" q "\\s+['\\\"]([^'\\\"]+)['\\\"]"))])
        (some-> (re-find (re-pattern (str "\\b" q "\\s*=\\s*[^\\n;]{0,120}?" join-src))
                         command)
                second
                literal-join))))

(defn- flagless-operands
  [toks]
  (remove #(str/starts-with? % "-") (rest toks)))

(defn- redirect-targets
  [toks]
  (let [v (vec toks)]
    (keep-indexed
     (fn [i t]
       (if (redirect-ops t)
         (get v (inc i))
         (second (re-matches #"(?s)\d?>{1,2}\|?(.+)" t))))
     v)))

(declare strip-redirects)

(defn- argv-targets
  "Paths one segment's argv writes. A copy verb's destination is read two
   ways and UNIONED, never fewer: the
   original last flagless operand, and `argv/copy-destinations` over the argv
   without env prefixes or redirections, which reads `-t D`,
   `--target-directory=D` and its getopt_long abbreviations."
  [toks]
  (let [head     (basename (or (first toks) ""))
        args     (rest toks)
        in-place (in-place-flags head)
        real     (strip-redirects (argv/strip-env-prefix toks))]
    (concat
     (cond
       (= "tee" head)    (flagless-operands toks)
       (dest-verbs head) (some-> (seq (flagless-operands toks)) last vector)
       (= "dd" head)     (keep #(second (re-matches #"(?s)of=(.+)" %)) args)

       (and in-place (some #(re-matches in-place %) args))
       (flagless-operands toks)

       :else nil)
     (when (argv/copy-verbs (basename (or (first real) "")))
       (argv/copy-destinations real)))))

(defn- bound-path-writes
  "Paths bound to a NAME and written through it later:

     p = Path('f')   ...   p.write_text(x)
     p = 'f'         ...   open(p, 'w')
     [p \"f\"]         ...   (spit p x)

   `interpreter-writes` only sees the one-liner `Path('f').write_text(`, but
   binding the path first is how the idiom is normally written, so without this
   a script that binds it is invisible.

   Found by locating the WRITE first and resolving its name second. The reverse
   order, scanning for bindings and then checking each is written through, is
   what an earlier version did, and shell quoting defeats it."
  [command]
  (->> written-name-res
       (mapcat #(re-seq % command))
       (keep (fn [[_ v]] (name-bound-to command v)))))

(defn- join-path-writes
  "Paths ASSEMBLED by a path join and written in the same expression:

     open(os.path.join(HOME, '.claude', 'x'), 'w')
     Path(os.path.join(d, 'src', 'x.clj')).write_text(s)
     fs.writeFileSync(path.join(d, 'src', 'x.clj'), s)

   A join bound to a name first is `bound-path-writes`' business; this layer is
   the inline case."
  [command]
  (keep (fn [[_ args]] (literal-join args))
        (mapcat #(re-seq % command) written-join-res)))

(def ^:private shell-assignment-re
  "Group 1 is a shell NAME, and one of groups 2-4 the value it is assigned:
   single-quoted, double-quoted, or bare. Matches at a segment head and as an
   env prefix, which are the same syntax. Word breaks are sh's own (space,
   tab, newline), so a bare value keeps a \\v or U+2003 it holds."
  #"(?:^|[;&|(]|[ \t\n])(?:export[ \t\n]+)?([A-Za-z_]\w*)=(?:'([^']*)'|\"([^\"]*)\"|([^ \t\n;&|<>]+))")

(defn- shell-var-bindings
  "Map of shell NAME -> the first value assigned to it in `command`.

   First assignment wins: a name reassigned later still resolves to something
   this layer can judge, and a write through the earlier value is the one a
   rule must not miss."
  [command]
  (reduce (fn [m [_ n single double bare]]
            (let [v (or single double bare)]
              (if (or (shell-space/blank? v) (contains? m n))
                m
                (assoc m n v))))
          {}
          (re-seq shell-assignment-re command)))

(defn- paren-depth
  [s]
  (- (count (re-seq #"\(" s)) (count (re-seq #"\)" s))))

(defn- reglue-substitutions
  "`toks` with an unquoted `$( … )` span put back into the single token it is.

   The tokenizer treats `$(` as ordinary characters, so
   `> $(dirname src/a.clj)/b.clj` arrives as TWO tokens and the redirect layer
   reports only `$(dirname`, losing the path entirely. Rejoining is not
   evaluation: the target stays literally `$(dirname src/a.clj)/b.clj`, which is
   what a path pattern needs to read. A span that never closes swallows the rest
   of the segment, which is what the shell does with it too.

   Deliberately local to the write layer. Gluing at the TOKENIZER would hide a
   `$(…; …)` sub-command from `argv-match?`, which judges head position."
  [toks]
  (:out (reduce (fn [{:keys [out depth]} t]
                  (if (pos? depth)
                    {:out   (conj (pop out) (str (peek out) " " t))
                     :depth (+ depth (paren-depth t))}
                    {:out   (conj out t)
                     :depth (if (str/includes? t "$(") (max 0 (paren-depth t)) 0)}))
                {:out [] :depth 0}
                toks)))

(defn- expand-shell-vars
  "`target` with every `$NAME` / `${NAME}` that `bindings` knows replaced by
   its value. A name with no binding is left spelled as it was, so an
   unresolvable target stays visibly unresolved instead of collapsing."
  [bindings target]
  (if (or (empty? bindings) (not (str/includes? target "$")))
    target
    (str/replace target #"\$\{?([A-Za-z_]\w*)\}?"
                 (fn [[whole n]] (or (bindings n) whole)))))

(defn write-targets
  "Every path `command` would WRITE, by whatever verb it puts the bytes there.

   Three layers, unioned and deduplicated:
     redirection   `> f`, `>> f`, `2> f`, `>|f`, in any segment
     writer verbs  `tee f`, `sed -i … f`, `perl -i … f`, `dd of=f`, and the
                   destination operand of cp/mv/install/rsync/ln
     interpreters  `open(\"f\", \"w\")`, `(spit \"f\" …)`, `.write_text(`,
                   `File.write(\"f\", …)`, node's `fs.writeFileSync(\"f\", …)`,
                   a path bound to a name then written through it, and a path
                   ASSEMBLED by `os.path.join` / `path.join` at the write
                   itself - all read from the raw text so a heredoc body stays
                   legible

   A target the two token layers produce is resolved against the shell
   assignments in the same command, so `f=src/x.clj … > \"$f\"` reports
   `src/x.clj` rather than `$f`, and an unquoted `$( … )` target is reglued
   into the one token it is before that resolution runs.

   Returns a vector of target strings, empty when this layer sees no write.
   Over-reports rather than under-reports: an operand that is a script rather
   than a path (`sed -i 's/a/b/' f`) is included, because only the caller's
   pattern can say which operands it cares about. Pure; never throws.

   Known limit: the interpreter layer reads raw text, so a QUOTED mention of
   `open(\"f\", \"w\")` reports a target the shell would never write. The two
   token-based layers do not have that flaw - a quoted blob is one token."
  [command]
  (let [command (or command "")
        segs    (map reglue-substitutions (command-segments command))
        expand  (partial expand-shell-vars (shell-var-bindings command))]
    (into []
          (comp cat (remove shell-space/blank?) (distinct))
          [(map expand (mapcat redirect-targets segs))
           (map expand (mapcat argv-targets segs))
           (mapcat #(map second (re-seq % command)) interpreter-writes)
           (bound-path-writes command)
           (join-path-writes command)])))

;;; ===========================================================================
;;; Read targets — what a command puts on the transcript
;;; ---------------------------------------------------------------------------

(def ^:private reader-verbs
  "Head basenames whose flagless operands are files whose CONTENT the command
   discloses.

   Printing verbs only. `ssh -i key`, `gpg --import`, `kubeseal --cert` and
   `git -c core.sshCommand` all CONSUME a credential file without putting it
   anywhere a reader can see, and denying those would forbid using a key for
   the purpose it exists for. What this set names is the act of turning a file
   into output.

   `sed` and `perl` are here for their printing modes; their in-place modes are
   already `write-targets`' business, and a command that both reads and writes
   a secret is caught either way."
  #{"cat" "bat" "tac" "nl" "rev" "head" "tail" "less" "more" "most" "pg"
    "xxd" "od" "hexdump" "strings" "base64" "base32" "uuencode" "openssl"
    "grep" "egrep" "fgrep" "rg" "ag" "ack" "awk" "gawk" "mawk" "sed" "perl"
    "cut" "sort" "uniq" "column" "fold" "paste" "expand" "unexpand" "pr"
    "jq" "yq" "xmllint" "view" "vi" "vim" "nvim" "nano" "diff" "cmp" "vimdiff"})

(def ^:private read-redirect-ops #{"<" "0<"})

(defn- redirect-sources
  [toks]
  (let [v (vec toks)]
    (keep-indexed
     (fn [i t]
       (if (read-redirect-ops t)
         (get v (inc i))
         (second (re-matches #"(?s)0?<(.+)" t))))
     v)))

(def ^:private redirect-op-re #"^\d?(?:>{1,2}\|?|<)$")
(def ^:private attached-redirect-re #"(?s)\d?(?:>{1,2}\|?|<).+")

(defn- strip-redirects
  "Tokens with redirection removed: an operator, the operand it consumes, and
   the attached `>file` / `<file` spellings. What remains is the argv proper.

   Without this, `cat a > b` would report the WRITE target `b` as something the
   command discloses, and `cat < f` would report the operator itself."
  [toks]
  (loop [[t & more] (seq toks) acc []]
    (cond
      (nil? t)                            acc
      (re-matches redirect-op-re t)       (recur (rest more) acc)
      (re-matches attached-redirect-re t) (recur more acc)
      :else                               (recur more (conj acc t)))))

(defn- key-consumer-rest
  "The tokens of the ssh command string `s` left once its key operands are
   removed, when `ssh-proof/key-consumer-rest` proves that `s`, split and
   dequoted by `tokenize`, is one ssh argv made only of allowlisted tokens.
   nil otherwise, and nothing is subtracted."
  [s]
  (let [segs (tokenize s)]
    (when (= 1 (count segs))
      (ssh-proof/key-consumer-rest (first segs)))))

(defn- staging-sources
  "[token index] pairs: the read targets of the original operand reading, kept
   as the base every newer reading only adds to. A printing verb's flagless
   operands; a copy verb's flagless operands but the last, so a remote-shell
   string like `-e \"ssh -i K\"` is one whole token here."
  [toks]
  (let [head (basename (or (first toks) ""))
        bare (strip-redirects toks)
        ops  (keep-indexed (fn [i t] (when (and (pos? i) (not (str/starts-with? t "-")))
                                       [t i]))
                           bare)]
    (cond
      (reader-verbs head) ops
      (dest-verbs head)   (butlast ops)
      (= "dd" head)       (keep #(some-> (re-matches #"(?s)if=(.+)" %) second (vector nil))
                                (rest toks))
      :else nil)))

(defn- argv-sources
  "Source paths a segment's argv discloses, MONOTONE over the original reading:
   (staging base ∪ argv reading) minus proven key consumers.

   The base is `staging-sources`. The argv reading drops leading `NAME=value`
   env prefixes, so `GIT_SSH_COMMAND=\"ssh -i K\" cat SECRET` is judged by `cat`,
   and reads a copy verb through `hive-guard.core.argv`: its sources plus
   the files its flags make it read (`rsync --files-from F`, `-M--files-from=F`).
   A remote-shell string that is not a pure key consumer is a target whole.

   The only token ever subtracted is an rsync `-e`/`--rsh` string named in the
   `:rsh` set of `proven`, the `ssh-proof/pull-proof` answer for the one
   segment `proven` carries as `:toks`; it is replaced by its remaining
   tokens. With `proven` nil no segment subtracts anything."
  [proven toks]
  (let [real (argv/strip-env-prefix toks)
        head (basename (or (first real) "")) 
        bare (strip-redirects real)
        proof? (and (some? proven) (= (:toks proven) toks) (= (count real) (count toks)))
        consumer #(when (and proof? (contains? (:rsh proven) %)) (key-consumer-rest %))
        consumers (into {} (keep (fn [[v i]] (when-let [r (consumer v)] [i r])))
                        (argv/rsh-values bare))
        base (mapcat (fn [[t i]] (if-let [r (get consumers i)] r [t]))
                     (staging-sources toks))
        dirty-rsh (when (= "rsync" head)
                    (keep (fn [[f v]] (when (and (#{"-e" "--rsh"} f) (nil? (consumer v))) v))
                          (:values (argv/parse bare))))]
    (concat base
            dirty-rsh
            (cond
              (reader-verbs head)    (flagless-operands bare)
              (argv/copy-verbs head) (concat (argv/copy-sources bare) (argv/read-values bare))
              (= "dd" head)          (keep #(second (re-matches #"(?s)if=(.+)" %)) (rest real))
              :else nil))))

(defn read-targets
  "Every path `command` would DISCLOSE, by whatever verb puts its bytes on the
   transcript.

   The mirror of `write-targets`, and it exists because the two questions have
   different answers: a rule about credential hygiene cares that a file was
   PRINTED, and no amount of write-target extraction sees `cat ~/.ssh/id_rsa`.

   Three layers, unioned and deduplicated:
     redirection   `cmd < f`, `cmd 0<f`
     reader verbs  the flagless operands of a printing verb, the SOURCE
                   operands of cp/mv/rsync/install/ln, `dd if=f`
     interpreters  `(slurp \"f\")`, `open(\"f\")`, `.read_text(`, `io/reader`

   A key handed to ssh through `rsync -e` is not a target, but only when the
   whole command is one simple command of printable ASCII the tokenizer splits
   as sh does (see `ssh-proof/single-copy-command?`) AND it is the narrow pull
   shape `ssh-proof/pull-proof` proves: absolute rsync and ssh heads, keys
   under `~/.ssh/`, every source on a host named in `pull-hosts` (the rule's
   `:match/ssh-pull-hosts`), no glob, no unknown option. With no `pull-hosts`
   (the one-argument arity, an empty list, or any value that is not a
   collection) nothing is ever subtracted.

   Over-reports rather than under-reports: `grep pat f` yields both `pat` and
   `f`, because only the caller's pattern can say which operand it cares about.
   That trade is safe HERE in a way it would not be for a general rule, because
   the patterns this feeds are narrow enough that a false operand never matches.

   Pure; never throws."
  ([command] (read-targets command nil))
  ([command pull-hosts]
   (let [command    (or command "")
         pull-hosts (ssh-proof/pull-hosts pull-hosts)
         segs       (command-segments command)
         own        (tokenize command)
         split      #(let [s (tokenize %)] (when (= 1 (count s)) (first s)))
         proven     (when (and (seq pull-hosts)
                               (ssh-proof/single-copy-command? command own (open-quote? command)))
                      (when-let [p (ssh-proof/pull-proof (first own) split pull-hosts)]
                        (assoc p :toks (first own))))]
     (into []
           (comp cat (remove shell-space/blank?) (distinct))
           [(mapcat redirect-sources segs)
            (mapcat (partial argv-sources proven) segs)
            (interpreter-reads/paths command)]))))

(defn read-hint
  "The text a refusal of `command` by a read rule should carry when the
   command runs rsync in any segment: the one shape under which a key handed
   to ssh is not counted as a read, and the ssh-pull host list it depends on.
   `pull-hosts` is the rule's `:match/ssh-pull-hosts`. nil for any other
   command. Pure."
  ([command] (read-hint command nil))
  ([command pull-hosts]
   (when (some #(= "rsync" (basename (or (first (argv/strip-env-prefix %)) "")))
               (command-segments (or command "")))
     (let [allowed (ssh-proof/pull-hosts pull-hosts)
           own     (first (tokenize (or command "")))
           missing (when (some-> own first basename (= "rsync"))
                     (remove allowed (ssh-proof/source-hosts own)))]
       (str "A key handed to ssh is not counted as a read only in this exact shape: "
            ssh-proof/allowed-shape
            " (one simple command of printable ASCII; absolute /usr/bin/rsync or "
            "/bin/rsync head; exactly one -e or --rsh whose program is an absolute "
            "/usr/bin/ssh or /bin/ssh; every -i or IdentityFile under ~/.ssh/; every "
            "source remote host:path on a host in ssh-pull-hosts; no glob, no local "
            "source, no option outside the allowlist). ssh-pull-hosts is "
            (if (seq allowed) (str/join ", " (sort allowed)) "empty")
            "."
            (when (seq missing)
              (str " To pull from " (str/join ", " missing)
                   ", ask the operator to add "
                   (if (= 1 (count missing)) "it" "them")
                   " to ssh-pull-hosts (:match/ssh-pull-hosts on the rule).")))))))

(defn print-targets
  "Paths whose contents a shell command prints: input redirections, printing
   reader verbs, dd if= and interpreter reads. Copy and move source operands
   are excluded; use read-targets when consumption alone matters. Pure."
  [command]
  (let [command (or command "")
        segs (command-segments command)
        printing-argv (fn [toks]
                        (let [head (basename (or (first toks) ""))]
                          (cond
                            (reader-verbs head) (flagless-operands (strip-redirects toks))
                            (= "dd" head) (keep #(second (re-matches #"(?s)if=(.+)" %)) (rest toks)))))]
    (into []
          (comp cat (remove shell-space/blank?) (distinct))
          [(mapcat redirect-sources segs)
           (mapcat printing-argv segs)
           (interpreter-reads/paths command)])))

;;; ===========================================================================
;;; Printed environment: which variables a command puts on the transcript
;;; ---------------------------------------------------------------------------

(def ^:private redirect-amp
  "Stand-in for an `&` that belongs to a redirection (`&>f`, `>&2`): U+0001,
   which no command text contains and `tokenize` does not split on."
  (char 1))

(defn- shell-pipelines
  "`s` split on its UNQUOTED control operators: a vector of pipelines, each a
   vector of stage strings. `;`, `&&`, `||`, `&` and newline end a pipeline, a
   single `|` (or `|&`) ends a stage. Quotes are kept in the stage text so
   `tokenize` still sees them. A stage holding only space, tab and newline is
   dropped; one holding any other character, \\v or U+2003 included, is a
   word to sh and is kept.

   An unquoted `&` touching a `>` is a redirection (`&>f`, `>&2`), not a
   separator, and is written as `redirect-amp` so that `tokenize`, which
   splits on every `&`, keeps the redirection in one token."
  [s]
  (let [n (count s)
        at (fn [i] (when (< -1 i n) (.charAt ^String s (int i))))]
    (loop [i 0 q nil cur "" stages [] acc []]
      (if (>= i n)
        (->> (conj acc (conj stages cur))
             (mapv #(filterv (complement shell-space/blank?) %))
             (filterv seq))
        (let [c (at i) nxt (at (inc i)) prv (at (dec i))]
          (cond
            q                         (recur (inc i) (if (= c q) nil q) (str cur c) stages acc)
            (#{\' \"} c)              (recur (inc i) c (str cur c) stages acc)
            (and (= c \|) (= nxt \|)) (recur (+ i 2) nil "" [] (conj acc (conj stages cur)))
            (and (= c \|) (= nxt \&)) (recur (+ i 2) nil "" (conj stages cur) acc)
            (= c \|)                  (recur (inc i) nil "" (conj stages cur) acc)
            (and (= c \&) (or (= nxt \>) (= prv \>)))
            (recur (inc i) nil (str cur redirect-amp) stages acc)
            (and (= c \&) (= nxt \&)) (recur (+ i 2) nil "" [] (conj acc (conj stages cur)))
            (#{\& \; \newline} c)     (recur (inc i) nil "" [] (conj acc (conj stages cur)))
            :else                     (recur (inc i) nil (str cur c) stages acc)))))))

(defn- mask-single-quoted
  "`s` with every `$` inside a single-quoted span escaped as `\\$`. The shell
   expands nothing between single quotes, and `tokenize` strips the quotes, so
   the escape is what keeps `echo '$X'` from reading as a reference to X."
  [s]
  (:out (reduce (fn [{:keys [q] :as st} c]
                  (cond
                    (= q \')       (-> st (update :out str (if (= c \$) "\\$" c))
                                       (assoc :q (when-not (= c \') q)))
                    (= q \")       (-> st (update :out str c) (assoc :q (when-not (= c \") q)))
                    (#{\' \"} c)   (-> st (update :out str c) (assoc :q c))
                    :else          (update st :out str c)))
                {:q nil :out ""}
                s)))

(def ^:private stdout-redirect-re
  "A token that sends stdout somewhere, detached (`>`) or attached (`>f`).
   Group 1 is the attached target, every character of it: a token is already
   one sh word, so \\v or U+2003 inside it belongs to the target.
   U+0001 is the `&` `shell-pipelines` kept."
  #"(?s)^(?:1|\x01)?>{1,2}\|?(.*)$")

(def ^:private any-redirect-re #"(?s)^(?:\d|\x01)?(?:>{1,2}\|?|<{1,3})(.*)$")

(def ^:private still-printed
  "Redirect targets that put stdout back on the transcript."
  #{"/dev/stdout" "/dev/stderr" "/dev/tty" "/dev/fd/1" "/dev/fd/2"})

(defn- stage-parts
  "One pipeline stage as {:argv :here :stdout-redirected? :raw}. `:argv` has
   redirections and leading `NAME=value` assignments removed, `:here` holds
   here-string words (`<<< w`), and `:raw` is the unmasked token vector a
   nested `sh -c` payload is read from. A redirect target starting with
   `redirect-amp` is a descriptor (`>&2`), which keeps stdout on the transcript."
  [stage]
  (let [toks (vec (first (tokenize (mask-single-quoted stage))))
        redirected?
        (boolean
         (some (fn [[i t]]
                 (when-let [[_ attached] (re-matches stdout-redirect-re t)]
                   (let [target (if (empty? attached) (get toks (inc i)) attached)]
                     (and target
                          (not (str/starts-with? target (str redirect-amp)))
                          (not (still-printed target))))))
               (map-indexed vector toks)))
        {:keys [argv here]}
        (loop [[t & more] (seq toks) acc {:argv [] :here []}]
          (cond
            (nil? t) acc
            (re-matches any-redirect-re t)
            (let [[_ attached] (re-matches any-redirect-re t)
                  word (if (empty? attached) (first more) attached)
                  acc  (if (str/starts-with? t "<<<") (update acc :here conj word) acc)]
              (recur (if (empty? attached) (rest more) more) acc))
            :else (recur more (update acc :argv conj t))))]
    {:argv (vec (drop-while #(re-matches #"(?s)[A-Za-z_]\w*=.*" %) argv))
     :here (vec (remove nil? here))
     :stdout-redirected? redirected?
     :raw (vec (first (tokenize stage)))}))

(defn- value-refs
  "Variable NAMES whose VALUE the word `w` expands to.

     $X  ${X}  ${X:-d}  ${X=d}  ${X:?m}  ${X:0:4}  ${X#p}   the value, or part of it
     ${#X}                                                  its length: not the value
     ${X:+w}  ${X+w}                                        `w`, not the value
     ${!X}                                                  indirection: not X's value
     \\$X                                                   escaped: a literal

   A nested reference inside an alternative word is still found, so
   `${X:+$X}` reports X."
  [w]
  (concat
   (keep (fn [[_ prefix nm alt]] (when (and (str/blank? prefix) (nil? alt)) nm))
         (re-seq #"(?<!\\)\$\{([#!]?)([A-Za-z_][A-Za-z0-9_]*)(:?\+)?" w))
   (map second (re-seq #"(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)" w))))

(defn- substituted-printenv
  "Names read by a `$(printenv X)` or backquoted printenv inside `words`.
   Only space, tab and newline separate `printenv` from its name, as in sh."
  [words]
  (let [text (str/join " " words)]
    (map second (concat (re-seq #"(?<!\\)\$\([ \t\n]*printenv[ \t\n]+([A-Za-z_]\w*)[ \t\n]*\)" text)
                        (re-seq #"`[ \t\n]*printenv[ \t\n]+([A-Za-z_]\w*)[ \t\n]*`" text)))))

(def ^:private echo-verbs #{"echo" "printf" "print"})

(def ^:private wrapper-heads #{"builtin" "command"})

(defn- env-dump?
  "True when `env`'s arguments run no command, so it prints the environment.
   `-u NAME` and `-C DIR` consume their argument; `-S` always runs a command."
  [args]
  (loop [[t & more] (seq args)]
    (cond
      (nil? t)                                   true
      (#{"-S" "--split-string"} t)               false
      (#{"-u" "--unset" "-C" "--chdir"} t)       (recur (rest more))
      (str/starts-with? t "-")                   (recur more)
      (re-matches #"(?s)[A-Za-z_]\w*=.*" t)      (recur more)
      :else                                      false)))

(defn- source-names
  "Names whose value the stage itself writes to its stdout. `*` stands for the
   whole environment, printed by `env`, a bare `printenv`, `set`, `export -p`
   and `declare -p`."
  [{:keys [argv here]}]
  (let [argv (vec (drop-while wrapper-heads argv))
        head (basename (or (first argv) ""))
        args (rest argv)
        ops  (remove #(str/starts-with? % "-") args)]
    (cond
      (echo-verbs head)   (concat (mapcat value-refs args) (substituted-printenv args))
      (reader-verbs head) (concat (mapcat value-refs here) (substituted-printenv here))
      (= "printenv" head) (if (seq ops) ops ["*"])
      (= "env" head)      (when (env-dump? args) ["*"])
      (= "set" head)      (when (empty? args) ["*"])
      (= "export" head)   (when (every? #{"-p"} args) ["*"])
      (#{"declare" "typeset"} head)
      (let [flags (filter #(str/starts-with? % "-") args)]
        (when (and (some #(re-find #"p" %) flags)
                   (not-any? #(str/includes? % "=") ops))
          (if (seq ops) ops ["*"])))
      :else nil)))

(def ^:private grep-verbs #{"grep" "egrep" "fgrep" "rg" "ag" "ack"})

(defn- grep-filter
  "For a grep-like stage, {:invert? :silent? :patterns}; nil for anything else.
   `:silent?` is -q/-c/-l, which print no matched line at all."
  [{:keys [argv]}]
  (when (grep-verbs (basename (or (first argv) "")))
    (loop [[t & more] (seq (rest argv)) acc {:invert? false :silent? false :patterns []} explicit? false]
      (cond
        (nil? t)
        acc

        (or (= t "-e") (= t "--regexp"))
        (recur (rest more) (update acc :patterns conj (first more)) true)

        (str/starts-with? t "--regexp=")
        (recur more (update acc :patterns conj (subs t 9)) true)

        (#{"--invert-match"} t)
        (recur more (assoc acc :invert? true) explicit?)

        (#{"--quiet" "--silent" "--count" "--files-with-matches"} t)
        (recur more (assoc acc :silent? true) explicit?)

        (re-matches #"-[A-Za-z]+" t)
        (let [acc (cond-> acc
                    (str/includes? t "v")        (assoc :invert? true)
                    (re-find #"[qclL]" t)        (assoc :silent? true))]
          (cond
            (str/ends-with? t "e")      (recur (rest more) (update acc :patterns conj (first more)) true)
            (re-find #"[fmABC]$" t)     (recur (rest more) acc explicit?)
            :else                       (recur more acc explicit?)))

        (str/starts-with? t "-")
        (recur more acc explicit?)

        explicit?
        (recur more acc explicit?)

        :else
        (recur more (update acc :patterns conj t) true)))))

(defn- passthrough?
  "True when a downstream stage copies what it reads onto its own stdout."
  [{:keys [argv stdout-redirected?] :as stage}]
  (let [head (basename (or (first argv) ""))]
    (and (not stdout-redirected?)
         (or (= "tee" head) (reader-verbs head))
         (not (:silent? (grep-filter stage))))))

(defn- pipeline-printed-names
  [stages]
  (let [v (vec stages)]
    (mapcat
     (fn [i]
       (let [stage      (v i)
             downstream (subvec v (inc i))]
         (when (and (not (:stdout-redirected? stage))
                    (every? passthrough? downstream))
           (let [names (source-names stage)]
             (if (some #{"*"} names)
               (let [narrowing (->> downstream (keep grep-filter) (remove :invert?))]
                 (concat (remove #{"*"} names)
                         (if (seq narrowing) (mapcat :patterns narrowing) ["*"])))
               names)))))
     (range (count v)))))

(def ^:private interpreter-env-prints
  "Regexes whose groups name a variable an interpreter PRINTS, read from the
   raw text. A lookup handed to a library is a use and is not listed."
  [#"print\s*\(\s*os\.(?:environ\s*\[\s*|environ\.get\s*\(\s*|getenv\s*\(\s*)['\"]([A-Za-z_]\w*)['\"]"
   #"\((?:println|prn|pr|print)\s+\(\s*System/getenv\s+\"([A-Za-z_]\w*)\""
   #"console\.log\s*\(\s*process\.env(?:\.([A-Za-z_]\w*)|\[\s*['\"]([A-Za-z_]\w*)['\"])"])

(defn printed-env-names
  "Every environment variable NAME whose value `command` would put on the
   transcript. `*` stands for the whole environment.

   Layers, unioned and deduplicated:
     printing verbs  references in the operands of echo/printf, `printenv X`,
                     `declare -p X`, a here-string fed to a printing verb, and
                     `$(printenv X)` substituted into an echo
     dumps           `env`, bare `printenv`, `set`, `export -p`, reported as `*`,
                     or as the grep pattern when a grep narrows the dump
     pipelines       a stage counts only when its stdout reaches the transcript:
                     not redirected, and every later stage is a printing filter
     nested shells   the payload of `sh -c`
     interpreters    `print(os.environ[...])`, `(println (System/getenv ...))`,
                     `console.log(process.env.X)`

   Not printing, by construction: `${#X}` (length), `${X:+w}` (alternative),
   a single-quoted or escaped `$X`, a stdout redirect (`>/dev/null`, `> f`,
   `&>f`), a test such as `[ -n \"$X\" ]`, and a pipe into a consumer that
   does not echo its input (`| docker login --password-stdin`, `| wc -c`).

   Pure; never throws.

   Known limits: a heredoc body is split into lines before this sees it, a
   grep narrowing a dump is judged by its PATTERN, so `env | grep -i api`
   reports `api`, and a quoted operand that begins with `>` reads as a
   redirect."
  [command]
  (let [command (or command "")
        stages  (mapv #(mapv stage-parts %) (shell-pipelines command))]
    (into []
          (comp cat (remove shell-space/blank?) (distinct))
          [(mapcat pipeline-printed-names stages)
           (mapcat (fn [{:keys [raw]}]
                     (when (contains? shell-heads (basename (or (first raw) "")))
                       (when-let [payload (second (drop-while #(not= "-c" %) raw))]
                         (printed-env-names payload))))
                   (apply concat stages))
           (mapcat #(mapcat (fn [m] (keep identity (rest m))) (re-seq % command))
                   interpreter-env-prints)])))

;;; ===========================================================================
;;; Predicate registry — the OCP seam
;;; ---------------------------------------------------------------------------

(defonce ^:private preds
  (atom {}))

(defn register-pred!
  "Register `f` under `k` as a `:match/pred` implementation.
   `f` is (fn [event match-spec] -> boolean) and MUST be pure and total —
   a predicate that throws would deny or allow by accident."
  [k f]
  (swap! preds assoc k f)
  k)

(defn unregister-pred!
  "Remove the predicate registered under `k`. Returns k."
  [k]
  (swap! preds dissoc k)
  k)

(defn registered-preds
  "The set of currently registered predicate keys."
  []
  (set (keys @preds)))

(defn known-pred?
  "True if `k` is nil (no predicate demanded) or registered."
  [k]
  (or (nil? k) (contains? @preds k)))

(defn command-of
  "The shell command string carried by an event's tool input, across the key
   spellings the harnesses use. nil when the event carries no command."
  [event]
  (let [in (:tool/input event)]
    (some #(let [v (get in %)] (when (string? v) v))
          [:command "command" :cmd "cmd" :code "code"])))

;;; --- built-in predicates ---------------------------------------------------

(defn- pred-argv-match
  "Confirms a textual suspicion by tokenizing: true when the event's command
   invokes `:match/argv` in head position."
  [event match-spec]
  (boolean (when-let [argv (seq (:match/argv match-spec))]
             (argv-match? (command-of event) (vec argv)))))

(defn- pred-argv-head
  "True when the event's command invokes `:match/argv-head` at all, whatever
   its arguments."
  [event match-spec]
  (boolean (when-let [head (:match/argv-head match-spec)]
             (argv-match? (command-of event) [head]))))

(defn- value-match?
  "The input-value comparison every input predicate shares: string equality, a
   VECTOR of alternatives read as a disjunction, and the `:guard/absent`
   sentinel for a value that is missing, nil or empty. `present?` says whether
   the input carried the key at all."
  [expected actual present?]
  (let [alts (if (vector? expected) expected [expected])]
    (boolean
     (some (fn [a]
             (if (= a :guard/absent)
               (or (not present?) (nil? actual) (= "" (str actual)))
               (= (str a) (str actual))))
           alts))))

(defn- kv-match?
  [in [k v]]
  (value-match? v (get in k) (contains? in k)))

(defn- pred-input-kv
  "True when every entry of `:match/input-kv` holds against the event's tool
   input. Values compare as strings, so a port arriving as 7910 or \"7910\"
   both match. A value may be a VECTOR of alternatives, and the sentinel
   `:guard/absent` matches a key that is missing, nil or empty — which is how
   \"the default target\" is expressed for an optional argument."
  [event match-spec]
  (let [in (:tool/input event)]
    (boolean (when-let [kvs (seq (:match/input-kv match-spec))]
               (every? #(kv-match? in %) kvs)))))

(defn- pred-shell-writes-path
  "True when the event's command writes a path matching the regex source at
   `:match/writes-path`.

   Where `:pred/argv-match` asks WHICH VERB ran, this asks WHAT GOT WRITTEN,
   so one rule covers `sed -i`, `cat >`, `tee`, `cp` and a heredoc'd
   `open(…, 'w')` alike. The pattern is matched with `re-find` against each
   target `write-targets` extracts."
  [event match-spec]
  (let [pat (:match/writes-path match-spec)
        re  (when pat (rule-pattern pat))]
    (boolean (when re
               (some #(re-find re %) (write-targets (command-of event)))))))

(defn- pred-shell-reads-path
  "True when the event's command DISCLOSES a path matching the regex source at
   `:match/reads-path`.

   The mirror of `:pred/shell-writes-path`, and the one the credential rules
   need: a secret is not leaked by being written, it is leaked by being turned
   into output. One rule covers `cat`, `head`, `grep`, `xxd`, `base64`, a `<`
   redirect and a heredoc'd `slurp` alike, because the question asked is WHAT
   GOT PRINTED rather than which verb printed it.

   The pattern is matched with `re-find` against each target `read-targets`
   extracts, so it is written against ONE path, not against a command line.

   `:match/ssh-pull-hosts`, a vector of lower-case host names (default empty),
   is the operator's list of hosts an `rsync -e '/usr/bin/ssh -i ~/.ssh/K'`
   pull may name: only a pull whose every source is on one of them has its
   ssh key left out of the reading."
  [event match-spec]
  (let [pat (:match/reads-path match-spec)
        re  (when pat (rule-pattern pat))]
    (boolean (when re
               (some #(re-find re %) (read-targets (command-of event)
                                                   (:match/ssh-pull-hosts match-spec)))))))

(defn- pred-shell-prints-path
  "True when the command prints contents of a path matching :match/reads-path.
   Unlike shell-reads-path, copying a source is not a match."
  [event match-spec]
  (let [pat (:match/reads-path match-spec)
        re (when pat (rule-pattern pat))]
    (boolean (when re
               (some #(re-find re %) (print-targets (command-of event)))))))

(defn- pred-shell-prints-env
  "True when the event's command PRINTS an environment variable whose name
   matches the regex source at `:match/env-name`.

   The environment counterpart of `:pred/shell-reads-path`. `argv-match`
   compares whole tokens, but what matters here is a variable NAME inside a
   token (`\"key: ${VENICE_API_KEY:-unset}\"`), and whether the command turns
   its value into output at all. `printed-env-names` answers both, so the
   sanctioned presence checks (`[ -n \"${X:-}\" ]`, `printenv X >/dev/null`,
   `echo \"len=${#X}\"`) name nothing and pass.

   The pattern is matched with `re-find` against each extracted name; a dump of
   the whole environment is the name `*`."
  [event match-spec]
  (let [pat (:match/env-name match-spec)
        re  (when pat (rule-pattern pat))]
    (boolean (when re
               (some #(re-find re %) (printed-env-names (command-of event)))))))

(defn- pred-eval-calls
  "True when the event carries CODE that calls one of the qualified names at
   `:match/calls`.

   The REPL bypass, GUARD-19. Every structural rule is evaluated at the tool
   dispatch seam, so a call that reaches a guarded handler by another route is
   judged by nothing:

       clojure_eval (hive-mcp.tools.consolidated.project/handle-project {...})

   That is not an attack. It is the shortest path an agent takes whenever a
   tool is missing, so it gets taken by accident, and the ledger shows nothing.

   A name matches only in CALL POSITION, `(the/name` with optional whitespace,
   or behind `#'` or `resolve`/`requiring-resolve`, which reach the same var.
   Merely NAMING a handler in a comment or a docstring is not calling it, and a
   rule that denied on any mention would refuse every conversation about the
   code it guards.

   Textual, and therefore evadable: `(-> 'ns/f resolve (apply args))` built
   from pieces passes. This raises the cost of the accident, it does not close
   the hole. The seam-level fix is to enforce INSIDE the handler, which is a
   layering change because the tool-to-handler map lives in the host."
  [event match-spec]
  (let [code (command-of event)
        names (seq (:match/calls match-spec))]
    (boolean
     (when (and code names)
       (some (fn [n]
               (let [q (java.util.regex.Pattern/quote (str n))]
                 (re-find (re-pattern (str "(?:\\(\\s*|#'|resolve\\s+'|')" q "[\\s)\\]]"))
                          code)))
             names)))))

(defn- pred-live-nrepl-test-or-reload
  "True only for executable test calls or a require/use carrying :reload.
   The requested port must be the live coordinator's (or omitted). Keywords
   mentioned as data, quoted forms and strings do not execute. Unreadable code
   matches nothing rather than refusing a read-only inspection."
  [event _match-spec]
  (let [in (:tool/input event)
        port (or (:port in) (get in "port"))
        code (command-of event)
        call? (fn call? [form]
                (cond
                  (not (coll? form)) false
                  (and (seq? form) (#{'quote 'clojure.core/quote 'comment} (first form))) false
                  (and (seq? form)
                       (symbol? (first form))
                       (let [op (name (first form))]
                         (or (contains? #{"run-tests" "run-all-tests"} op)
                             (and (contains? #{"require" "use"} op)
                                  (some #{:reload :reload-all} (rest form)))))) true
                  :else (boolean (some call? (if (map? form) (mapcat identity form) form)))))]
    (boolean
     (and (or (nil? port) (= "" (str port)) (= "7910" (str port)))
          (string? code)
          (try (with-open [r (java.io.PushbackReader. (java.io.StringReader. code))]
                 (binding [*read-eval* false]
                   (loop []
                     (let [form (read {:eof ::eof} r)]
                       (when-not (= ::eof form)
                         (or (call? form) (recur)))))))
               (catch Exception _ false))))))

(declare event-cwd)

(defn- pred-unscoped-process-kill
  "Refuse pkill unless its -f pattern contains the caller's worktree path.
   killall selects by process name rather than argv and cannot scope a path;
   use kill with an explicitly owned PID instead. A `kill $(pgrep ...)` (or
   backtick) substitution selects by name too, and is judged like pkill.
   Unknown cwd is unsafe.

   Only an ARGV HEAD counts. Data here-document bodies (a `python3 - <<'EOF'`
   script, a `git commit -F - <<'EOF'` message) are removed before the
   command is segmented, because a body line is stdin, not a command. A body fed to a shell runner is kept."
  [event _match-spec]
  (let [cwd (event-cwd event)
        scoped? (fn [full? pattern]
                  (and full? (string? cwd)
                       (str/includes? cwd "/hive-wt/")
                       (string? pattern)
                       (str/includes? pattern cwd)
                       (not (str/includes? pattern "|"))))]
    (boolean
     (some (fn [tokens]
             (let [tokens (argv/strip-env-prefix tokens)
                   head (basename (or (first tokens) ""))
                   args (rest tokens)
                   full? (some #(and (str/starts-with? % "-")
                                     (str/includes? % "f")) args)
                   pattern (last args)]
               (cond
                 (= head "killall") true
                 (= head "pkill")   (not (scoped? full? pattern))
                 (= head "kill")    (boolean
                                     (some #(or (str/starts-with? % "$(pgrep")
                                                (str/starts-with? % "`pgrep"))
                                           args))
                 :else false)))
           (command-segments (heredoc/strip-data-bodies (command-of event)))))))

(defn- pred-argv-in-cwd
  "True when the event's command invokes `:match/argv` AND it ran somewhere
   `:match/cwd-re` matches.

   GUARD-18. The third-party-push rule judges the `:remote` ARGUMENT, so a
   push that names no remote carries nothing for it to judge and goes
   unexamined. WHERE it ran is the fact still available: inside a vendored
   checkout the default upstream is the vendor's, which is exactly the push
   being prevented.

   Two conditions in one predicate because a rule has one `:match/pred` slot,
   and neither half is sufficient alone: the path alone would refuse every
   command in a vendored tree, and the argv alone is the rule that already
   exists.

   Pure and total. `:cwd` is a plain string on the event, an unparseable
   pattern matches nothing rather than throwing, and no shell is consulted:
   asking git for the real upstream would be neither."
  [event match-spec]
  (let [re  (when-let [p (:match/cwd-re match-spec)]
              (rule-pattern p))
        cwd (:cwd event)
        argv (seq (:match/argv match-spec))]
    (boolean (and re (string? cwd) (re-find re cwd)
                  (or (nil? argv)
                      (argv-match? (command-of event) (vec argv)))))))

(defn normalize-tool-name
  "Canonical identity for tool name `n`, vendor spelling removed.

   Drops an `mcp__<server>__` prefix and folds case, so \"Bash\",
   \"mcp__hive__bash\" and \"mcp__emacs__bash\" all canonicalize to \"bash\".
   Returns nil for a nil or blank name."
  [n]
  (when-let [s (some-> n name str/trim not-empty)]
    (let [bare (if-let [i (str/last-index-of s "__")]
                 (subs s (+ i 2))
                 s)]
      (not-empty (str/lower-case (if (str/blank? bare) s bare))))))

;;; ===========================================================================
;;; The conjunction
;;; ---------------------------------------------------------------------------

(defn- tool-name-matches?
  [spec event]
  (if-let [t (:match/tool spec)]
    (let [names (memo-parse ::tool-names t
                            #(into #{} (keep normalize-tool-name) (if (coll? t) t [t])))]
      (contains? names (memo-parse ::tool-name (:tool/name event)
                                   #(normalize-tool-name (:tool/name event)))))
    true))

(defn- tool-pattern-matches?
  "Throws on an unparseable pattern: `matches?` decides what that means for
   the rule (fail closed), never this stage."
  [spec event]
  (if-let [p (:match/tool-pattern spec)]
    (boolean (let [re (memo-parse ::pattern p #(re-pattern p))
                   raw (str (:tool/name event))]
               (or (re-find re raw)
                   (some->> (normalize-tool-name raw) (re-find re)))))
    true))

(defn- expanded-text
  "The segments the registered expanders contribute for the event's command,
   one per line; nil when there are none."
  [event]
  (when-let [c (command-of event)]
    (memo-parse ::expanded-text [c *cwd*]
                #(let [more (expanded-segments c (own-segments c))]
                   (when (seq more)
                     (str/join "\n" (map (fn [seg] (str/join " " seg)) more)))))))

(defn- input-pattern-text
  "The text `:match/input-pattern` reads for `event`: the serialized tool
   input, then the expander segments on the following lines. Built once per
   evaluation for each distinct input and directory, so the pr-str and the
   join are paid once per decision rather than once per rule."
  [event]
  (let [input (:tool/input event)]
    (memo-parse ::input-pattern-text [input *cwd*]
                #(let [text (memo-parse ::input-text input (fn [] (pr-str input)))
                       more (expanded-text event)]
                   (if more (str text "\n" more) text)))))

(defn- input-pattern-matches?
  "The textual stage. The pattern reads the serialized tool input, followed by
   the segments the expanders contribute, so a command a script runs is text
   the pattern can see. `linear-find` answers what `re-find` answers, without
   rescanning a large input for each chained lookahead.

   Throws on an unparseable pattern: `matches?` decides what that means for
   the rule (fail closed), never this stage."
  [spec event]
  (if-let [p (:match/input-pattern spec)]
    (linear-find/found? (memo-parse ::finder p #(linear-find/finder p))
                        (input-pattern-text event))
    true))

(def ^:dynamic *faults*
  "A mutable list collecting the predicate faults of ONE guard evaluation, or
   nil. Bound by the engine's `decide`; each entry is a `fault` map. Unbound,
   a fault is still logged and still decides the match, it is just not
   reported back to the caller."
  nil)

(def ^:private fault-message-limit 240)

(defn fault
  "The record of `stage` of `rule` throwing `e`. No payload: the event's input
   can carry a secret, so only the exception's class and a bounded message are
   kept."
  [rule stage ^Throwable e]
  (let [msg (or (ex-message e) "")]
    {:rule/id      (:rule/id rule)
     :rule/verdict (:rule/verdict rule)
     :fault/stage  stage
     :fault/pred   (get-in rule [:rule/match :match/pred])
     :fault/class  (.getName (class e))
     :fault/message (subs msg 0 (min fault-message-limit (count msg)))}))

(defn fault-reason
  "One line naming the rule and the exception, for a decision's reason."
  [{:keys [rule/id fault/stage fault/pred fault/class fault/message]}]
  (str "Guard rule " id " could not be evaluated: its "
       (if (= :pred stage) (str "predicate " pred) (str (name stage) " stage"))
       " threw " class (when (seq message) (str ": " message))
       ". A rule that cannot judge a call fails closed, so it is treated as matching."))

(defn- fail-closed
  "What a stage of `rule` that threw `e` answers.

   A rule with no `:rule/verdict` is a SUB-SPEC a composite predicate is
   evaluating (`:pred/and` / `:pred/or` / `:pred/not`, or a host predicate
   that delegates to `matches?`): the exception is rethrown so it reaches the
   enclosing rule, whose verdict decides. Inverting it there would turn a
   throwing predicate under a `:not` into an allow.

   A real rule records the fault, logs it, and MATCHES when its verdict
   refuses, warns or asks: an exception in a :deny rule must deny, never read
   as a non-match. An :allow rule that cannot judge does not match."
  [rule stage ^Exception e]
  (if-not (contains? rule :rule/verdict)
    (throw e)
    (let [f (fault rule stage e)]
      (log/warn e "guard: rule stage threw; failing closed"
                (select-keys f [:rule/id :rule/verdict :fault/stage :fault/pred :fault/class]))
      (when-let [^java.util.List sink *faults*] (.add sink f))
      (not= :allow (:rule/verdict rule)))))

(defn- pred-matches?
  [rule spec event]
  (if-let [k (:match/pred spec)]
    (if-let [f (get @preds k)]
      (try (boolean (f event spec))
           (catch Exception e (fail-closed rule :pred e)))
      (throw (ex-info (str "Unknown guard match predicate: " k)
                      {:error :guard/unknown-predicate
                       :pred  k
                       :registered (registered-preds)})))
    true))

(defn event-cwd
  "The directory `event`'s command runs in: the tool input's
   `working_directory` (hive bash), else its `_caller_cwd`, else the event's
   `:cwd` (a hook's session directory). nil when none is a non-blank string."
  [event]
  (let [in (:tool/input event)
        v  (fn [k] (when (map? in) (or (get in k) (get in (name k)))))]
    (some #(when (and (string? %) (not (str/blank? %))) %)
          [(v :working_directory) (v :_caller_cwd) (:cwd event)])))

(defn matches?
  "True if `event` satisfies every key `rule`'s `:rule/match` declares.

   An empty match spec matches. Textual stages are evaluated before
   `:match/pred`, so a predicate only runs on events the cheap filter kept.
   Every stage runs with `*cwd*` bound to the event's directory.

   Throws ex-info {:error :guard/unknown-predicate} when the spec names a
   predicate no one registered — a rule that cannot be evaluated must not
   silently pass as a non-match. Loading rules through an IGuardRuleSource
   drops such rules at refresh time, so this is the last line, not the first.

   FAIL CLOSED. A stage that THROWS (a predicate, an unparseable pattern) does
   not read as a non-match: for a rule whose verdict is :deny, :warn or :ask
   it is a MATCH, logged with the rule id and recorded in `*faults*`, so the
   decision names the rule and the exception. A spec with no `:rule/verdict`
   (a composite's sub-spec) rethrows to its enclosing rule instead."
  [rule event]
  (let [spec (:rule/match rule)]
    (binding [*cwd* (event-cwd event)]
      (and (tool-name-matches? spec event)
           (try (tool-pattern-matches? spec event)
                (catch Exception e (fail-closed rule :tool-pattern e)))
           (try (input-pattern-matches? spec event)
                (catch Exception e (fail-closed rule :input-pattern e)))
           (pred-matches? rule spec event)))))

(declare nested-preds)

(defn evaluable?
  "True if `rule`'s match spec names no predicate, or only registered ones,
   including those its `:pred/and` / `:pred/or` / `:pred/not` sub-specs name.
   The check an IGuardRuleSource consumer makes before admitting a rule."
  [rule]
  (every? known-pred? (nested-preds (:rule/match rule))))

(defn tool-event?
  "True if `event` is at a phase that carries a tool call."
  [event]
  (ge/tool-phase? (:guard/phase event)))

(defn- path-values
  "Every value reachable from `x` by `path`. A `:*` step fans out over a
   collection, so one path can name many values; a path that leads nowhere
   yields none, which is what `:guard/absent` tests for."
  [x path]
  (if (empty? path)
    [x]
    (let [[k & more] path]
      (cond
        (= :* k)          (when (coll? x) (mapcat #(path-values % more) x))
        (associative? x)  (when (contains? x k) (path-values (get x k) more))
        :else             nil))))

(defn- path-match?
  [in [path expected]]
  (let [vs (path-values in (vec path))]
    (if (seq vs)
      (boolean (some #(value-match? expected % true) vs))
      (value-match? expected nil false))))

(defn- pred-input-path
  "True when every entry of `:match/input-path` holds against the event's tool
   input. A key here is a PATH — a vector of keys walked into the input — and a
   `:*` step fans out over a collection, so

     {:match/input-path {[:operations :* :all] true}}

   holds when ANY element of `:operations` carries `:all true`. That is the
   condition a top-level `:pred/input-kv` cannot express, and it is how a
   batching tool stops being a way around a rule written for the single call.

   Values compare exactly as `:pred/input-kv` compares them, including the
   `:guard/absent` sentinel — which for a path means the path reaches nothing."
  [event match-spec]
  (boolean (when-let [entries (seq (:match/input-path match-spec))]
             (every? #(path-match? (:tool/input event) %) entries))))

(defn- pred-input-kv-re
  "Like `:pred/input-kv`, but each value is a regex SOURCE full-matched against
   the input's value, and a VECTOR of sources is a disjunction:

     {:match/input-kv-re {:remote \"(?i).*(akretion|keygraphhq).*\"}}

   A key the input does not carry matches nothing, so a rule cannot fire on an
   argument that was never given. Total: an unparseable source matches nothing
   rather than throwing."
  [event match-spec]
  (let [in (:tool/input event)]
    (boolean
     (when-let [kvs (seq (:match/input-kv-re match-spec))]
       (every? (fn [[k v]]
                 (and (contains? in k)
                      (let [alts (if (vector? v) v [v])
                            text (str (get in k))]
                        (some #(token-matches? % text) alts))))
               kvs)))))

(defn- pred-input-path-exists
  "Like `:pred/input-kv-re`, with one further conjunct: the matched value must
   also name a path that ALREADY EXISTS as a file.

     {:match/input-path-exists {:file_path \".*\\\\.(clj[csx]?|cljel)\"}}

   That is the distinction a regex alone cannot draw. Creating a source file and
   overwriting one are the same tool call with the same argument shape, and the
   carto-first axiom separates them: a genuinely new file has no index entry to
   invalidate, where a rewrite of an indexed source leaves the index describing
   code that no longer exists.

   `.isFile`, not `.exists`: a directory whose name ends in the extension is not
   a source file to overwrite, and admitting it would deny a Write that creates
   the first file inside it.

   Total, like its sibling: a key the input does not carry, a source that will
   not parse, and a value that cannot be turned into a file each match nothing
   rather than throwing."
  [event match-spec]
  (let [in (:tool/input event)]
    (boolean
     (when-let [kvs (seq (:match/input-path-exists match-spec))]
       (every? (fn [[k v]]
                 (and (contains? in k)
                      (let [alts (if (vector? v) v [v])
                            text (str (get in k))]
                        (and (some #(token-matches? % text) alts)
                             (try (.isFile (java.io.File. text))
                                  (catch Exception _ false))))))
               kvs)))))

(defn- sub-matches?
  "True when the sub-spec `sub` holds for `event`. The sub-spec is evaluated
   as a rule with NO verdict, so a stage that throws inside it propagates to
   the enclosing rule, which fails closed. A composite never catches."
  [event sub]
  (matches? {:rule/match (or sub {})} event))

(defn- pred-and
  "`:pred/and`: every spec of `:match/and` holds. An empty list matches
   nothing, so a rule cannot fire on a conjunction it forgot to fill."
  [event match-spec]
  (boolean (when-let [subs (seq (:match/and match-spec))]
             (every? #(sub-matches? event %) subs))))

(defn- pred-or
  "`:pred/or`: some spec of `:match/or` holds. Every disjunct is judged, so
   one that throws is not hidden behind an earlier non-match."
  [event match-spec]
  (boolean (when-let [subs (seq (:match/or match-spec))]
             (reduce (fn [acc sub] (or (sub-matches? event sub) acc)) false subs))))

(defn- pred-not
  "`:pred/not`: the spec at `:match/not` does NOT hold. A sub-spec that
   throws is not a non-match to invert: the exception reaches the enclosing
   rule, which fails closed, so a throwing predicate under a `:not` can never
   become an allow. A missing sub-spec matches nothing."
  [event match-spec]
  (if-let [sub (:match/not match-spec)]
    (not (sub-matches? event sub))
    false))

(defn- nested-preds
  "Every `:match/pred` named by `spec` and its composite sub-specs."
  [spec]
  (when (map? spec)
    (cons (:match/pred spec)
          (mapcat nested-preds (concat (:match/and spec) (:match/or spec)
                                       (some-> (:match/not spec) vector))))))

(defn register-builtin-preds!
  "Register the predicates this namespace ships. Idempotent.

   Last in the file so it sits below every predicate it names. Host-specific
   predicates (who an agent is, AI attribution) are registered by the host
   through `register-pred!`, never named here."
  []
  (register-pred! :pred/argv-match        #'pred-argv-match)
  (register-pred! :pred/argv-head         #'pred-argv-head)
  (register-pred! :pred/input-kv          #'pred-input-kv)
  (register-pred! :pred/input-path        #'pred-input-path)
  (register-pred! :pred/input-kv-re       #'pred-input-kv-re)
  (register-pred! :pred/input-path-exists #'pred-input-path-exists)
  (register-pred! :pred/shell-writes-path #'pred-shell-writes-path)
  (register-pred! :pred/shell-reads-path  #'pred-shell-reads-path)
  (register-pred! :pred/shell-prints-path #'pred-shell-prints-path)
  (register-pred! :pred/shell-prints-env  #'pred-shell-prints-env)
  (register-pred! :pred/eval-calls        #'pred-eval-calls)
  (register-pred! :pred/live-nrepl-test-or-reload #'pred-live-nrepl-test-or-reload)
  (register-pred! :pred/unscoped-process-kill #'pred-unscoped-process-kill)
  (register-pred! :pred/argv-in-cwd       #'pred-argv-in-cwd)
  (register-pred! :pred/and               #'pred-and)
  (register-pred! :pred/or                #'pred-or)
  (register-pred! :pred/not               #'pred-not)
  (registered-preds))

;;; ===========================================================================
;;; Head requirements: the pre-filter behind the engine's head index
;;; ---------------------------------------------------------------------------

(def ^:private head-preds
  "Predicates that can only hold when some command segment of the event runs
   a given head, mapped to the var of their builtin implementation. A head
   requirement is honoured only while the registry still holds that builtin
   (see `head-preds-intact?`): a host that re-registers the key may judge
   anything."
  {:pred/argv-match #'pred-argv-match
   :pred/argv-head  #'pred-argv-head})

(defn- compiles?
  [p]
  (try (re-pattern p) true (catch Exception _ false)))

(defn head-requirement
  "The set of segment heads one of which `event`'s command must run for
   `rule` to match, or nil when the rule declares none (head-agnostic).

   Only a rule whose evaluation, on a command that runs none of those heads,
   is a plain non-match with no fault and no throw has a requirement:

     :pred/argv-match  a non-empty `:match/argv` whose first element is a
                       string: `argv-match?` compares it with each segment
                       head's basename BEFORE any pattern is compiled
     :pred/argv-head   a string `:match/argv-head`, the same comparison

   and every stage that runs first can neither throw nor record a fault:
   `:match/tool` is absent or normalizes, `:match/tool-pattern` and
   `:match/input-pattern` are absent or compile. Anything else answers nil
   and the rule is always evaluated. Pure; never throws."
  [rule]
  (try
    (let [spec (:rule/match rule)]
      (when (map? spec)
        (let [k     (:match/pred spec)
              head  (case k
                      :pred/argv-match (first (seq (:match/argv spec)))
                      :pred/argv-head  (:match/argv-head spec)
                      nil)
              ok?   (fn [kw] (if-let [p (get spec kw)] (compiles? p) true))
              tool? (if-let [t (:match/tool spec)]
                      (try (doall (keep normalize-tool-name (if (coll? t) t [t]))) true
                           (catch Exception _ false))
                      true)]
          (when (and (string? head) tool?
                     (ok? :match/tool-pattern) (ok? :match/input-pattern))
            #{head}))))
    (catch Exception _ nil)))

(defn head-preds-intact?
  "True while every predicate a head requirement relies on is still the
   builtin this namespace registered."
  []
  (let [ps @preds]
    (every? (fn [[k v]] (identical? (get ps k) v)) head-preds)))

(defn command-heads
  "The set of segment-head basenames of `event`'s command, read exactly as
   `argv-match?` reads them inside `matches?`: every segment
   `command-segments` answers (own, nested, expander-contributed), with
   `*cwd*` bound to the event's directory, so the parse is the one later
   argv predicates reuse from the evaluation's cache."
  [event]
  (binding [*cwd* (event-cwd event)]
    (into #{}
          (map #(basename (or (first %) "")))
          (command-segments (or (command-of event) "")))))

(register-builtin-preds!)
