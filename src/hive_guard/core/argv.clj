;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

;; pattern-exempt: hive-guard depends on no hive-system (deps.edn), so
;; hive-system.pattern is not on its classpath; hive-guard.core.match, the
;; caller, uses regex literals for the same reason.

(ns hive-guard.core.argv
  "Operand and flag-value reading for one tokenized copy-verb segment.

   A copy tool's argv holds operands (the files copied, and the destination),
   flag values, and plain flags. The read layer in `hive-guard.core.match`
   needs to know which of those are files the tool READS.

   FAIL-CLOSED: every value a flag consumes is a read target, unless that flag
   is named in its verb's `:exempt` map with the reason it is not one:

     :non-file   a number, mode, name, pattern or option string
     :target     the destination directory (`cp -t D`); every operand is then
                 a source
     :command    a command the tool runs (`rsync -e CMD`), judged as a nested
                 command by `match`, the way an `sh -c` payload is
     :used       a key the tool hands to ssh (`scp -i K`), used, not disclosed
     :filter     an rsync filter rule: a merge rule names a file rsync reads,
                 a pattern rule names none, anything else is read whole

   A flag that takes a value and is NOT exempt is a file: adding a value flag
   can never silently hide what it names.

   Long options resolve by unique prefix the way getopt_long resolves them, so
   `cp K --target=/tmp` and `--t=/tmp` are `--target-directory`.

   Each function takes a segment's tokens, head first, with redirections
   already removed. Pure; never throws."
  (:require [clojure.string :as str]
            [hive-guard.core.shell-space :as shell-space]
            [hive-guard.core.parse-cache :as parse-cache]))

(defn- basename
  [s]
  (if (str/includes? s "/") (last (str/split s #"/")) s))

(defn- head-of [toks] (basename (or (first toks) "")))

(def ^:private env-prefix-re
  "A leading `NAME=value` env prefix token, as the tokenizer leaves it. DOTALL:
   a value holding \\r or U+2028 is still one assignment word to sh."
  #"(?s)[A-Za-z_][A-Za-z0-9_]*=.*")

(defn strip-env-prefix
  "`toks` without its leading `NAME=value` assignments, so
   `GIT_SSH_COMMAND=\"ssh -i K\" cat SECRET` is judged by its real head `cat`."
  [toks]
  (drop-while #(re-matches env-prefix-re %) toks))

(def copy-verbs
  "Head basenames whose operands, all but the destination, are files the
   command copies somewhere: the local writers plus `scp`."
  #{"cp" "mv" "install" "rsync" "ln" "scp"})

(def ^:private gnu-common
  "Long options cp, mv, ln and install share."
  {:bool  #{"--backup" "--force" "--interactive" "--no-target-directory"
            "--verbose" "--help" "--version" "--debug" "--context"}
   :value #{"--suffix" "--target-directory"}})

(def ^:private specs
  "Verb -> {:short-value  short flags that take a value
            :long-value   long flags that REQUIRE a value
            :long-bool    long flags that take none, or only an attached `=v`
            :exempt       flag -> why its value is not a read target}"
  {"cp"
   {:short-value #{"-t" "-S"}
    :long-value  (into (:value gnu-common) #{"--sparse" "--no-preserve"})
    :long-bool   (into (:bool gnu-common)
                       #{"--archive" "--attributes-only" "--copy-contents"
                         "--dereference" "--link" "--no-clobber" "--no-dereference"
                         "--preserve" "--parents" "--recursive" "--reflink"
                         "--remove-destination" "--strip-trailing-slashes"
                         "--symbolic-link" "--update" "--one-file-system"
                         "--keep-directory-symlink"})
    :exempt      {"-t" :target "--target-directory" :target "-S" :non-file
                  "--suffix" :non-file "--sparse" :non-file "--no-preserve" :non-file}}

   "mv"
   {:short-value #{"-t" "-S"}
    :long-value  (:value gnu-common)
    :long-bool   (into (:bool gnu-common)
                       #{"--exchange" "--no-clobber" "--no-copy"
                         "--strip-trailing-slashes" "--update"})
    :exempt      {"-t" :target "--target-directory" :target "-S" :non-file
                  "--suffix" :non-file}}

   "ln"
   {:short-value #{"-t" "-S"}
    :long-value  (:value gnu-common)
    :long-bool   (into (:bool gnu-common)
                       #{"--directory" "--logical" "--no-dereference" "--physical"
                         "--relative" "--symbolic"})
    :exempt      {"-t" :target "--target-directory" :target "-S" :non-file
                  "--suffix" :non-file}}

   "install"
   {:short-value #{"-t" "-S" "-m" "-o" "-g"}
    :long-value  (into (:value gnu-common)
                       #{"--mode" "--owner" "--group" "--strip-program"})
    :long-bool   (into (:bool gnu-common)
                       #{"--compare" "--directory" "--preserve-timestamps" "--strip"
                         "--preserve-context"})
    :exempt      {"-t" :target "--target-directory" :target "-S" :non-file
                  "--suffix" :non-file "-m" :non-file "--mode" :non-file
                  "-o" :non-file "--owner" :non-file "-g" :non-file
                  "--group" :non-file "--strip-program" :command}}

   "scp"
   {:short-value #{"-i" "-F" "-o" "-P" "-l" "-c" "-S" "-J" "-D" "-X"}
    :long-value  #{}
    :long-bool   #{}
    :exempt      {"-i" :used "-P" :non-file "-l" :non-file
                  "-c" :non-file "-J" :non-file "-X" :non-file
                  "-S" :command "-D" :command}}

   "rsync"
   {:short-value #{"-e" "-f" "-B" "-T" "-M" "-@"}
    :long-value  #{"--rsh" "--rsync-path" "--remote-option" "--filter" "--exclude"
                   "--include" "--exclude-from" "--include-from" "--files-from"
                   "--password-file" "--early-input" "--read-batch" "--write-batch"
                   "--only-write-batch" "--log-file" "--log-file-format"
                   "--backup-dir" "--suffix" "--chmod" "--chown" "--usermap"
                   "--groupmap" "--compare-dest" "--copy-dest" "--link-dest"
                   "--partial-dir" "--temp-dir" "--block-size" "--timeout"
                   "--contimeout" "--port" "--bwlimit" "--max-size" "--min-size"
                   "--max-delete" "--max-alloc" "--modify-window" "--out-format"
                   "--log-format"
                   "--sockopts" "--info" "--debug" "--stderr" "--checksum-choice"
                   "--compress-choice" "--compress-level" "--skip-compress"
                   "--copy-as" "--address" "--outbuf" "--stop-after" "--stop-at"
                   "--protocol" "--iconv" "--checksum-seed"}
    :long-bool   #{"--verbose" "--quiet" "--no-motd" "--checksum" "--archive"
                   "--recursive" "--relative" "--no-implied-dirs" "--backup"
                   "--update" "--inplace" "--append" "--append-verify" "--dirs"
                   "--old-dirs" "--mkpath" "--links" "--copy-links"
                   "--copy-unsafe-links" "--safe-links" "--munge-links"
                   "--copy-dirlinks" "--keep-dirlinks" "--hard-links" "--perms"
                   "--executability" "--acls" "--xattrs" "--owner" "--group"
                   "--devices" "--copy-devices" "--write-devices" "--specials"
                   "--times" "--atimes" "--open-noatime" "--crtimes"
                   "--omit-dir-times" "--omit-link-times" "--super" "--fake-super"
                   "--sparse" "--preallocate" "--dry-run" "--whole-file"
                   "--one-file-system" "--existing" "--ignore-existing"
                   "--remove-source-files" "--del" "--delete" "--delete-before"
                   "--delete-during" "--delete-delay" "--delete-after"
                   "--delete-excluded" "--ignore-missing-args"
                   "--delete-missing-args" "--ignore-errors" "--force" "--partial"
                   "--delay-updates" "--prune-empty-dirs" "--numeric-ids"
                   "--ignore-times" "--size-only" "--fuzzy" "--compress"
                   "--cvs-exclude" "--from0" "--old-args" "--secluded-args"
                   "--protect-args" "--trust-sender" "--blocking-io" "--stats"
                   "--8-bit-output" "--human-readable" "--progress"
                   "--itemize-changes" "--list-only" "--fsync" "--ipv4" "--ipv6"
                   "--msgs2stderr" "--version" "--help"}
    :exempt      {"-e" :command "--rsh" :command "--rsync-path" :command
                  "-M" :command "--remote-option" :command
                  "-f" :filter "--filter" :filter
                  "--exclude" :non-file "--include" :non-file
                  "--log-file-format" :non-file "--out-format" :non-file
                  "--log-format" :non-file
                  "--suffix" :non-file "--chmod" :non-file "--chown" :non-file
                  "--usermap" :non-file "--groupmap" :non-file
                  "-B" :non-file "--block-size" :non-file "--timeout" :non-file
                  "--contimeout" :non-file "--port" :non-file "--bwlimit" :non-file
                  "--max-size" :non-file "--min-size" :non-file
                  "--max-delete" :non-file "--max-alloc" :non-file
                  "-@" :non-file "--modify-window" :non-file "--sockopts" :non-file
                  "--info" :non-file "--debug" :non-file "--stderr" :non-file
                  "--checksum-choice" :non-file "--compress-choice" :non-file
                  "--compress-level" :non-file "--skip-compress" :non-file
                  "--copy-as" :non-file "--address" :non-file "--outbuf" :non-file
                  "--stop-after" :non-file "--stop-at" :non-file
                  "--protocol" :non-file "--iconv" :non-file
                  "--checksum-seed" :non-file}}})

(defn- spec-of [toks] (get specs (head-of toks)))

(defn kind
  "Why `verb`'s value flag `flag` is or is not a read target. :file unless the
   verb exempts it, so a value flag is a file until proven otherwise."
  [verb flag]
  (get-in specs [verb :exempt flag] :file))

(defn value-flags
  "Every [verb flag] whose flag takes a value, short and long."
  []
  (for [[verb {:keys [short-value long-value]}] specs
        f (concat (sort short-value) (sort long-value))]
    [verb f]))

(defn- resolve-long
  "[canonical takes-value?] for long option `name` under `spec`, the way
   getopt_long resolves it: an exact name, else the one known option it is a
   prefix of. nil when unknown or ambiguous; getopt rejects both, so no value
   is consumed."
  [spec name]
  (let [vals  (:long-value spec)
        bools (:long-bool spec)]
    (cond
      (vals name)  [name true]
      (bools name) [name false]
      :else
      (let [hits (filter #(str/starts-with? % name) (concat vals bools))]
        (when (= 1 (count hits))
          [(first hits) (contains? vals (first hits))])))))

(defn- short-cluster
  "[flag attached-value-or-nil consumes-next?] for short cluster `t`, or nil
   when no letter of it takes a value. The first value letter takes the rest
   of the cluster as its value, or the next token when it is last."
  [vflags t]
  (let [cs (subs t 1)
        i  (first (keep-indexed (fn [i c] (when (vflags (str "-" c)) i)) cs))]
    (when i
      (let [f (str "-" (nth cs i))]
        (if (< (inc i) (count cs))
          [f (subs cs (inc i)) false]
          [f nil true])))))

(declare parse*)

(defn parse
  "`parse*` memoized per evaluation by the exact token vector
   (`hive-guard.core.parse-cache`): copy-sources, copy-destinations,
   read-values, rsh-values and nested-commands each parse the same segment,
   and every read/write rule of one decision asks again. The input IS the
   tokenizer's output, so no second tokenizer has to agree with it
   (GUARD-TOKENIZER-WHITESPACE does not apply)."
  [toks]
  (let [toks (vec toks)]
    (parse-cache/memo ::parse toks #(parse* toks))))

(defn- parse*
  "{:operands [...] :values [[flag value index] ...]} for argv `toks` (head
   first). Flags are dropped from the operands, and so are the values they
   consume, in every spelling: `-t D`, `-tD`, `-vt D`, `--target-directory D`,
   `--target-directory=D`, `--target D`. A value's flag is its CANONICAL long
   name; `index` is the position in `toks` of a value given as its own token,
   nil for an attached one. An unknown or ambiguous long option keeps an
   attached `=v` under its own spelling, which no exemption names, so it reads
   as a file. Everything after `--` is an operand."
  [toks]
  (let [spec   (spec-of toks)
        vflags (:short-value spec #{})]
    (loop [ts (rest toks) i 1 ops [] vals []]
      (if-let [[t & more] (seq ts)]
        (cond
          (= "--" t)
          {:operands (into ops more) :values vals}

          (str/starts-with? t "--")
          (let [[n v]      (str/split t #"=" 2)
                [f takes?] (resolve-long spec n)]
            (cond
              v                 (recur more (inc i) ops (conj vals [(or f n) v nil]))
              (nil? f)          (recur more (inc i) ops vals)
              (and takes? more) (recur (rest more) (+ i 2) ops
                                       (conj vals [f (first more) (inc i)]))
              :else             (recur more (inc i) ops vals)))

          (and (str/starts-with? t "-") (> (count t) 1))
          (let [[f v next?] (short-cluster vflags t)]
            (cond
              (nil? f)          (recur more (inc i) ops vals)
              (not next?)       (recur more (inc i) ops (conj vals [f v nil]))
              more              (recur (rest more) (+ i 2) ops
                                       (conj vals [f (first more) (inc i)]))
              :else             (recur more (inc i) ops vals)))

          :else (recur more (inc i) (conj ops t) vals))
        {:operands ops :values vals}))))

(def ^:private merge-rule-re
  "An rsync merge rule: `merge`, `dir-merge`, `.` or `:`, optional modifiers
   (`,-n` long, `-n` short), then a space or `_`, then the FILE rsync reads."
  #"^\s*(?:merge|dir-merge|\.|:)(?:,?[^\s_]*)[ _]\s*(.+)$")

(def ^:private pattern-rule-re
  "An rsync rule whose argument is a PATTERN, never a file, or `clear`."
  #"^\s*(?:[-+PHSR!]|exclude|include|hide|show|protect|risk|clear)(?:,[^\s_]*|[^\s_]*)?(?:[ _].*)?$")

(defn filter-paths
  "Files rsync filter rule `rule` makes rsync read. A merge rule names one;
   a pattern rule names none; anything else is read whole, fail-closed."
  [rule]
  (if-let [[_ path] (re-matches merge-rule-re rule)]
    [path]
    (when-not (re-matches pattern-rule-re rule) [rule])))

(defn- values-of-kind
  [ks toks]
  (let [verb (head-of toks)]
    (into [] (comp (filter #(ks (kind verb (first %)))) (map second))
          (:values (parse toks)))))

(defn copy-sources
  "The SOURCE operands of copy-verb argv `toks`. Every operand but the last,
   unless a target-directory flag named the destination, in which case every
   operand is a source: `cp KEY -t /tmp` copies KEY."
  [toks]
  (let [{:keys [operands]} (parse toks)]
    (if (seq (values-of-kind #{:target} toks))
      operands
      (butlast operands))))

(defn copy-destinations
  "The DESTINATION operands of copy-verb argv `toks`, the mirror of
   `copy-sources`: the value of every target-directory flag in any spelling
   `parse` reads (`-t D`, `-tD`, `--target-directory=D`, `--target D`,
   `--t=D`), else the last operand. Empty when there is neither."
  [toks]
  (let [targets (values-of-kind #{:target} toks)]
    (if (seq targets)
      targets
      (if-let [ops (seq (:operands (parse toks)))] [(last ops)] []))))

(def ^:private identity-option-re
  "An ssh `-o` value that only names a key file ssh loads: `IdentityFile=P`,
   `IdentityFile P`, or the same for `CertificateFile`. Group 1 is the path."
  #"(?i)\s*(?:IdentityFile|CertificateFile)\s*(?:=\s*|\s+)(\S+)\s*")

(defn identity-option
  "The key path an ssh `-o` value `v` hands to ssh, when that is all `v` does;
   else nil."
  [v]
  (second (re-matches identity-option-re (or v ""))))

(declare read-values)

(defn- remote-argv-reads
  "Files an rsync remote-option value makes rsync read. `-M V` hands V to the
   remote rsync as argv, so `-M--files-from=F` reads F: V is parsed as rsync
   argv, split on space, tab and newline as the remote shell splits it, and
   its operands are kept as well."
  [v]
  (let [toks (into ["rsync"] (shell-space/words v))]
    (concat (read-values toks) (:operands (parse toks)))))

(defn read-values
  "Flag values of `toks` that name a file the tool reads: every consumed value
   whose flag is not exempt, the files a filter rule merges, and what an rsync
   remote-option value reads when parsed as rsync argv (`-M--files-from=F`).
   `scp -o IdentityFile=K` hands K to ssh and is not read."
  [toks]
  (let [verb (head-of toks)]
    (into [] (mapcat (fn [[f v]]
                       (cond
                         (and (= "scp" verb) (= "-o" f) (identity-option v)) nil

                         (and (= "rsync" verb) (#{"-M" "--remote-option"} f))
                         (remote-argv-reads v)

                         :else
                         (case (kind verb f)
                           :file   [v]
                           :filter (filter-paths v)
                           nil))))
          (:values (parse toks)))))

(defn rsh-values
  "[string index] for each remote-shell string of rsync argv `toks` given as
   its own token (`-e S`, `--rsh S`); `index` is its position in `toks`. These
   are the only tokens a proven key consumer may be subtracted from."
  [toks]
  (when (= "rsync" (head-of toks))
    (into [] (keep (fn [[f v i]] (when (and i (#{"-e" "--rsh"} f)) [v i])))
          (:values (parse toks)))))

(defn nested-commands
  "Flag values of `toks` that are commands the tool runs (`rsync -e CMD`), as
   strings to be judged the way an `sh -c` payload is. Env prefixes are
   dropped first."
  [toks]
  (let [toks (strip-env-prefix toks)]
    (when (spec-of toks)
      (values-of-kind #{:command} toks))))
