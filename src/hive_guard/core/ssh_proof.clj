;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

;; pattern-exempt: hive-guard depends on no hive-system (deps.edn), so
;; hive-system.pattern is not on its classpath; hive-guard.core.match, the
;; caller, uses regex literals for the same reason.

(ns hive-guard.core.ssh-proof
  "ALLOWLIST proof that an ssh argv only hands key files to ssh.

   The read reading of the guard is monotone over staging's: it may drop a
   read target only where it can PROVE the target is a key ssh consumes. Four
   review rounds showed a denylist of dangerous ssh options can always be
   respelled (`-vF cfg`, `Proxy''Command`, `./ssh`), so the proof here names
   what is allowed and refuses everything else.

   Input is a DEQUOTED token vector, head first, as the guard's tokenizer
   produces it; that tokenizer splits and dequotes the way rsync's `-e`
   splitter and sh do, so a quoting trick is judged by what it becomes.
   Pure; never throws."
  (:require [clojure.string :as str]))

(def ssh-heads
  "The only head tokens a proof accepts. Any other path to an `ssh`
   (`./ssh`, `/tmp/x/ssh`) may be a program that prints its argv."
  #{"ssh" "/usr/bin/ssh" "/bin/ssh"})

(def rsync-heads
  "The only outer heads under which an rsync `-e` string may be proven a key
   consumer at all."
  #{"rsync" "/usr/bin/rsync" "/bin/rsync"})

(def copy-tool-heads
  "The only literal head tokens of a WHOLE command under which any key
   subtraction may happen: rsync, bare or under /usr/bin or /bin. A bare name
   passes this check but never `pull-proof`, which demands an absolute head.
   scp and sftp are absent: their `-i` key was never a read target, so there
   is nothing for a proof to subtract."
  #{"rsync" "/usr/bin/rsync" "/bin/rsync"})

(def ^:private whole-command-meta-re
  "Any character that can make a raw command more than ONE simple command, run
   something before it, or make the guard's tokenizer read it differently from
   sh: a separator (`;` `&` `|` newline), a group or subshell (`(` `)` `{`
   `}`), a substitution (backtick, `$(`), a heredoc or redirection (`<`), a
   backslash escape (the tokenizer reads `\\` as an ordinary character, so
   `\\'` would open a quote sh never opens), or ANSI-C quoting `$'`."
  #"[;&|\n\r(){}`<\\]|\$\(|\$'")

(def ^:private env-assignment-re
  "A `NAME=value` assignment word, quote-split or not once dequoted."
  #"(?s)[A-Za-z_][A-Za-z0-9_]*=.*")

(def ^:private plain-text-re
  "A command made only of printable ASCII (0x21-0x7E), space and tab. The
   tokenizer now splits words on space and tab only, as sh does, but the proof
   keeps this narrower alphabet anyway: a subtraction is only ever made for
   text whose every character has one reading."
  #"[\x21-\x7E \t]*")

(defn single-copy-command?
  "True only when raw `command` is ONE simple command (no separator, group,
   substitution, heredoc, backslash or `$'` anywhere in its text), made only
   of printable ASCII, space and tab, its tokenizer reading is a single
   segment that ended with no quote left open (`open-quote?` false), and that
   segment's head token is literally one of `copy-tool-heads` with no
   `NAME=value` prefix. Nothing earlier in the same command can then rebind
   PATH, define a function or alias, or hash a name, so the head is the real
   tool, and the tokenizer split the words exactly as sh will. Pure; never
   throws."
  [command segments open-quote?]
  (boolean
   (and (string? command)
        (not open-quote?)
        (re-matches plain-text-re command)
        (not (re-find whole-command-meta-re command))
        (= 1 (count segments))
        (let [toks (first segments)]
          (and (copy-tool-heads (first toks))
               (not (re-matches env-assignment-re (first toks))))))))

(def ^:private plain-flags
  "Flags that take no value and neither run nor read anything, accepted as
   STANDALONE tokens only. A cluster such as `-vF` or `-qv` is not here, so it
   is refused whatever it contains. `-A` is left out on purpose: forwarding
   the agent hands key USE to the remote host, which is not a local key file
   consumed by ssh."
  #{"-q" "-v" "-4" "-6" "-C" "-T" "-t" "-x" "-a" "-n" "-N"})

(def ^:private key-options
  "`-o` keys whose value is a key file ssh loads, lower-cased."
  #{"identityfile" "certificatefile"})

(def ^:private plain-options
  "`-o` keys whose value is neither a command nor a file, lower-cased."
  #{"batchmode" "port" "user" "connecttimeout" "stricthostkeychecking"
    "identitiesonly" "serveraliveinterval" "serveralivecountmax" "compression"
    "loglevel"})

(def ^:private shell-meta-re
  "A character that means more than a literal word to some later shell."
  #"[$`;|&<>()\\'\"\n\r]")

(def ^:private user-re #"[A-Za-z0-9_][A-Za-z0-9._-]*")

(defn- key-path?
  "A key operand: one literal word, not a flag, no `=`."
  [s]
  (boolean (and (string? s)
                (re-matches #"[^\s=-][^\s=]*" s)
                (not (re-find shell-meta-re s)))))

(defn- option-kind
  "How one `-o` value `v` is judged: :key for a key-file option with a literal
   path, :plain for an allowlisted harmless option, nil for anything else."
  [v]
  (when-let [[_ k val] (and (string? v)
                            (re-matches #"\s*([A-Za-z]+)\s*(?:=\s*|\s+)(\S+)\s*" v))]
    (let [k (str/lower-case k)]
      (cond
        (and (key-options k) (key-path? val))                         :key
        (and (plain-options k) (re-matches #"[A-Za-z0-9._:@+-]+" val)) :plain
        :else                                                         nil))))

(defn- option-key
  "The key path of a `-o` value `option-kind` judged :key."
  [v]
  (nth (re-matches #"\s*([A-Za-z]+)\s*(?:=\s*|\s+)(\S+)\s*" v) 2))

(defn key-consumer
  "{:rest tokens :keys key-operands} for the dequoted ssh argv `toks`: `:rest`
   is what `key-consumer-rest` answers, `:keys` the key file operands it
   removed, in order. nil exactly when `key-consumer-rest` is nil."
  [toks]
  (let [toks (vec toks)]
    (when (and (ssh-heads (first toks))
               (not-any? #(re-find shell-meta-re %) toks))
      (loop [[t & more] (rest toks) acc [(first toks)] ks []]
        (let [nxt (first more)]
          (cond
            (nil? t)                                          {:rest acc :keys ks}
            (plain-flags t)                                   (recur more (conj acc t) ks)
            (and (= "-i" t) (key-path? nxt))                  (recur (rest more) acc (conj ks nxt))
            (and (re-matches #"-i.+" t) (key-path? (subs t 2))) (recur more acc (conj ks (subs t 2)))
            (and (= "-p" t) nxt (re-matches #"\d+" nxt))      (recur (rest more) (conj acc t nxt) ks)
            (re-matches #"-p\d+" t)                           (recur more (conj acc t) ks)
            (and (= "-l" t) nxt (re-matches user-re nxt))     (recur (rest more) (conj acc t nxt) ks)
            (and (str/starts-with? t "-l") (re-matches user-re (subs t 2))) (recur more (conj acc t) ks)
            (= "-o" t)                    (case (option-kind nxt)
                                            :key   (recur (rest more) acc (conj ks (option-key nxt)))
                                            :plain (recur (rest more) (conj acc t nxt) ks)
                                            nil)
            (str/starts-with? t "-o")     (case (option-kind (subs t 2))
                                            :key   (recur more acc (conj ks (option-key (subs t 2))))
                                            :plain (recur more (conj acc t) ks)
                                            nil)
            :else                                             nil))))))

(defn key-consumer-rest
  "For the dequoted ssh argv `toks`, the tokens that remain once the KEY
   operands of `-i P`, `-iP`, `-o IdentityFile=P`, `-oIdentityFile=P` and
   `-o 'IdentityFile P'` (or CertificateFile, keys compared case-insensitively)
   are removed - but only when EVERY token is accounted for:

     head         exactly `ssh`, `/usr/bin/ssh` or `/bin/ssh`
     key options  as above
     plain flags  `plain-flags`, each its own token
     values       `-p DIGITS`, `-pDIGITS`, `-l USER`, `-lUSER`
     -o           a key option, or a `plain-options` key with a literal value

   Anything else - an unknown flag, `-F`, `-S`, `-J`, `-W`, a flag cluster, any
   other `-o`, an operand, an env prefix, shell syntax in any token - answers
   nil, and the caller subtracts nothing."
  [toks]
  (:rest (key-consumer toks)))

;;; ---------------------------------------------------------------------------
;;; The pull proof: the one copy shape under which a key is subtracted
;;; ---------------------------------------------------------------------------

(def allowed-shape
  "The command shape under which a key handed to ssh is not a disclosure,
   shown to an agent whose copy command was refused."
  "/usr/bin/rsync -e '/usr/bin/ssh -i ~/.ssh/KEY' user@host:/src/ dst/")

(def ^:private pull-tools
  "Absolute heads of the real rsync. A bare name resolves through PATH, which
   holds agent-writable directories, so it is never accepted here."
  #{"/usr/bin/rsync" "/bin/rsync"})

(def ^:private absolute-ssh #{"/usr/bin/ssh" "/bin/ssh"})

(def ^:private unsafe-word-re
  "A glob character, or a `$` sh would expand into an arbitrary path."
  #"[*?\[\]$]")

(def ^:private ssh-dir-prefixes ["~/.ssh/" "$HOME/.ssh/" "${HOME}/.ssh/"])

(defn ssh-key-path?
  "True when `s` names a file under the user's `~/.ssh/` (spelled `~/.ssh/`,
   `$HOME/.ssh/` or `${HOME}/.ssh/`), with plain path segments only: no `..`
   or `.` segment, no glob, no further expansion."
  [s]
  (boolean
   (when (string? s)
     (when-let [tail (some #(when (str/starts-with? s %) (subs s (count %))) ssh-dir-prefixes)]
       (and (re-matches #"[A-Za-z0-9._+@-]+(?:/[A-Za-z0-9._+@-]+)*" tail)
            (not-any? #{".." "."} (str/split tail #"/")))))))

(def ^:private host-name-re
  "A lower-case DNS host name: dot-separated labels of letters, digits and
   inner hyphens, no trailing dot."
  #"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*")

(def ^:private ip-literal-re
  "Every spelling inet_aton accepts as an IPv4 address: one to four parts,
   each decimal, octal or 0x hex (`127.1`, `2130706433`, `0x7f000001`)."
  #"(?i)(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}")

(defn- host-name?
  "True for a lower-case host name that is not an IP literal."
  [h]
  (boolean (and (string? h)
                (re-matches host-name-re h)
                (not (re-matches ip-literal-re h)))))

(defn pull-hosts
  "The configured ssh-pull hosts `hosts` (any collection, or nil) as a set of
   valid entries, lower-cased: host names only, no IP literal, no trailing
   dot. Anything else is dropped, so a malformed entry admits nothing. Pure."
  [hosts]
  (into #{}
        (comp (filter string?) (map str/lower-case) (filter host-name?))
        (when (coll? hosts) hosts)))

(defn- operand-host
  "The host of `[user@]host:path` or `[user@]host::module/path`, or nil."
  [s]
  (when (string? s)
    (second (re-matches #"(?:[A-Za-z0-9._-]+@)?([^@:/\s]+)::?[^\s]*" s))))

(defn- remote-host?
  "True when `h` is, exactly, one of the configured ssh-pull hosts `allowed`.
   No other host counts as remote: the default empty set proves nothing."
  [allowed h]
  (boolean (and (host-name? h) (contains? allowed h))))

(defn remote-operand?
  "True for `[user@]host:path` or an rsync daemon `[user@]host::module/path`
   whose host, lower-cased, is exactly one of the configured ssh-pull hosts
   `allowed` (see `pull-hosts`), with no glob or `$` in it. With `allowed`
   empty no operand is remote."
  [allowed s]
  (boolean
   (when-let [h (and (string? s)
                     (not (re-find unsafe-word-re s))
                     (operand-host s))]
     (remote-host? allowed (str/lower-case h)))))

(def ^:private rsync-grammar
  "The ONLY rsync options a pull may carry. Anything else, any unknown short
   letter or long name (abbreviations included), fails the proof.
     :bool        short letters that take no value
     :value       short letter -> value kind
     :long-bool   long names that take no value
     :long-value  long name -> value kind
   Value kinds: :rsh (an ssh command string), :digits, :word (a literal with
   no glob or `$`)."
  {:bool       (set "avzrlptgoDPhqcnuHSWxiOJm")
   :value      {\e :rsh}
   :long-bool  #{"--archive" "--verbose" "--quiet" "--compress" "--recursive"
                 "--progress" "--partial" "--human-readable" "--stats"
                 "--dry-run" "--delete" "--checksum" "--times" "--perms"
                 "--update" "--itemize-changes" "--no-motd" "--mkpath"
                 "--links" "--protect-args" "--secluded-args"
                 "--ignore-existing" "--size-only" "--whole-file" "--inplace"
                 "--append" "--append-verify" "--prune-empty-dirs"
                 "--numeric-ids" "--omit-dir-times" "--one-file-system"}
   :long-value {"--rsh" :rsh "--port" :digits "--timeout" :digits
                "--contimeout" :digits "--bwlimit" :word "--chmod" :word
                "--max-size" :word "--min-size" :word "--exclude" :word
                "--include" :word "--out-format" :word "--log-format" :word
                "--info" :word "--compress-level" :digits
                "--modify-window" :digits}})

(defn- check-value
  "{:rsh [...]} for value `v` of kind `k`, or nil when `v` fails its kind.
   `split` turns an ssh command string into its dequoted tokens."
  [k v split]
  (case k
    :digits     (when (and v (re-matches #"\d+" v)) {})
    :word       (when (and v (not (re-find unsafe-word-re v))) {})
    :rsh        (when-let [toks (and v (split v))]
                  (when-let [{ks :keys} (and (absolute-ssh (first toks)) (key-consumer toks))]
                    (when (and (seq ks) (every? ssh-key-path? ks))
                      {:rsh [v]})))
    nil))

(defn- parse-pull
  "{:operands [...] :rsh [...]} for the argv tail `ts` under `grammar`, or
   nil the moment any token is not on it."
  [{:keys [bool value long-bool long-value]} ts split]
  (loop [ts (seq ts) acc {:operands [] :rsh []}]
    (let [[t & more] ts]
      (cond
        (nil? t) acc

        (= "--" t)
        (when (not-any? #(str/starts-with? % "-") more)
          (update acc :operands into more))

        (str/starts-with? t "--")
        (let [[n v] (str/split t #"=" 2)
              kind  (long-value n)]
          (cond
            (and (long-bool n) (nil? v)) (recur more acc)
            kind (let [[val rest-ts] (if v [v more] [(first more) (rest more)])]
                   (when-let [r (check-value kind val split)]
                     (recur rest-ts (merge-with into acc r))))
            :else nil))

        (and (str/starts-with? t "-") (> (count t) 1))
        (let [cs (vec (rest t))
              i  (first (keep-indexed (fn [i c] (when (value c) i)) cs))]
          (cond
            (not (every? bool (if i (subvec cs 0 i) cs))) nil
            (nil? i) (recur more acc)
            :else (let [attached (when (< (inc i) (count cs)) (subs t (+ 2 i)))
                        [val rest-ts] (if attached [attached more] [(first more) (rest more)])]
                    (when-let [r (check-value (value (nth cs i)) val split)]
                      (recur rest-ts (merge-with into acc r))))))

        :else (recur more (update acc :operands conj t))))))

(defn pull-proof
  "The narrow fail-closed allowlist under which a key handed to ssh is NOT a
   read target. `toks` are the dequoted tokens of ONE simple command that
   `single-copy-command?` accepted; `split` turns an ssh command string into
   its dequoted tokens (one segment) or nil; `hosts` is the configured
   ssh-pull host list (see `pull-hosts`), nil or empty by default.

   Answers {:rsh #{proven -e strings}} only when ALL hold:
     - the head is an absolute path to the real rsync
     - every option is on `rsync-grammar`, so an unknown short or long option
       fails the proof
     - there is exactly one `-e`/`--rsh`, whose program is an absolute
       `/usr/bin/ssh` or `/bin/ssh` and whose tokens `key-consumer` accounts
       for, every key (`-i`, IdentityFile, CertificateFile) under `~/.ssh/`
     - every SOURCE operand is `host:path` or `host::module/path` on a host
       that is, exactly and lower-cased, one of `hosts`; the destination is
       not
     - no operand or option value carries a glob or a `$`
   nil otherwise, and nothing is subtracted. With `hosts` empty it is always
   nil. Pure; never throws."
  [toks split hosts]
  (try
    (let [toks    (vec toks)
          allowed (pull-hosts hosts)]
      (when-let [{:keys [operands rsh]} (and (seq allowed)
                                             (pull-tools (first toks))
                                             (parse-pull rsync-grammar (rest toks) split))]
        (when (and (not-any? #(re-find unsafe-word-re %) operands)
                   (<= 2 (count operands))
                   (every? #(remote-operand? allowed %) (butlast operands))
                   (not (operand-host (last operands)))
                   (= 1 (count rsh)))
          {:rsh (set rsh)})))
    (catch Exception _ nil)))

(defn source-hosts
  "The lower-cased hosts named by the `host:path` operands of the dequoted
   copy argv `toks`, in order, distinct. What a refusal names when it asks
   the operator to allowlist a host. Pure; never throws."
  [toks]
  (try
    (into []
          (comp (remove #(str/starts-with? % "-"))
                (keep operand-host)
                (map str/lower-case)
                (distinct))
          (rest toks))
    (catch Exception _ [])))
