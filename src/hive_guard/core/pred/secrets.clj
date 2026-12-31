;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pred.secrets
  "Guard predicates for secret hygiene: reading the password store and
   dumping the environment.

     :pred/pass-store-access
       The event runs `pass` with any arguments (show, the bare `pass <name>`,
       -c, otp, git, grep, find, ls, edit ...), or decrypts with gpg a file
       under a `.password-store`.

     :pred/pass-value-print
       The narrower case: the event puts a secret VALUE on stdout. That is
       `pass <name>`, `pass show`, `pass ls <path>` (a leaf is shown),
       `pass otp`, `pass generate` (each without -c / --clip), `pass grep`,
       or gpg on the store.

     :pred/env-dump
       The event prints the WHOLE environment: `env` or `printenv` with no
       name, bare `set`, `export` / `export -p`, `declare` / `typeset` with
       -p or -x and no name, a read of `/proc/<pid>/environ`, or a no-argument
       `(System/getenv)` in eval code (which `(into {} (System/getenv))`
       contains).

   Shell text (`:command` / `:cmd`) is tokenized: a command counts only in
   command position, after leading assignments and wrappers (sudo, env,
   command, exec, time, nohup, nice, timeout, xargs, ...), inside `sh -c`,
   and inside an unquoted or double-quoted `$( )` / backquote substitution.
   A quoted mention (commit message, grep pattern, echo operand) is one
   token and matches nothing; `bypass` and `--passphrase-file` are not
   `pass`.

   Eval code (`:code`, and the `-e` payload of bb / clojure / clj) is judged
   on two things: string literals handed to a process launcher
   (`sh`, `shell`, `process`, `exec`, `start`), read as a shell command, and
   `System/getenv` call forms with string literals and comments masked.

   Pure and total: an event with no text, or text that defeats the reader,
   matches nothing."
  (:require [clojure.string :as str]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.credential-text :as credential-text]))

;;; --- shell argv -------------------------------------------------------------

(def ^:private assignment-re #"(?s)[A-Za-z_][A-Za-z0-9_]*=.*")

(def ^:private wrappers
  "Head basename -> {:valued flags that consume the next token, :positional
   count of leading operands that are not the command}."
  {"sudo"     {:valued #{"-u" "-g" "-C" "-D" "-h" "-p" "-r" "-t" "-U" "-T"}}
   "doas"     {:valued #{"-u" "-C"}}
   "env"      {:valued #{"-u" "--unset" "-C" "--chdir" "-S" "--split-string"}}
   "command"  {}
   "builtin"  {}
   "exec"     {:valued #{"-a"}}
   "time"     {:valued #{"-f" "-o"}}
   "nohup"    {}
   "nice"     {:valued #{"-n"}}
   "ionice"   {:valued #{"-c" "-n" "-p"}}
   "setsid"   {}
   "stdbuf"   {:valued #{"-i" "-o" "-e"}}
   "chronic"  {}
   "unbuffer" {}
   "watch"    {:valued #{"-n" "-d"}}
   "timeout"  {:valued #{"-s" "-k" "--signal" "--kill-after"} :positional 1}
   "xargs"    {:valued #{"-a" "-d" "-E" "-I" "-L" "-n" "-P" "-s"
                         "--arg-file" "--delimiter" "--max-args" "--max-procs"}}})

(defn- basename [t]
  (let [s (str/replace (or t "") #"[)`]+$" "")]
    (if (str/includes? s "/") (last (str/split s #"/")) s)))

(defn- operands [args]
  (remove #(str/starts-with? % "-") args))

(defn- drop-wrapper
  "`toks` with the wrapper at its head, its flags and its non-command
   operands removed."
  [toks {:keys [valued positional] :or {positional 0}}]
  (loop [[t & more :as ts] (rest toks) skip positional]
    (cond
      (nil? t)                         []
      (contains? valued t)             (recur (rest more) skip)
      (str/starts-with? t "-")         (recur more skip)
      (re-matches assignment-re t)     (recur more skip)
      (pos? skip)                      (recur more (dec skip))
      :else                            (vec ts))))

(defn argv-layers
  "Every argv a token segment runs, outermost first: the segment itself with
   leading assignments dropped, then what each wrapper at its head runs."
  [toks]
  (loop [toks (vec (drop-while #(re-matches assignment-re %) toks)) acc []]
    (let [acc (conj acc toks)]
      (if-let [w (and (seq toks) (wrappers (basename (first toks))))]
        (recur (drop-wrapper toks w) acc)
        acc))))

(defn- substitution-bodies
  "Command text inside unquoted or double-quoted `$( )` and backquotes."
  [command]
  (let [unquoted (str/replace command #"'[^']*'" "''")]
    (concat (map second (re-seq #"(?<!\\)\$\(([^()]*)\)" unquoted))
            (map second (re-seq #"(?<!\\)`([^`]*)`" unquoted)))))

(def ^:private heredoc-opener-re
  #"(?<![<])<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z0-9_.@%+-]+))")

(def ^:private heredoc-runner-re
  "An opener line whose here-document a program RUNS rather than copies: a
   shell, `source`, `eval`, `ssh`, `xargs`, an interpreter, anywhere on the
   line (`cat <<EOF | bash` included)."
  #"(?:^|[\s|;&(`]|\$\()(?:\S*/)?(?:sh|bash|zsh|dash|ksh|ash|source|\.|eval|ssh|xargs|python[0-9.]*|perl|ruby|node|bb|clojure|clj|env|sudo|doas)(?=[\s|;&)<]|$)")

(defn strip-data-heredocs
  "`command` with the body and terminator of every here-document that is only
   DATA removed: `cat > f <<'EOF' ... EOF` writes the body to a file and runs
   none of it, so prose naming a command is not that command. A here-document
   fed to a program that runs it (see `heredoc-runner-re`) is kept, an opener
   inside quotes or a `<<<` here-string opens nothing, and the whole command
   is kept when an opened here-document is never terminated."
  [command]
  (let [s (str command)
        unquoted-at? (fn [^String line i]
                       (loop [j 0 q nil]
                         (if (>= j i)
                           (nil? q)
                           (let [c (.charAt line j)]
                             (cond q            (recur (inc j) (when-not (= c q) q))
                                   (#{\' \"} c) (recur (inc j) c)
                                   :else        (recur (inc j) nil))))))
        openers (fn [^String line]
                  (let [m     (re-matcher heredoc-opener-re line)
                        runs? (boolean (re-find heredoc-runner-re line))]
                    (loop [acc []]
                      (if-not (.find m)
                        acc
                        (let [st (.start m)]
                          (recur (if (and (unquoted-at? line st)
                                          (not= \< (when (< (+ st 2) (count line)) (.charAt line (+ st 2)))))
                                   (conj acc {:tag   (or (.group m 2) (.group m 3) (.group m 4))
                                              :dash? (= "-" (.group m 1))
                                              :keep? runs?})
                                   acc)))))))]
    (if-not (str/includes? s "<<")
      s
      (loop [[line & more :as lines] (str/split s #"\n" -1) pending [] kept []]
        (cond
          (empty? lines) (if (seq pending) s (str/join "\n" kept))

          (seq pending)
          (let [{:keys [tag dash? keep?]} (first pending)
                body (if dash? (str/replace line #"^\t+" "") line)]
            (recur more (if (= body tag) (subvec pending 1) pending)
                   (if keep? (conj kept line) kept)))

          :else
          (recur more (into pending (openers line)) (conj kept line)))))))

(defn shell-argvs
  "Every argv `command` runs: its segments, `sh -c` payloads, substitutions,
   and what wrappers run, each as a token vector. A data here-document's body
   is not run (`strip-data-heredocs`)."
  [command]
  (let [command (strip-data-heredocs (or command ""))]
    (into []
          (comp (mapcat argv-layers) (filter seq))
          (concat (match/command-segments command)
                  (mapcat match/command-segments (substitution-bodies command))))))

;;; --- eval code ----------------------------------------------------------------

(def ^:private string-literal-re #"\"(?:[^\"\\]|\\.)*\"")

(def ^:private launcher-call-re
  #"\((?:[\w.\-]+/)?(?:sh|shell|process|exec|start)\s+(?:\{[^{}]*\}\s*)?\[?\s*((?:\"(?:[^\"\\]|\\.)*\"[\s,]*)+)")

(defn- unescape [lit]
  (-> (subs lit 1 (dec (count lit)))
      (str/replace #"\\(.)" "$1")))

(defn- shell-quote [s]
  (str "'" (str/replace s "'" "'\\''") "'"))

(defn launched-commands
  "The shell commands eval `code` hands to a process launcher. One string
   literal is a whole command line; several are argv, quoted back into one."
  [code]
  (for [[_ lits] (re-seq launcher-call-re (or code ""))
        :let [args (map unescape (re-seq string-literal-re lits))]
        :when (seq args)]
    (if (= 1 (count args))
      (first args)
      (str/join " " (map shell-quote args)))))

(defn- masked-code
  "`code` with string literal contents and line comments removed."
  [code]
  (-> (or code "")
      (str/replace string-literal-re "\"\"")
      (str/replace #";[^\n]*" "")))

(def ^:private getenv-all-re
  #"\(\s*System/getenv\s*\)|\(\s*\.\s+System\s+getenv\s*\)|\(\s*\.getenv\s+System\s*\)")

(def ^:private eval-heads #{"bb" "clojure" "clj"})

(defn- eval-payloads
  "The `-e` / `--eval` payloads of bb, clojure and clj among `argvs`."
  [argvs]
  (for [argv argvs
        :when (eval-heads (basename (first argv)))
        [flag payload] (partition 2 1 argv)
        :when (#{"-e" "--eval"} flag)]
    payload))

;;; --- the event's text ---------------------------------------------------------

(defn- text [event k]
  (let [in (:tool/input event)
        v  (when (map? in) (or (get in k) (get in (name k))))]
    (when (string? v) v)))

(defn- shell-text [event]
  (or (text event :command) (text event :cmd)))

(defn- event-sources
  "{:argvs every argv the event runs, :code every eval code text it carries}."
  [event]
  (let [shell   (shell-argvs (shell-text event))
        code    (remove nil? (cons (text event :code) (eval-payloads shell)))
        nested  (mapcat shell-argvs (mapcat launched-commands code))]
    {:argvs (into shell nested)
     :code  code
     :cwd   (match/event-cwd event)
     :shell (shell-text event)}))

;;; --- :pred/pass-store-access -------------------------------------------------------

(def ^:private gpg-heads #{"gpg" "gpg2"})

(def ^:private store-re #"password-store|PASSWORD_STORE_DIR")

(defn- gpg-decrypt-flag? [t]
  (or (#{"--decrypt" "--decrypt-files" "--output" "-o"} t)
      (boolean (re-matches #"-[A-Za-z]*d[A-Za-z]*" t))))

(defn- store-gpg?
  "True when `argv` runs gpg on the password store: an operand names the
   store, or it decrypts while running inside the store."
  [argv in-store?]
  (and (gpg-heads (basename (first argv)))
       (or (some #(re-find store-re %) (rest argv))
           (and in-store? (some gpg-decrypt-flag? (rest argv))))))

(defn pass-store-access?
  "True when `event` runs `pass` or decrypts the password store with gpg."
  [event]
  (let [{:keys [argvs cwd shell]} (event-sources event)
        in-store? (boolean (or (and cwd (re-find store-re cwd))
                               (and shell (re-find #"\bcd\s+\S*password-store" shell))))]
    (boolean
     (some (fn [argv]
             (or (= "pass" (basename (first argv)))
                 (store-gpg? argv in-store?)))
           argvs))))

(defn pred-pass-store-access
  "`:pred/pass-store-access`: see the namespace docstring. An exception is
   left to the engine, which fails the rule closed."
  [event _match-spec]
  (pass-store-access? event))

(def ^:private pass-subcommands
  #{"init" "ls" "list" "find" "search" "show" "grep" "insert" "add" "edit"
    "generate" "rm" "remove" "delete" "mv" "rename" "cp" "copy" "git" "help"
    "version" "otp"})

(defn store-dir
  "The password store `pass` reads: `:match/pass-store-dir` from the rule's
   match spec, else PASSWORD_STORE_DIR, else ~/.password-store."
  [match-spec]
  (or (:match/pass-store-dir match-spec)
      (System/getenv "PASSWORD_STORE_DIR")
      (str (System/getProperty "user.home") "/.password-store")))

(defn store-directory?
  "True when `path` is PROVEN a directory of the store at `store`, so `pass ls
   path` lists names and prints no secret. Stat only, nothing is read: the
   path is relative, has no `..` segment, resolves to a directory inside the
   store, and no leaf `<path>.gpg` exists beside it (pass would show that
   leaf). Anything unproven is false."
  [store path]
  (boolean
   (when (and (string? store) (string? path) (not (str/blank? path))
              (not (str/starts-with? path "/"))
              (not (str/starts-with? path "-"))
              (not-any? #{".."} (str/split path #"/")))
     (let [root (java.io.File. ^String store)
           p    (str/replace path #"/+$" "")
           dir  (java.io.File. root p)
           leaf (java.io.File. root (str p ".gpg"))]
       (and (.isDirectory root)
            (.isDirectory dir)
            (not (.exists leaf))
            (str/starts-with? (.getCanonicalPath dir)
                              (str (.getCanonicalPath root) java.io.File/separator)))))))

(defn- pass-prints-value?
  "True when a `pass` argv puts a secret VALUE on stdout: the implicit show
   (`pass <name>`), `show`, `ls <path>` unless `dir?` proves the path a
   directory (a leaf is shown), `otp`, `grep` and `generate`, each unless it
   copies to the clipboard instead."
  ([argv] (pass-prints-value? argv (constantly false)))
  ([argv dir?]
   (let [args   (vec (rest argv))
         clip?  (some #(or (#{"--clip" "-c"} %) (str/starts-with? % "--clip=")
                           (re-matches #"-[A-Za-z]*c[A-Za-z0-9]*" %))
                      args)
         ops    (operands args)
         sub    (first ops)]
     (boolean
      (cond
        (nil? sub)                          false
        (not (pass-subcommands sub))        (not clip?)
        (#{"show" "otp" "generate"} sub)    (not clip?)
        (#{"ls" "list"} sub)                (and (some? (second ops))
                                                 (not (and (= 2 (count ops))
                                                           (= 2 (count args))
                                                           (dir? (second ops)))))
        (= "grep" sub)                      true
        :else                               false)))))

(defn pass-value-print?
  "True when `event` puts a password-store secret VALUE on the transcript:
   a value-printing `pass` form, or gpg on the store. `pass ls <dir>` is a
   listing when `store-directory?` proves `<dir>` a directory of the store
   `match-spec` names (see `store-dir`); a command that sets
   PASSWORD_STORE_DIR itself proves nothing."
  ([event] (pass-value-print? event {}))
  ([event match-spec]
   (let [{:keys [argvs cwd shell]} (event-sources event)
         in-store?  (boolean (or (and cwd (re-find store-re cwd))
                                 (and shell (re-find #"\bcd\s+\S*password-store" shell))))
         redirected? (boolean (and shell (re-find #"PASSWORD_STORE_DIR" shell)))
         store      (store-dir match-spec)
         dir?       (if redirected? (constantly false) #(store-directory? store %))]
     (boolean
      (some (fn [argv]
              (or (and (= "pass" (basename (first argv))) (pass-prints-value? argv dir?))
                  (store-gpg? argv in-store?)))
            argvs)))))

(defn pred-pass-value-print
  "`:pred/pass-value-print`: see `pass-value-print?`. An exception is left to
   the engine, which fails the rule closed."
  [event match-spec]
  (pass-value-print? event (or match-spec {})))

;;; --- :pred/env-dump -----------------------------------------------------------------

(def ^:private environ-re #"[<]?/proc/[^/\s]+/environ")

(defn- env-runs-nothing?
  "True when an `env` argv runs no command, so it prints the environment."
  [args]
  (empty? (drop-wrapper (cons "env" args) (wrappers "env"))))

(defn- dump-argv?
  [argv]
  (let [head (basename (first argv))
        args (rest argv)]
    (case head
      "env"      (and (env-runs-nothing? args)
                      (not-any? #{"-S" "--split-string"} args))
      "printenv" (empty? (operands args))
      "set"      (empty? args)
      "export"   (every? #{"-p"} args)
      ("declare" "typeset")
      (and (empty? (operands args))
           (or (empty? args) (some #(re-find #"^-[A-Za-z]*[px]" %) args)))
      false)))

(def ^:private printing-heads #{"echo" "printf"})

(defn- reads-environ? [argv]
  (and (not (printing-heads (basename (first argv))))
       (some #(re-matches environ-re %) (rest argv))))

(defn- code-dumps-env? [code]
  (let [masked (masked-code code)]
    (or (boolean (re-find getenv-all-re masked))
        (some #(re-matches environ-re (unescape %))
              (re-seq string-literal-re code)))))

(defn env-dump?
  "True when `event` prints the whole environment."
  [event]
  (let [{:keys [argvs code shell]} (event-sources event)]
    (boolean
     (or (some #(or (dump-argv? %) (reads-environ? %)) argvs)
         (some #(re-matches environ-re %) (match/read-targets (or shell "")))
         (some code-dumps-env? code)))))

(defn pred-env-dump
  "`:pred/env-dump`: see the namespace docstring. An exception is left to the
   engine, which fails the rule closed."
  [event _match-spec]
  (env-dump? event))

;;; --- registration -------------------------------------------------------------------

(defn register-preds!
  "Install this namespace's predicates, and credential-text's, in the guard
   registry. Idempotent."
  []
  (match/register-pred! :pred/pass-store-access #'pred-pass-store-access)
  (match/register-pred! :pred/pass-value-print #'pred-pass-value-print)
  (match/register-pred! :pred/env-dump #'pred-env-dump)
  (credential-text/register-preds!))

(register-preds!)
