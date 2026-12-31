;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.ling-hygiene
  "Tool hygiene for hive-agent lings: predicates for calls a ling makes
   through a shell or a raw file tool when a hive tool covers them.

     :pred/ling-shell-file-read     a shell call that only reads, searches or
                                    lists files (cat, head, tail, sed, nl,
                                    less, more, grep/rg/ag over paths, find,
                                    ls of a path), with or without a leading cd
     :pred/ling-raw-clojure-edit    edit / file_write / write_file / fs write
                                    over an EXISTING Clojure source that carto
                                    can parse, while carto is loaded
     :pred/ling-shell-leading-cd    a shell call that starts with `cd <dir>`
     :pred/ling-shell-git-covered   `git <verb>` where the git tool has the verb

   SCOPE. Each predicate holds only for an event whose `:agent/kind` is
   :ling, the key hive-knowledge's scope enricher resolves from a
   transport-stamped identity. The rules also carry `:rule/agent-kinds`,
   but that key is honoured only by hive-spi releases that know it; checking
   the kind here keeps a coordinator's or an operator's own session out of
   these rules whatever SPI the host runs. An event with no kind is never
   judged (fail closed toward allow): these are hygiene rules, not safety
   rules.

   All four are pure over the event plus two ports (`*path-exists?*`,
   `*carto-loaded?*`, `*parses?*`), and total: anything they cannot read
   answers false."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.carto-create :as carto-create]
            [hive-guard.core.match :as gm]
            [hive-guard.shell :as shell]))

;;; ---------------------------------------------------------------------------
;;; Who: lings only
;;; ---------------------------------------------------------------------------

(defn ling?
  "True when `event` was resolved to a hive-agent ling."
  [event]
  (= :ling (:agent/kind event)))

;;; ---------------------------------------------------------------------------
;;; Shell reading
;;; ---------------------------------------------------------------------------

(def reader-heads
  "Command heads that only print or list files they are given."
  #{"cat" "head" "tail" "sed" "nl" "less" "more" "bat" "batcat"})

(def search-heads
  "Command heads that search files; their first operand is the pattern."
  #{"grep" "egrep" "fgrep" "rg" "ag" "ack"})

(def listing-heads
  "Command heads that list a directory tree."
  #{"find" "ls" "tree" "fd" "fdfind"})

(def exempt-path-re
  "Paths no hive tool reads: kernel and device files."
  #"^/(proc|sys|dev)(/.*)?$")

(defn- basename [s] (last (str/split s #"/")))

(defn- redirect? [t] (boolean (re-matches #"\d*[<>].*|&>.*" t)))

(defn- operands
  "Non-flag words of a stage, redirections dropped."
  [toks]
  (->> toks (remove redirect?) (remove #(str/starts-with? % "-"))))

(defn- search-paths
  "Paths a search stage with `head` and `args` reads: the operands after the
   pattern (a `-e`/`-f` pattern is a flag value and is skipped the same way,
   since the reader keeps it as the first non-flag word). With no path, rg,
   ag, ack and a recursive grep search the working directory; a plain grep
   reads its pipe, which is not a file read."
  [head args]
  (let [ps (rest (operands args))]
    (cond
      (seq ps)                                           ps
      (#{"rg" "ag" "ack"} head)                          ["."]
      (some #(re-matches #"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive" %) args) ["."]
      :else                                              nil)))

(defn- find-paths [args]
  (let [ps (take-while #(not (str/starts-with? % "-")) args)]
    (if (seq ps) ps ["."])))

(defn- sed-reads [_head args]
  (when-not (some #(str/starts-with? % "-i") args)
    (seq (rest (operands args)))))

(defn- reader-reads [_head args] (seq (operands args)))

(defn- find-reads [_head args]
  (when-not (some #{"-delete" "-exec" "-execdir" "-ok"} args)
    (find-paths args)))

(defn- listing-reads [_head args] (or (seq (operands args)) ["."]))

(defn- fd-reads [_head args] (or (seq (rest (operands args))) ["."]))

(def ^:private stage-readers
  "head -> (fn [head args] -> paths | nil)."
  (merge (zipmap reader-heads (repeat reader-reads))
         (zipmap search-heads (repeat (fn [head args] (seq (search-paths head args)))))
         {"sed" sed-reads "find" find-reads
          "ls" listing-reads "tree" listing-reads
          "fd" fd-reads "fdfind" fd-reads}))

(defn stage-reads
  "The paths a single stage reads, when the stage is a pure file read,
   search or listing; nil when it is anything else (a write, another
   command, a reader fed only by its pipe)."
  [stage]
  (let [toks (first (gm/tokenize stage))
        head (some-> (first toks) basename)
        args (rest toks)
        f    (get stage-readers head)]
    (when (and f (not-any? #(re-matches #"\d*>{1,2}(?!&).*" %) args))
      (f head args))))

(defn- cd-stage? [stage]
  (= "cd" (some-> (first (first (gm/tokenize stage))) basename)))

(defn file-read-paths
  "The paths shell `command` reads when EVERY pipeline in it is a pure file
   read (its first stage reads files; later stages only filter that output),
   after any `cd`; nil otherwise. `cmd 2>&1 | tail -25` is not a file read:
   its first stage is a command, and tail only filters its output."
  [command]
  (let [pipes (remove #(every? cd-stage? (:stages %))
                      (shell/split-pipelines (or command "")))
        reads (map #(stage-reads (first (:stages %))) pipes)]
    (when (and (seq pipes) (every? seq reads))
      (vec (apply concat reads)))))

(defn pred-shell-file-read
  "`:pred/ling-shell-file-read`: a ling's shell call that only reads,
   searches or lists files, none of them under /proc, /sys or /dev."
  [event _spec]
  (boolean
   (and (ling? event)
        (when-let [ps (file-read-paths (shell/command (:tool/input event)))]
          (not-any? #(re-matches exempt-path-re %) ps)))))

;;; ---------------------------------------------------------------------------
;;; Leading cd, git verbs
;;; ---------------------------------------------------------------------------

(defn leading-cd?
  "True when shell `command` starts with `cd <dir>` followed by more work."
  [command]
  (let [segs (gm/tokenize (or command ""))]
    (boolean (and (= "cd" (first (first segs)))
                  (second (first segs))
                  (next segs)))))

(defn pred-shell-leading-cd
  "`:pred/ling-shell-leading-cd`."
  [event _spec]
  (and (ling? event) (leading-cd? (shell/command (:tool/input event)))))

(def git-tool-verbs
  "git subcommands the git tool (or carto worktree-*) covers, -> the call to
   use instead."
  {"status"   "git command=status directory=<repo>"
   "diff"     "git command=diff directory=<repo> target=unstaged|staged|all"
   "log"      "git command=log directory=<repo> count=N"
   "add"      "git command=stage directory=<repo> files=[...]"
   "commit"   "git command=commit directory=<repo> files=[...] message=..."
   "push"     "git command=push directory=<repo>"
   "branch"   "git command=branches directory=<repo>"
   "worktree" "carto command=worktree-enter repo=<repo> branch=<b> base=staging"})

(def ^:private git-opts-with-value #{"-C" "-c" "--git-dir" "--work-tree"})

(defn git-verbs
  "The git subcommands `command` runs, in order."
  [command]
  (vec
   (for [toks (gm/tokenize (or command ""))
         :when (= "git" (some-> (first toks) basename))]
     (loop [[t & more] (rest toks)]
       (cond (nil? t)                   nil
             (git-opts-with-value t)    (recur (rest more))
             (str/starts-with? t "-")   (recur more)
             :else                      t)))))

(defn covered-git-verbs
  "The git subcommands in `command` that the git tool covers."
  [command]
  (filterv git-tool-verbs (git-verbs command)))

(defn pred-shell-git-covered
  "`:pred/ling-shell-git-covered`."
  [event _spec]
  (boolean (and (ling? event) (seq (covered-git-verbs (shell/command (:tool/input event)))))))

;;; ---------------------------------------------------------------------------
;;; Raw edit of Clojure source
;;; ---------------------------------------------------------------------------

(def clojure-source-re
  "Clojure-family sources carto edits form by form. EDN is left out: carto
   indexes EDN keys but edits them through `carto edn-edit`, a different
   verb, and a deps.edn edit by text is not an index hazard."
  #".*\.(clj|cljs|cljc|bb)$")

(def fs-write-commands #{"write" "edit" "append" "replace" "patch"})

(def ^:dynamic *path-exists?*
  "Port: (path) -> boolean."
  #(.isFile (io/file ^String %)))

(def ^:dynamic *carto-loaded?*
  "Port: () -> boolean. Shares carto-create's notion of a loaded carto."
  #(carto-create/loaded-var? carto-create/carto-create-handler))

(defn parses?
  "True when every form of the file at `path` reads. A file the reader
   rejects is one carto cannot address, so a raw edit stays the way to
   repair it."
  [path]
  (try
    (with-open [r (java.io.PushbackReader. (io/reader path))]
      (binding [*read-eval* false]
        (loop []
          (let [f (read {:eof ::eof :read-cond :allow :features #{:clj :cljs}} r)]
            (if (= ::eof f) true (recur))))))
    (catch Exception _ false)))

(def ^:dynamic *parses?* "Port: (path) -> boolean." parses?)

(defn- edit-target
  "The path a file-write tool call targets, or nil when the call is not a
   write (an fs read, say)."
  [{tool :tool/name input :tool/input}]
  (let [t (some-> tool str/lower-case)]
    (when (or (not= "fs" t)
              (fs-write-commands (some-> (or (:command input) (get input "command")) str)))
      (carto-create/target-path input))))

(defn- fact
  "The boolean fact `k` the event carries, else `(port)`. Projections and
   enrichers set top-level event keys; a model only writes `:tool/input`, so
   it cannot supply these. Rule examples state them, which keeps an example's
   verdict independent of the machine that audits it."
  [event k port]
  (if (contains? event k) (boolean (get event k)) (boolean (port))))

(defn pred-raw-clojure-edit
  "`:pred/ling-raw-clojure-edit`: a ling edits or overwrites an existing,
   parseable Clojure source with a raw file tool while carto is loaded.
   Facts: `:carto/loaded?`, `:file/exists?`, `:file/parses?` on the event,
   else the `*carto-loaded?*`, `*path-exists?*`, `*parses?*` ports."
  [event _spec]
  (boolean
   (and (ling? event)
        (when-let [p (edit-target event)]
          (and (re-matches clojure-source-re p)
               (fact event :carto/loaded? *carto-loaded?*)
               (fact event :file/exists? #(*path-exists?* p))
               (fact event :file/parses? #(*parses?* p)))))))

;;; ---------------------------------------------------------------------------

(def predicates
  "pred-key -> pred fn, merged into `hive-guard.preds/predicates`."
  {:pred/ling-shell-file-read   #'pred-shell-file-read
   :pred/ling-raw-clojure-edit  #'pred-raw-clojure-edit
   :pred/ling-shell-leading-cd  #'pred-shell-leading-cd
   :pred/ling-shell-git-covered #'pred-shell-git-covered})
