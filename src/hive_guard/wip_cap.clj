;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.wip-cap
  "`:guard/wip-worktree-cap`: a WARNING when a worktree is created in a
   repository whose linked worktree count is at or above the operator's cap
   ([:wip :max-worktrees-per-repo] in the host config). Never a refusal; an
   unset cap warns about nothing.

   Strata:
     PURE    `creation-dirs` (where the event creates a worktree: a shell
             `git worktree add`, following `cd` and `git -C`; EnterWorktree
             creating one; `git ship worktree enter|add`), `linked-count`,
             `at-cap`, `pred-worktree-cap-reached` (reads only the fact the
             enricher attached) and `detail`.
     PORTS   `:cap` (fn [] n|nil) and `:worktrees` (fn [dir] ->
             {:repo main-checkout :count linked} | nil). `ports*` holds the
             live ones; tests pass their own to `enrich`.
     EFFECT  `enricher`: asks the ports, and only for an event that creates a
             worktree while a cap is set, so every other call costs nothing.
             The host config is soft-resolved (an already-loaded var or nil),
             never required.

   The rule is registered through the guard's own seams (`register-pred!`,
   the host's `register-enricher!`); no other addon's core is edited."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [hive-guard.core.match :as gm]))

(def rule-id :guard/wip-worktree-cap)
(def pred-key :pred/wip-worktree-cap-reached)
(def enricher-key :hive-guard/wip-worktree-cap)
(def fact-key :wip/worktree-cap)
(def config-path [:wip :max-worktrees-per-repo])

;;; --- PURE ---------------------------------------------------------------------

(defn cap-of
  "`v` when it is a positive integer, else nil (unset)."
  [v]
  (when (and (integer? v) (pos? v)) v))

(defn- expand-home [d]
  (let [home (System/getProperty "user.home")]
    (cond (= "~" d) home
          (str/starts-with? d "~/") (str home (subs d 1))
          :else d)))

(defn- resolve-dir
  "`d` (home-expanded) against `base`; blank `d` is `base`, a relative `d`
   without a base is nil."
  [base d]
  (let [d (some-> d expand-home)]
    (cond (str/blank? d) base
          (.isAbsolute (io/file d)) d
          (str/blank? base) nil
          :else (str (io/file base d)))))

(def ^:private git-options-with-value
  #{"-c" "--git-dir" "--work-tree" "--namespace" "--exec-path"})

(defn- git-invocation
  "{:subcommand :args :dirs :git-dir} for a token vector headed by git: every
   `-C dir` kept in order, and the last `--git-dir`, in either spelling."
  [toks]
  (loop [[t & more] (rest toks) dirs [] git-dir nil]
    (cond (nil? t) {:subcommand nil :args [] :dirs dirs :git-dir git-dir}
          (= "-C" t) (recur (rest more) (conj dirs (first more)) git-dir)
          (= "--git-dir" t) (recur (rest more) dirs (first more))
          (str/starts-with? t "--git-dir=") (recur more dirs (subs t (count "--git-dir=")))
          (git-options-with-value t) (recur (rest more) dirs git-dir)
          (str/starts-with? t "-") (recur more dirs git-dir)
          :else {:subcommand t :args (vec more) :dirs dirs :git-dir git-dir})))

(defn- head [toks]
  (let [h (or (first toks) "")]
    (last (str/split h #"/"))))

(def ^:private wrapper-options-with-value
  "Command wrappers that run the rest of their words as a command, each with
   the options of theirs that take a separate value."
  {"sudo"    #{"-u" "-g" "-U" "-C" "-D" "-p" "-r" "-t" "-T" "-h"}
   "env"     #{"-u" "-C" "-S"}
   "timeout" #{"-s" "-k"}
   "nice"    #{"-n"}
   "nohup"   #{}
   "command" #{}
   "exec"    #{}
   "time"    #{}})

(defn- assignment? [t]
  (boolean (re-matches #"[A-Za-z_][A-Za-z0-9_]*=.*" t)))

(defn- skip-options
  "`toks` past its leading options, `with-value` naming those that take the
   next word as their value."
  [toks with-value]
  (loop [r (vec toks)]
    (let [o (first r)]
      (cond (nil? o) r
            (with-value o) (recur (vec (drop 2 r)))
            (str/starts-with? o "-") (recur (subvec r 1))
            :else r))))

(defn- strip-wrappers
  "`toks` without the leading words that only wrap the command: `NAME=v`
   assignments and the wrappers above with their options (and the duration
   `timeout` takes)."
  [toks]
  (loop [v (vec toks)]
    (let [t (first v)
          w (some-> t (str/split #"/") last)]
      (cond (nil? t) v
            (assignment? t) (recur (subvec v 1))
            (contains? wrapper-options-with-value w)
            (let [after (skip-options (subvec v 1) (wrapper-options-with-value w))]
              (recur (if (= "timeout" w) (subvec after (min 1 (count after))) after)))
            :else v))))

(defn- strip-parens
  "`toks` with `opens` parentheses cut from the first word and `closes` from
   the last, and the words left empty dropped."
  [toks opens closes]
  (let [last-i (dec (count toks))]
    (into []
          (comp (map-indexed (fn [i t]
                               (cond-> t
                                 (zero? i) (subs opens)
                                 (= i last-i) (#(subs % 0 (- (count %) closes))))))
                (remove str/blank?))
          toks)))

(defn- strip-group
  "`toks` without the braces of a `{ ...; }` group."
  [toks]
  (cond-> toks
    (= "{" (first toks)) (subvec 1)
    (= "}" (peek toks)) pop))

(defn- unwrap-segment
  "{:toks :opens :closes}: a segment's tokens without the parentheses of a
   subshell and the braces of a group, with how many subshells its first word
   opens and its last word closes. `$(` opens no subshell here."
  [toks]
  (let [v      (vec toks)
        lead   (or (first v) "")
        opens  (if (str/starts-with? lead "$(") 0 (count (re-find #"^\(+" lead)))
        closes (count (re-find #"\)+$" (or (peek v) "")))]
    {:toks (strip-group (strip-parens v opens closes)) :opens opens :closes closes}))

(defn- worktree-add?
  "`args` (the words after `worktree`) add a worktree: the subcommand is
   `add`, no help is asked for, and a path is named."
  [args]
  (let [[sub & more] (drop-while #(str/starts-with? % "-") args)]
    (and (= "add" sub)
         (not-any? #{"-h" "--help"} more)
         (loop [[t & r] more]
           (cond (nil? t) false
                 (#{"-b" "-B" "--reason"} t) (recur (rest r))
                 (str/starts-with? t "-") (recur r)
                 :else true)))))

(defn- git-dir-repo
  "The repository a `--git-dir` names, resolved from `dir` (its parent when it
   is a `.git` directory); `dir` when there is none."
  [dir git-dir]
  (if-let [g (when git-dir (resolve-dir dir git-dir))]
    (let [f (io/file g)]
      (if (= ".git" (.getName f)) (or (.getParent f) g) g))
    dir))

(defn- segment-effect
  "`acc` after one unwrapped command: a `cd` moves its directory, a `git
   worktree add <path>` records where it runs."
  [{:keys [dir] :as acc} toks]
  (case (head toks)
    "cd" (assoc acc :dir (resolve-dir dir (second toks)))
    "git" (let [{:keys [subcommand args dirs git-dir]} (git-invocation toks)]
            (if (and (= "worktree" subcommand) (worktree-add? args))
              (update acc :hits conj (git-dir-repo (reduce resolve-dir dir dirs) git-dir))
              acc))
    acc))

(defn- leave-subshells
  "`acc` after `closes` subshells end: the directory each was entered from is
   restored. A close with no open subshell is ignored."
  [{:keys [stack] :as acc} closes]
  (let [depth (- (count stack) (min closes (count stack)))]
    (if (< depth (count stack))
      (assoc acc :dir (nth stack depth) :stack (subvec stack 0 depth))
      acc)))

(defn- segment-step
  "One shell segment over {:dir :stack :hits}."
  [acc seg]
  (let [{:keys [toks opens closes]} (unwrap-segment seg)
        entered (update acc :stack into (repeat opens (:dir acc)))]
    (leave-subshells (segment-effect entered (strip-wrappers toks)) closes)))

(defn shell-creation-dirs
  "The directories in which `command` runs `git worktree add <path>`, from
   `cwd`: following `cd` segments (scoped to their `( subshell )`), each
   `git -C dir` and a `--git-dir`, past `sudo`, `env`, `timeout`, `NAME=v`
   and the like. Help and a path-less add create nothing. Pure."
  [command cwd]
  (:hits (reduce segment-step {:dir cwd :stack [] :hits []} (gm/tokenize (or command "")))))

(defn- input-string [event k]
  (let [in (:tool/input event)
        v  (when (map? in) (or (get in k) (get in (name k))))]
    (when (and (string? v) (not (str/blank? v))) v)))

(defn- under-repo
  "`dir`, or the event's `repo` under it, as a one-element vector."
  [event dir]
  [(if-let [repo (input-string event :repo)] (resolve-dir dir repo) dir)])

(defn- tool-creation-dirs
  "Where a worktree tool call creates one: EnterWorktree (no `path`, or a
   `name`), `git ship worktree enter|add` (its `directory`) or `carto
   worktree-enter` (its `workspace` or `directory`), each then under `repo`.
   nil for any other call."
  [event tool cmd cwd]
  (let [verb? (fn [re] (boolean (some->> cmd (re-matches re))))]
    (cond
      (= "enterworktree" tool)
      (if (or (nil? (input-string event :path)) (input-string event :name)) [cwd] [])

      (and (= "git" tool) (verb? #"(?s)\s*ship\s+worktree\s+(?:enter|add)\b.*"))
      (under-repo event (resolve-dir cwd (input-string event :directory)))

      (and (= "carto" tool) (verb? #"(?s)\s*worktree-enter\s*"))
      (under-repo event (resolve-dir cwd (or (input-string event :workspace)
                                             (input-string event :directory)))))))

(defn creation-dirs
  "Every directory `event` creates a worktree in (nil entries dropped): a
   worktree tool call (`tool-creation-dirs`) or a shell `git worktree add`.
   [] for any other call. Pure."
  [event]
  (let [cwd  (some-> (gm/event-cwd event) expand-home)
        tool (gm/normalize-tool-name (:tool/name event))
        cmd  (gm/command-of event)]
    (vec (remove nil? (or (tool-creation-dirs event tool cmd cwd)
                          (when (string? cmd) (shell-creation-dirs cmd cwd)))))))

(defn linked-count
  "Linked worktrees in `git worktree list --porcelain` output: every
   registration after the first (the main checkout)."
  [porcelain]
  (max 0 (dec (count (filter #(str/starts-with? % "worktree ") (str/split-lines (or porcelain "")))))))

(defn main-checkout-of
  "The main checkout path the porcelain output names first, or nil."
  [porcelain]
  (some #(when (str/starts-with? % "worktree ") (subs % (count "worktree ")))
        (str/split-lines (or porcelain ""))))

(defn at-cap
  "The first of `counts` ([{:repo :count}]) whose count is at or above `cap`,
   as {:repo :count :cap}; nil when `cap` is unset or none reaches it."
  [counts cap]
  (when-let [cap (cap-of cap)]
    (some #(when (and (number? (:count %)) (>= (:count %) cap)) (assoc % :cap cap)) counts)))

(defn pred-worktree-cap-reached
  "`:match/pred`: the event creates a worktree and the enricher found its
   repository at or above the cap. Pure: reads only the event."
  [event _spec]
  (let [{:keys [count cap]} (get event fact-key)]
    (boolean (and (seq (creation-dirs event))
                  (cap-of cap) (number? count) (>= count cap)))))

(defn detail
  "The specifics the warning names."
  [{:keys [repo count cap]}]
  (str "Repository " repo " already has " count " linked worktree(s); the operator's cap "
       "[:wip :max-worktrees-per-repo] is " cap ". List them with `git -C " repo
       " worktree list` (or `git ship worktree list all=true directory=" repo "`) and "
       "land or leave one before opening another."))

;;; --- PORTS --------------------------------------------------------------------

(defn- soft-resolve [sym]
  (try (when (find-ns (symbol (namespace sym))) (resolve sym))
       (catch Throwable _ nil)))

(defn host-cap
  "The cap from the host config, soft-resolved; nil when unset or absent."
  []
  (try (when-let [get-in-config (soft-resolve 'hive-mcp.config.core/get-in-config)]
         (cap-of (get-in-config config-path)))
       (catch Throwable _ nil)))

(defn git-worktrees
  "{:repo :count} for the repository `dir` is in, from `git worktree list
   --porcelain`, bounded to 2 s, inside the guard's decide deadline; nil
   when git cannot answer."
  [dir]
  (try
    (when (and dir (.isDirectory (io/file dir)))
      (let [p (-> (ProcessBuilder. ^java.util.List ["git" "-C" dir "worktree" "list" "--porcelain"])
                  (.redirectErrorStream false)
                  .start)
            out (future (slurp (.getInputStream p)))]
        (if (and (.waitFor p 1500 java.util.concurrent.TimeUnit/MILLISECONDS) (zero? (.exitValue p)))
          (let [s (deref out 500 "")]
            {:repo (or (main-checkout-of s) dir) :count (linked-count s)})
          (do (.destroyForcibly p) nil))))
    (catch Throwable _ nil)))

(defn default-ports [] {:cap host-cap :worktrees git-worktrees})

(defonce ^:private ports* (atom nil))

(defn ports [] (or @ports* (default-ports)))

(defn set-ports!
  "Replace the live ports (merged over the defaults); nil restores them."
  [p]
  (reset! ports* (when p (merge (default-ports) p))))

;;; --- EFFECT -------------------------------------------------------------------

(defn enrich
  "`event` with `fact-key` and its detail attached when it creates a worktree
   in a repository at or above the cap; every other event untouched. Total."
  ([event] (enrich event (ports)))
  ([event {:keys [cap worktrees]}]
   (try
     (let [dirs (creation-dirs event)
           c    (when (seq dirs) (cap-of (cap)))]
       (if-let [hit (when c (at-cap (keep worktrees (distinct dirs)) c))]
         (-> event
             (assoc fact-key hit)
             (assoc-in [:guard/details rule-id] (detail hit)))
         event))
     (catch Throwable _ event))))

(defn enricher [event] (enrich event))

;;; --- the rule, as data ----------------------------------------------------------

(def reason
  "Work-in-progress cap: this call creates a worktree in a repository that already holds as many linked worktrees as the operator allows. Review is the bottleneck, so a wave opens no more work than its reviewers close. This is a warning, not a refusal.")

;;; --- wiring ---------------------------------------------------------------------

(defn install!
  "Register the predicate with the engine and the enricher with the host
   guard addon, through `resolve-fn` (default `requiring-resolve`). Returns
   {:pred? :enricher?}. Total."
  ([] (install! requiring-resolve))
  ([resolve-fn]
   (let [call (fn [sym & args]
                (try (when-let [f (resolve-fn sym)] (apply f args) true)
                     (catch Throwable _ false)))]
     {:pred?     (boolean (call 'hive-guard.core.match/register-pred! pred-key #'pred-worktree-cap-reached))
      :enricher? (boolean (call 'hive-knowledge.guard.addon/register-enricher! enricher-key #'enricher))})))

(defn uninstall!
  "Remove the enricher `install!` registered; the predicate stays, so a rule
   naming it stays evaluable. Total."
  ([] (uninstall! requiring-resolve))
  ([resolve-fn]
   (try (when-let [f (resolve-fn 'hive-knowledge.guard.addon/unregister-enricher!)] (f enricher-key))
        (catch Throwable _ nil))
   nil))
