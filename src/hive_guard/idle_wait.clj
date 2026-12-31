;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.idle-wait
  "What a PURE WAIT is, as a tool call. Pure: no effects, no host.

   A pure wait is a call whose only effect is to let time pass:

     shell   (native `Bash`, `mcp__hive__bash`, any `mcp__<server>__bash`)
             a command whose every segment is `sleep N`, bare or behind
             `timeout [flags] D`, `nohup`, `env`, inside `( )`, `{ }`, a
             `for` loop, a `while`/`until` loop with an inert condition or a
             `sh -c` / `bash -c` payload, with only inert company (`echo`,
             `printf`, `true`, `:`, `cd`, `wait`), sleeping at least
             `min-shell-sleep-s` per pass. Comments are ignored, and a
             redirection (`>/dev/null 2>&1`, `&> f`) does not split a segment.
             Foreground or `run_in_background` alike: the flag does not change
             what it does.
     collect `swarm`/`ling-wave` collect (also `agent collect`) whose
             `timeout_ms` is at least `long-collect-ms`; an absent timeout is
             the host default, `default-collect-ms`.
     monitor `Monitor` whose script, loop keywords removed, is only sleeps.

   Anything that runs a real program is NOT a wait: `sleep 5; clojure -M:test`
   is a test run with a pause, and a ling waiting on its own test JVM is work.
   So is anything that could run one where this reader cannot see it: a
   command substitution (`$(..)`, backticks, `<(..)`), or inert company that
   writes a file (`echo x > status.txt`). Every doubt reads as work, because a
   wrongly allowed sleep costs a minute and a wrongly refused build costs work.

   The shell reader is local, quote-aware and small. hive-knowledge's
   guard.match has a fuller one (`shell-pipelines`, `stage-parts`), but both
   are private to that namespace; reaching them would need a var resolution,
   which this namespace, being pure, does not do.

   The tool identity is the same one the guard engine uses
   (hive-knowledge.guard.match/normalize-tool-name): an `mcp__<server>__`
   prefix dropped and case folded, so native and hive tools are one tool."
  (:require [clojure.string :as str]
            [hive-guard.core.shell-space :as shell-space]))

(def long-collect-ms
  "A collect that blocks at least this long is parking, not polling."
  60000)

(def default-collect-ms
  "What a collect with no `timeout_ms` blocks for: hive-mcp's
   handle-swarm-collect default."
  300000)

(def min-shell-sleep-s
  "A shell command sleeping less than this per pass (the sum of its sleeps,
   one loop iteration) is a pause, not parking. The collect floor at shell
   scale."
  30)

(defn tool-id
  "Canonical tool identity: `mcp__<server>__` prefix dropped, case folded.
   nil for a blank name."
  [n]
  (when-let [s (some-> n name str/trim not-empty)]
    (let [bare (if-let [i (str/last-index-of s "__")] (subs s (+ i 2)) s)]
      (not-empty (str/lower-case (if (str/blank? bare) s bare))))))

(defn- input-str
  "First string value under any of `ks` in tool input `in`, keyword or string keyed."
  [in ks]
  (when (map? in)
    (some (fn [k] (let [v (or (get in k) (get in (name k)))]
                    (when (string? v) v)))
          ks)))

;;; --- shell: lexing ---------------------------------------------------------

(def ^:private substitution-re
  "Text that runs a program this reader cannot see: `$(`, a backtick, or a
   process substitution `<(` / `>(`. Matched anywhere, quotes included,
   which errs toward work."
  #"\$\(|`|[<>]\(")

(defn- strip-comments
  "`s` with every unquoted `#` that starts a word removed through end of line.
   A word starts after space, tab or newline only, as in sh: `\\v#x` is one
   word, not a comment."
  [^String s]
  (let [n (count s)]
    (loop [i 0 q nil out (StringBuilder.)]
      (if (>= i n)
        (str out)
        (let [c   (.charAt s i)
              prv (when (pos? i) (.charAt s (dec i)))]
          (cond
            q (recur (inc i) (if (= c q) nil q) (.append out c))
            (#{\' \"} c) (recur (inc i) c (.append out c))
            (and (= c \#)
                 (or (nil? prv) (shell-space/blank-char? prv)
                     (#{\; \& \| \( \)} prv)))
            (recur (or (str/index-of s "\n" i) n) nil out)
            :else (recur (inc i) nil (.append out c))))))))

(defn- segments
  "`s` split on its UNQUOTED control operators and grouping parens: `;`,
   `&&`, `||`, `|`, `&`, newline, `(`, `)`. An `&` touching a `>` or `<` is
   part of a redirection (`2>&1`, `&>f`), not a separator. Quotes are kept."
  [^String s]
  (let [n  (count s)
        at (fn [i] (when (< -1 i n) (.charAt s (int i))))]
    (loop [i 0 q nil cur "" acc []]
      (if (>= i n)
        (conj acc cur)
        (let [c (at i) nxt (at (inc i)) prv (at (dec i))]
          (cond
            q                             (recur (inc i) (if (= c q) nil q) (str cur c) acc)
            (#{\' \"} c)                  (recur (inc i) c (str cur c) acc)
            (and (= c \&) (or (#{\> \<} nxt) (#{\> \<} prv)))
            (recur (inc i) nil (str cur c) acc)
            (and (#{\& \|} c) (= nxt c))  (recur (+ i 2) nil "" (conj acc cur))
            (#{\& \| \; \newline \( \)} c) (recur (inc i) nil "" (conj acc cur))
            :else                         (recur (inc i) nil (str cur c) acc)))))))

(defn- tokens
  "One segment as its words, quotes removed and quoted text kept whole. Words
   break on space, tab and newline only, as sh breaks them; \\v, \\r, U+2003
   and the like are word characters."
  [^String seg]
  (let [n (count seg)]
    (loop [i 0 q nil cur nil acc []]
      (if (>= i n)
        (cond-> acc cur (conj cur))
        (let [c (.charAt seg i)]
          (cond
            q (if (= c q)
                (recur (inc i) nil (or cur "") acc)
                (recur (inc i) q (str cur c) acc))
            (#{\' \"} c)               (recur (inc i) c (or cur "") acc)
            (shell-space/blank-char? c) (recur (inc i) nil nil (cond-> acc cur (conj cur)))
            :else                      (recur (inc i) nil (str cur c) acc)))))))

(def ^:private redirect-re
  "A redirection token: optional descriptor, the operator, an attached target."
  #"^(?:\d*|&)(>>?|<<?<?|>&|<&|&>>?)(.*)$")

(defn- split-redirects
  "Words `ws` as {:argv words-without-redirections :writes-file? bool}.
   `:writes-file?` is true when an output redirection targets a file that is
   neither `/dev/null` nor a descriptor (`&1`)."
  [ws]
  (loop [[t & more] ws argv [] writes? false]
    (if (nil? t)
      {:argv argv :writes-file? writes?}
      (if-let [[_ op attached] (re-matches redirect-re t)]
        (let [target (if (str/blank? attached) (first more) attached)
              more   (if (str/blank? attached) (rest more) more)
              file?  (and (str/includes? op ">") (not= op ">&")
                          (some? target)
                          (not (str/starts-with? target "&"))
                          (not= target "/dev/null"))]
          (recur more argv (or writes? (boolean file?))))
        (recur more (conj argv t) writes?)))))

;;; --- shell: judging --------------------------------------------------------

(def ^:private inert-heads
  "Programs that do nothing a coordinator could call work. `true`, `false` and
   `:` are here so an inert loop condition (`while true`, `until false`) stays
   scaffolding."
  #{"echo" "printf" "true" "false" ":" "cd" "wait" "done" "fi"})

(def ^:private loop-words
  "Shell loop scaffolding a Monitor script wraps a sleep in, beyond
   `inert-heads`. `while`/`until`/`!`/`do`/`then` are NOT here: they are
   stripped as wrappers (`strip-wrappers`), so a loop's CONDITION is judged as
   the program it runs. `until curl -sf ...; do sleep 5; done` polls a server,
   which is work; only an inert condition (`true`, `:`, `false`) leaves a pure
   wait."
  #{"done" "fi"})

(def ^:private shell-heads #{"sh" "bash" "zsh" "dash" "ash" "ksh"})

(defn- strip-wrappers
  "Drop leading `timeout [flags] DURATION`, `nohup`, `env [k=v..]`,
   `VAR=value` assignments, the `while`/`until`/`if`/`elif` that open a loop or
   branch CONDITION, a negating `!`, the `do`/`then`/`else` that open its
   body, and the `{` / `}` of a group, so the real program heads the vector.
   A condition is therefore judged as the command it runs, never skipped as a
   keyword."
  [ws]
  (loop [ws ws]
    (let [h (first ws)]
      (cond
        (nil? h) ws
        (re-matches #"(?s)[A-Za-z_][A-Za-z0-9_]*=.*" h) (recur (subvec ws 1))
        (#{"nohup" "env" "exec" "command" "do" "then" "else"
           "while" "until" "if" "elif" "!" "{" "}"} h) (recur (subvec ws 1))
        (= "timeout" h)
        (let [rest-ws (loop [r (subvec ws 1)]
                        (cond
                          (empty? r) r
                          (#{"-s" "--signal" "-k" "--kill-after"} (first r))
                          (recur (subvec r (min 2 (count r))))
                          (str/starts-with? (first r) "-") (recur (subvec r 1))
                          :else (subvec r 1)))]
          (recur rest-ws))
        :else ws))))

(def ^:private unit-s {"" 1 "s" 1 "m" 60 "h" 3600 "d" 86400})

(defn- sleep-seconds
  "Seconds `sleep args` sleeps: the sum of its operands. Infinite for
   `infinity`; an operand this reader cannot evaluate (`$T`) counts 0, which
   errs toward not calling the command a wait."
  [args]
  (reduce + 0.0
          (map (fn [a]
                 (if (= a "infinity")
                   Double/POSITIVE_INFINITY
                   (if-let [[_ n u] (re-matches #"(\d+(?:\.\d+)?)([smhd]?)" a)]
                     (* (Double/parseDouble n) (unit-s u))
                     0.0)))
               args)))

(defn- shell-c-payload
  "The payload of `sh -c PAYLOAD` (any flag cluster holding `c`), or nil."
  [ws]
  (when (shell-heads (first ws))
    (loop [r (rest ws)]
      (when-let [t (first r)]
        (cond
          (re-matches #"-[a-zA-Z]*c[a-zA-Z]*" t) (second r)
          (str/starts-with? t "-")               (recur (rest r))
          :else                                  nil)))))

(declare command-judgement)

(defn- segment-judgement
  "One shell segment as {:kind :sleep|:inert|:work, :seconds s, :endless? b}.
   A `while`/`until` whose condition is inert loops forever: `:endless?`."
  [extra-inert seg]
  (let [{:keys [argv writes-file?]} (split-redirects (tokens seg))
        argv      (vec argv)
        loop-head (#{"while" "until"} (first argv))
        ws        (strip-wrappers argv)
        h         (first ws)
        payload   (shell-c-payload ws)]
    (cond
      (empty? ws)                           {:kind :inert}
      (= "for" h)                           {:kind :inert}
      (and (= "sleep" h) (>= (count ws) 2)) {:kind :sleep :seconds (sleep-seconds (rest ws))}
      payload                               (command-judgement extra-inert payload)
      (and (contains? (into inert-heads extra-inert) h) (not writes-file?))
      (cond-> {:kind :inert} loop-head (assoc :endless? true))
      :else                                 {:kind :work})))

(defn- command-judgement
  "Shell `command` as {:kind :sleep|:inert|:work, :seconds total, :endless? b}:
   :work when any segment works or a substitution hides a program, else :sleep
   when any segment sleeps."
  [extra-inert command]
  (if (or (str/blank? command) (re-find substitution-re command))
    {:kind :work}
    (let [js (map #(segment-judgement extra-inert %)
                  (segments (strip-comments command)))]
      (cond
        (some #(= :work (:kind %)) js)  {:kind :work}
        (some #(= :sleep (:kind %)) js) {:kind     :sleep
                                         :seconds  (reduce + 0.0 (keep :seconds js))
                                         :endless? (boolean (some :endless? js))}
        :else                           {:kind :inert}))))

(defn- sleeps-only?
  [command extra-inert floor-s]
  (let [{:keys [kind seconds endless?]} (command-judgement extra-inert command)]
    (and (= :sleep kind)
         (or endless? (>= seconds floor-s)))))

(defn sleep-only?
  "True when shell `command` sleeps, at least `min-shell-sleep-s` per pass
   (an endless inert loop always qualifies), and does nothing else. Pure."
  ([command] (sleep-only? command #{}))
  ([command extra-inert]
   (boolean (sleeps-only? command extra-inert min-shell-sleep-s))))

(defn monitor-sleep-only?
  "True when a Monitor `script` is only sleeps inside loop scaffolding. Pure.
   No duration floor: a Monitor that only sleeps never does anything else."
  [script]
  (boolean
   (when-not (str/blank? script)
     (let [cleaned (str/replace script #"[\[\]]" " ")]
       (sleeps-only? cleaned loop-words 0)))))

;;; --- collect ---------------------------------------------------------------

(defn- ->long [v]
  (cond
    (number? v) (long v)
    (string? v) (try (Long/parseLong (str/trim v)) (catch Exception _ nil))
    :else nil))

(defn long-collect?
  "True when `in` asks a swarm/wave collect to block >= `long-collect-ms`.
   An absent timeout blocks the host default, `default-collect-ms`."
  [in]
  (let [cmd (some-> (input-str in [:command]) str/lower-case str/trim)
        raw (when (map? in)
              (some #(get in %) [:timeout_ms "timeout_ms" :timeout-ms "timeout-ms"]))
        t   (if (nil? raw) default-collect-ms (->long raw))]
    (boolean (and cmd
                  (re-matches #"(agent\s+)?collect" cmd)
                  t
                  (>= t long-collect-ms)))))

;;; --- the classifier ----------------------------------------------------------

(defn wait-kind
  "The kind of pure wait tool call `tool-name` + `input` is, or nil when it is
   not one: :shell-sleep, :long-collect or :monitor-sleep. Pure."
  [tool-name input]
  (case (tool-id tool-name)
    "bash"                (when (sleep-only? (input-str input [:command :cmd])) :shell-sleep)
    ("swarm" "ling-wave") (when (long-collect? input) :long-collect)
    "monitor"             (when (monitor-sleep-only? (input-str input [:command :script :cmd]))
                            :monitor-sleep)
    nil))

(defn event-wait-kind
  "`wait-kind` of a GuardEvent's tool call; nil for any non-tool event."
  [event]
  (when (#{:pre-tool} (:guard/phase event))
    (wait-kind (:tool/name event) (:tool/input event))))
