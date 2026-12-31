;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(set! *warn-on-reflection* true)

(ns hive-guard.shell
  "What a shell command DOES, read off its text: which parts run in the
   background, and which parts are bounded by a `timeout` wrap.

   The guard rules over shell execution are about an EFFECT (a child that can
   outlive the session, a call that holds the session for minutes), and the
   effect is the same whichever tool carries the command: Claude Code's `Bash`,
   `mcp__hive__bash`, `mcp__emacs__bash`. So nothing here names a tool. A tool
   input is read by its keys (`:command`, `:run_in_background`, `:timeout`,
   `:timeout_ms`), and every tool that carries those keys is judged alike.

   Pure, total, never throws. Not a shell parser: it splits on the control
   operators, respects quotes and parentheses, and reads the head of each stage.
   It is built to catch the ACCIDENT (`sleep 600` backgrounded bare), not a
   command written to evade it."
  (:require [clojure.string]
            [hive-guard.core.match :as match]
            [hive-guard.core.shell-space :as shell-space]))

;;; ===========================================================================
;;; Splitting: command -> pipelines -> stages
;;; ---------------------------------------------------------------------------

(defn- split-step
  "One character of `split-pipelines`' scan. State:
     :q      the open quote char, or nil
     :depth  unquoted paren depth; nothing splits inside a paren
     :cur    the stage being read
     :stages the stages of the pipeline being read
     :out    finished pipelines, each {:stages [string] :background? bool}"
  [{:keys [q depth cur stages] :as st} [c nxt prv]]
  (let [end-pipeline (fn [st bg?]
                       (-> st
                           (update :out conj {:stages (conj stages cur) :background? bg?})
                           (assoc :cur "" :stages [])))]
    (cond
      q
      (cond-> (update st :cur str c) (= c q) (assoc :q nil))

      (#{\' \"} c)  (-> st (update :cur str c) (assoc :q c))
      (= c \()      (-> st (update :cur str c) (update :depth inc))
      (= c \))      (-> st (update :cur str c) (update :depth #(max 0 (dec %))))
      (pos? depth)  (update st :cur str c)

      ;; `&&` / `||`: the first char ends the pipeline, the second is skipped
      (and (= c \&) (= nxt \&)) (assoc (end-pipeline st false) :skip 1)
      (and (= c \|) (= nxt \|)) (assoc (end-pipeline st false) :skip 1)
      (and (= c \|) (= nxt \&)) (-> st (update :stages conj cur) (assoc :cur "" :skip 1))
      (= c \|)                  (-> st (update :stages conj cur) (assoc :cur ""))

      ;; an `&` touching a redirection (`2>&1`, `&>f`, `>&2`) is not a separator
      (and (= c \&) (or (#{\> \<} prv) (= nxt \>))) (update st :cur str c)
      (= c \&)                  (end-pipeline st true)
      (#{\; \newline} c)        (end-pipeline st false)
      :else                     (update st :cur str c))))

(defn- close-quote
  "The quote still open after collecting `c`."
  [^Character q ^Character c]
  (when-not (= (char c) (char q)) q))

(defn- group-depth
  "Unquoted parenthesis depth after collecting `c`."
  ^long [^long depth ^Character c]
  (case (char c)
    \( (inc depth)
    \) (max 0 (dec depth))
    depth))

(defn- collect-stage
  "Take the accumulated stage text and reset its buffer."
  [^StringBuilder sb]
  (let [text (.toString sb)]
    (.setLength sb 0)
    text))

(defn- end-pipeline
  "Finish one pipeline with its collected stages and background status."
  [out stages ^StringBuilder sb background?]
  (conj out {:stages (conj stages (collect-stage sb))
             :background? background?}))

(defn- split-pipelines*
  "Scan `s` once into raw pipelines, keeping mutable stage collection in the
   loop so each control operator is handled without intermediate sequences."
  [^String s]
  (let [n (.length s)
        sb (StringBuilder.)]
    (loop [i 0 q nil depth 0 stages [] out []]
      (if (>= i n)
        (end-pipeline out stages sb false)
        (let [c (.charAt s i)
              nxt (when (< (inc i) n) (.charAt s (inc i)))
              prv (when (pos? i) (.charAt s (dec i)))]
          (cond
            q
            (do (.append sb c)
                (recur (inc i) (close-quote q c) depth stages out))

            (or (= c \') (= c \"))
            (do (.append sb c) (recur (inc i) c depth stages out))

            (or (= c \() (= c \)) (pos? depth))
            (do (.append sb c)
                (recur (inc i) nil (group-depth depth c) stages out))

            (and (= c \&) (= nxt \&))
            (recur (+ i 2) nil depth [] (end-pipeline out stages sb false))

            (and (= c \|) (= nxt \|))
            (recur (+ i 2) nil depth [] (end-pipeline out stages sb false))

            (and (= c \|) (= nxt \&))
            (recur (+ i 2) nil depth (conj stages (collect-stage sb)) out)

            (= c \|)
            (recur (inc i) nil depth (conj stages (collect-stage sb)) out)

            (and (= c \&) (or (= prv \>) (= prv \<) (= nxt \>)))
            (do (.append sb c) (recur (inc i) nil depth stages out))

            (= c \&)
            (recur (inc i) nil depth [] (end-pipeline out stages sb true))

            (or (= c \;) (= c \newline))
            (recur (inc i) nil depth [] (end-pipeline out stages sb false))

            :else
            (do (.append sb c) (recur (inc i) nil depth stages out))))))))

(def ^:private heredoc-opener
  #"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z0-9_.@%+-]+))")

(defn- unquoted-at?
  "True when index `i` of `line` lies outside single and double quotes."
  [^String line i]
  (loop [j 0 q nil]
    (if (>= j i)
      (nil? q)
      (let [c (.charAt line j)]
        (cond
          q                (recur (inc j) (when-not (= c (char q)) q))
          (#{\' \"} c)     (recur (inc j) c)
          :else            (recur (inc j) nil))))))

(defn- heredoc-openers
  "The here-documents `line` opens, in order, as [{:tag string :dash? bool}].
   A here-string (`<<<`) and an opener inside quotes open nothing."
  [^String line]
  (let [m (re-matcher heredoc-opener line)]
    (loop [acc []]
      (if-not (.find m)
        acc
        (let [start (.start m)]
          (recur (if (and (not= \< (when (pos? start) (.charAt line (dec start))))
                          (not= \< (when (< (+ start 2) (count line)) (.charAt line (+ start 2))))
                          (unquoted-at? line start))
                   (conj acc {:tag (or (.group m 2) (.group m 3) (.group m 4))
                              :dash? (= "-" (.group m 1))})
                   acc)))))))

(defn strip-heredoc-bodies
  "`command` with every here-document body and its terminator line removed.
   A body is data handed to a command's stdin, never a command of its own.
   When an opened here-document is never terminated, `command` is returned
   unchanged, so text after an unclosed opener is still judged."
  [command]
  (let [s (str command)]
    (if-not (clojure.string/includes? s "<<")
      s
      (loop [[line & more :as lines] (clojure.string/split s #"\n" -1)
             pending []
             kept []]
        (cond
          (empty? lines)
          (if (seq pending) s (clojure.string/join "\n" kept))

          (seq pending)
          (let [{:keys [tag dash?]} (first pending)
                body (if dash? (clojure.string/replace line #"^\t+" "") line)]
            (recur more (if (= body tag) (subvec pending 1) pending) kept))

          :else
          (recur more (into pending (heredoc-openers line)) (conj kept line)))))))

(defn split-pipelines
  "`command` split on its unquoted control operators, here-document bodies
   removed first (see `strip-heredoc-bodies`).

   Returns [{:stages [string] :background? bool}], blank stages and empty
   pipelines removed. `:background?` is true for a pipeline terminated by a
   single `&`, the shell's own way of putting it in the background. Stages
   are trimmed of space, tab and newline only, the characters sh splits on;
   a stage of \\v or U+2003 is a word to sh and is kept."
  [command]
  (let [s (strip-heredoc-bodies (or command ""))]
    (match/memo-parse
     ::split-pipelines s
     #(into []
            (comp (map (fn [p] (update p :stages (fn [ss] (into [] (comp (map shell-space/trim)
                                                                          (remove shell-space/blank?))
                                                                    ss)))))
                  (filter (comp seq :stages)))
            (split-pipelines* s)))))

;;; ===========================================================================
;;; One stage: what its head is
;;; ---------------------------------------------------------------------------

(defn- words
  "`stage` split on unquoted space, tab and newline, quotes stripped. Those
   are the only characters sh splits words on; \\v, \\r, U+2003 and the like
   stay inside their word.

   One pass with a StringBuilder. `open?` says a word has begun even when its
   text is still empty, which is how an opening quote yields an empty word."
  [stage]
  (let [^String s (str stage)
        n  (.length s)
        sb (StringBuilder.)
        word (fn [] (let [t (.toString sb)] (.setLength sb 0) t))]
    (loop [i 0 q 0 open? false acc []]
      (if (== i n)
        (cond-> acc open? (conj (word)))
        (let [c (.charAt s i) ci (int c)]
          (cond
            (not (zero? q)) (if (== ci q)
                              (recur (inc i) 0 true acc)
                              (do (.append sb c) (recur (inc i) q true acc)))
            (or (== ci 39) (== ci 34)) (recur (inc i) (long ci) true acc)
            (shell-space/blank-char? c) (recur (inc i) 0 false (cond-> acc open? (conj (word))))
            :else (do (.append sb c) (recur (inc i) 0 true acc))))))))

(defn- basename [s]
  (let [i (.lastIndexOf ^String s "/")]
    (if (neg? i) s (subs s (inc i)))))

(def timeout-heads
  "Heads that bound what they run."
  #{"timeout" "gtimeout"})

(def transparent-heads
  "Heads that run their arguments as the real command, unbounded: `nohup sleep
   600` is `sleep 600`. Read through to the command they wrap."
  #{"env" "nice" "nohup" "exec" "command" "builtin" "setsid" "time" "stdbuf" "ionice"})

(def trivial-heads
  "Heads that end on their own in bounded time whatever their arguments, so a
   pipeline made only of these needs no wrap: `cd /x && timeout 600 make` is
   bounded although `cd` is not wrapped."
  #{"cd" "pushd" "popd" "export" "unset" "set" "true" "false" ":" "echo" "printf"
    "mkdir" "test" "[" "pwd" "touch" "rm" "ln" "cp" "mv" "date" "basename"
    "dirname" "umask" "shopt" "alias" "type" "which" "chmod"})

(def shell-heads
  "Heads that run a `-c` payload as a command of its own."
  #{"sh" "bash" "zsh" "dash" "ksh" "ash"})

(defn- drop-wrappers
  "`ws` with leading assignments (`X=1`) and transparent wrappers removed,
   together with the wrapper's own flags and numeric arguments (`nice -n 5`,
   `stdbuf -oL`)."
  [ws]
  (loop [ws ws]
    (let [[w & more] ws]
      (cond
        (nil? w) []
        (re-matches #"(?s)[A-Za-z_]\w*=.*" w) (recur more)
        (transparent-heads (basename w))
        (recur (drop-while #(or (clojure.string/starts-with? % "-")
                                (re-matches #"\d+" %)
                                (re-matches #"(?s)[A-Za-z_]\w*=.*" %))
                           more))
        :else ws))))

(declare command-class)

(defn- matching-paren
  "Index of the `)` closing the `(` at index 0 of `s`, quotes respected, or nil."
  [^String s]
  (loop [i 1 depth 1 q nil]
    (when (< i (count s))
      (let [c (.charAt s i)]
        (cond
          q              (recur (inc i) depth (when-not (= c (char q)) q))
          (#{\' \"} c)   (recur (inc i) depth c)
          (= c \()       (recur (inc i) (inc depth) nil)
          (= c \))       (if (= 1 depth) i (recur (inc i) (dec depth) nil))
          :else          (recur (inc i) depth nil))))))

(def heredoc-writer-heads
  "Heads that, fed a here-document on stdin, copy it and end: `cat > f <<EOF`,
   `tee f <<EOF`."
  #{"cat" "tee"})

(defn- redirection-word? [w]
  (boolean (re-matches #"\d*(?:<<-?|>>?|<|&>>?|>&|<&)\S*" w)))

(defn- heredoc-fed-writer?
  "True when the stage is `cat` or `tee` reading a here-document and nothing
   else: `cat` with a file operand reads that file, which may never end."
  [s ws]
  (let [head (some-> (first ws) basename)]
    (and (heredoc-writer-heads head)
         (seq (heredoc-openers s))
         (or (= "tee" head)
             (loop [[w & more] (rest ws)]
               (cond
                 (nil? w)                     true
                 (re-matches #"\d*(?:<<-?|>>?|<|&>>?)" w) (recur (rest more))
                 (redirection-word? w)        (recur more)
                 (clojure.string/starts-with? w "-") (recur more)
                 :else                        false))))))

(defn stage-class
  "How one pipeline stage terminates:
     :bounded  a `timeout` wrap bounds it (or a nested command that is bounded)
     :trivial  its head ends by itself (`cd`, `echo`, `mkdir` ...), or it is
               `cat`/`tee` copying a here-document
     :open     nothing bounds it"
  [stage]
  (let [s     (shell-space/trim stage)
        close (when (clojure.string/starts-with? s "(") (matching-paren s))]
    (if close
      ;; a subshell, possibly followed by its redirections: judge what it runs
      (command-class (subs s 1 close))
      (let [ws   (drop-wrappers (words s))
            head (some-> (first ws) basename)]
        (cond
          (nil? head)                                 :trivial
          (and (timeout-heads head) (next ws))        :bounded
          (trivial-heads head)                        :trivial
          (heredoc-fed-writer? s ws)                  :trivial
          (shell-heads head)
          (if-let [payload (second (drop-while #(not= "-c" %) ws))]
            (command-class payload)
            :open)
          :else                                       :open)))))

(defn pipeline-class
  "A pipeline is bounded when any stage is (killing one stage ends the rest
   on EOF or SIGPIPE), trivial when every stage is, open otherwise."
  [{:keys [stages]}]
  (let [cs (map stage-class stages)]
    (cond
      (some #{:bounded} cs)       :bounded
      (every? #{:trivial} cs)     :trivial
      :else                       :open)))

(defn command-class
  "The class of a whole command: :open when any pipeline is open, :trivial when
   every pipeline is trivial (or there is none), :bounded otherwise."
  [command]
  (let [cs (map pipeline-class (split-pipelines command))]
    (cond
      (some #{:open} cs)          :open
      (every? #{:trivial} cs)     :trivial
      :else                       :bounded)))

;;; ===========================================================================
;;; The effects
;;; ---------------------------------------------------------------------------

(def long-threshold-ms
  "A declared timeout above this states that the call is expected to block for
   minutes."
  120000)

(defn- in-get
  "`k` out of tool input `in`, keyword or string spelling."
  [in k]
  (when (map? in)
    (let [v (get in k ::none)]
      (if (= ::none v) (get in (name k)) v))))

(defn command
  "The shell command a tool input carries, or nil."
  [in]
  (let [c (in-get in :command)]
    (when (string? c) c)))

(defn background-flag?
  "True when the tool input asks its harness to run the command in the
   background (`run_in_background: true`, boolean or string)."
  [in]
  (contains? #{true "true"} (in-get in :run_in_background)))

(defn async-flag?
  "True when the tool input asks its executor to answer at once and deliver the
   result later (`async: true` on the hive bash tools, boolean or string). The
   command still runs under the executor's own timeout, so it holds no session
   but is no orphan either."
  [in]
  (contains? #{true "true"} (in-get in :async)))

(defn declared-timeout-ms
  "The timeout the tool input declares, in ms, whichever key spells it
   (`:timeout` on Claude's Bash, `:timeout_ms` on the hive bash tools), or nil."
  [in]
  (some (fn [k]
          (let [v (in-get in k)]
            (cond
              (number? v) (double v)
              (string? v) (try (Double/parseDouble (clojure.string/trim v))
                               (catch Exception _ nil)))))
        [:timeout_ms :timeout]))

(defn unbounded-background
  "The backgrounded parts of the tool input `in` that nothing bounds, as a vector
   of stage-text strings; empty when there are none.

   Two ways to background a child, one effect:
     the harness flag  `run_in_background: true` backgrounds the WHOLE command,
                       so every pipeline in it must be bounded
     the shell `&`     backgrounds that pipeline only, in any shell tool,
                       including the ones with no background flag"
  [in]
  (if-let [c (command in)]
    (let [ps (split-pipelines c)
          bg (if (background-flag? in) ps (filter :background? ps))]
      (into [] (comp (filter #(= :open (pipeline-class %)))
                     (map #(clojure.string/join " | " (:stages %))))
            bg))
    []))

(defn long-foreground?
  "True when the tool input runs a shell command in the FOREGROUND and declares
   a timeout above `long-threshold-ms`: a call that holds the session for
   minutes, whichever shell tool carries it."
  [in]
  (boolean
   (and (command in)
        (not (background-flag? in))
        (not (async-flag? in))
        (when-let [ms (declared-timeout-ms in)]
          (> ms long-threshold-ms)))))
