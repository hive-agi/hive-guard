;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.heredoc
  "Here-document bodies, judged as the shell runs them.

   `tokenize` splits on newline, so every line of a here-document body
   becomes a command segment of its own. A `python3 - <<'EOF'` body or a
   `git commit -F - <<'EOF'` message then reads as shell commands, and a
   prose line starting with `pkill` looks like a pkill invocation.

   `strip-data-bodies` removes the body and terminator of every
   here-document that is DATA: fed to a program that does not run its stdin
   as shell. A body fed to a shell runner (sh, bash, zsh, ssh, eval, sudo,
   xargs ...) is kept, because the shell does run it. An opener inside single
   quotes opens nothing; one inside double quotes does (`-m \"$(cat <<'EOF'`
   is the git commit idiom). When an opened document is never terminated the
   command is returned unchanged, so the text after it is still judged.

   No dependency on hive-guard.core.match, so the engine can require it."
  (:require [clojure.string :as str]))

;; pattern-exempt: the engine carries no hive-system dependency (deps.edn), and
;; these mirror hive-guard.shell's heredoc-opener and pred.secrets' runner
;; regex, which the engine cannot require (both namespaces require match).
(def ^:private opener-re
  #"(?<![<])<<(?![<])(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z0-9_.@%+-]+))")

(def ^:private shell-runner-re
  "A program on the opener line that runs its stdin as shell commands."
  #"(?:^|[\s|;&(`]|\$\()(?:\S*/)?(?:sh|bash|zsh|dash|ksh|ash|fish|source|eval|ssh|xargs|sudo|doas|env)(?=[\s|;&)<]|$)")

(defn- outside-single-quotes?
  "True when index `i` of `line` is not inside a single-quoted span. A single
   quote inside double quotes is literal, as in sh."
  [^String line i]
  (loop [j 0 q nil]
    (if (>= j i)
      (not= q \')
      (let [c (.charAt line j)]
        (cond
          (= q \') (recur (inc j) (when-not (= c \') q))
          (= q \") (recur (inc j) (when-not (= c \") q))
          (= c \') (recur (inc j) \')
          (= c \") (recur (inc j) \")
          :else    (recur (inc j) nil))))))

(defn openers
  "The here-documents `line` opens, in order, as [{:tag :dash? :runs?}].
   `:runs?` is true when a shell runner on the line consumes the body."
  [^String line]
  (let [m     (re-matcher opener-re line)
        runs? (boolean (re-find shell-runner-re line))]
    (loop [acc []]
      (if-not (.find m)
        acc
        (recur (if (outside-single-quotes? line (.start m))
                 (conj acc {:tag   (or (.group m 2) (.group m 3) (.group m 4))
                            :dash? (= "-" (.group m 1))
                            :runs? runs?})
                 acc))))))

(defn strip-data-bodies
  "`command` with every DATA here-document body and its terminator line
   removed (see the namespace docstring). Total: nil reads as \"\"."
  [command]
  (let [s (str command)]
    (if-not (str/includes? s "<<")
      s
      (loop [[line & more :as lines] (str/split s #"\n" -1)
             pending []
             kept    []]
        (cond
          (empty? lines)
          (if (seq pending) s (str/join "\n" kept))

          (seq pending)
          (let [{:keys [tag dash? runs?]} (first pending)
                body (if dash? (str/replace line #"^\t+" "") line)]
            (recur more
                   (if (= body tag) (subvec pending 1) pending)
                   (if runs? (conj kept line) kept)))

          :else
          (recur more (into pending (openers line)) (conj kept line)))))))
