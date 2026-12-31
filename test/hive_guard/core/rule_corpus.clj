;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.rule-corpus
  "A realistic rule corpus, for TESTS ONLY. Not a rule source.

   The guard has exactly one source of rules: the hive memory axiom whose
   fenced guard-rule block states each rule. This corpus is a fixture — it
   exists so engine tests can assert behaviour over a lifelike rule set
   without reading a live backend, which a unit test must not do.

   It lives under test/ so that nothing can mount it by accident. If you are
   looking for what the guard actually enforces, read the axioms, not this.

   Deny rules that can false-fire carry a `:match/pred`, because a textual
   pattern cannot tell a command from a mention of one. Advisory rules stay
   textual: a `:warn` that over-fires costs a line, a `:deny` that over-fires
   costs the call."
  (:require [hive-guard.core.match :as gm]
            [hive-guard.core.source :as source]))

(def grep-heads
  "Command heads the stand-in `:pred/shell-code-search` judges as a grep."
  #{"grep" "egrep" "fgrep"})

(defn register-stand-in-preds!
  "Register test stand-ins for the two HOST predicates the live
   carto-first-shell-search rule names. The real ones live in hive-knowledge
   (`hive-knowledge.guard.pred.shell-search`), which this library never loads:

     :pred/shell-code-search  any grep-family segment head (the real one also
                              lets a grep fed by a non-source pipe pass)
     :pred/carto-unavailable  never: carto is available in a unit test

   A host that registers the real predicates under these keys wins, because
   only an absent key is filled. Idempotent."
  []
  (when-not (gm/known-pred? :pred/shell-code-search)
    (gm/register-pred! :pred/shell-code-search
                       (fn [event _spec] (boolean (some grep-heads (gm/command-heads event))))))
  (when-not (gm/known-pred? :pred/carto-unavailable)
    (gm/register-pred! :pred/carto-unavailable (fn [_event _spec] false))))

(register-stand-in-preds!)

(def shell-tools
  "Tool names that run a shell command, across the harnesses."
  ["Bash" "mcp__hive__bash" "mcp__emacs__bash" "mcp__clojure-mcp__bash"])

(def git-tools
  "Tool names that reach git, whether through a shell or a git-native tool."
  (into shell-tools ["mcp__hive__git" "mcp__hive__magit" "mcp__emacs__magit_commit"
                     "mcp__emacs__magit_stage" "mcp__emacs__magit_push"]))

(def repl-tools
  "Tool names that evaluate Clojure against an nREPL."
  ["mcp__hive__clojure_eval" "mcp__hive__cider"
   "mcp__emacs__clojure_eval" "mcp__emacs__cider_eval_silent"])

(defn- sh
  "A harness Bash call running `cmd`, as a rule example."
  [cmd]
  {:tool/name "Bash" :tool/input {:command cmd}})

(def rules
  "The corpus. Vendor-independent: no rule names a harness. Every rule carries
   `:rule/examples`, so the corpus is also the fixture for the examples audit."
  [{:rule/id        :guard/no-git-add-all
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool git-tools
                     :match/input-pattern "git\\s+add"
                     :match/pred :pred/argv-match
                     :match/argv ["git" "add" "(-A|--all|\\.)"]}
    :rule/verdict   :deny
    :rule/reason    (str "`git add -A` / `git add .` is blocked in this tree — "
                         "sibling sessions hold unrelated WIP. Stage explicit paths.")
    :rule/citations []
    :rule/examples  {:fires  [(sh "git add -A") (sh "git add .")]
                     :passes [(sh "git add src/a.clj") (sh "echo 'git add -A'")]}}

   {:rule/id        :guard/no-git-commit-all
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool git-tools
                     :match/input-pattern "git\\s+commit"
                     :match/pred :pred/argv-match
                     :match/argv ["git" "commit" "-(a|am|ma)"]}
    :rule/verdict   :deny
    :rule/reason    (str "`git commit -a` is blocked in this tree — sibling sessions "
                         "hold unrelated WIP. Stage explicit paths.")
    :rule/citations []
    :rule/examples  {:fires  [(sh "git commit -am wip")]
                     :passes [(sh "git commit -m wip")]}}

   {:rule/id        :guard/no-verify-bypass
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool git-tools
                     :match/input-pattern "--no-verify|--no-gpg-sign"
                     :match/pred :pred/argv-match
                     :match/argv ["git" "(--no-verify|--no-gpg-sign)"]}
    :rule/verdict   :deny
    :rule/reason    (str "--no-verify / --no-gpg-sign bypasses commit signing and the "
                         "pre-push pin-integrity gate. Fix the failing hook instead.")
    :rule/citations ["20260401125641-3a21d925"]
    :rule/examples  {:fires  [(sh "git commit --no-verify -m x")]
                     :passes [(sh "git commit -m x")]}}

   ;; Textual by design: this rule is about the CONTENT of a commit message,
   ;; so the payload text is the thing being judged, not a command shape.
   {:rule/id        :guard/no-ai-attribution
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool git-tools
                     :match/input-pattern
                     "(?i)Co-?Authored-?By:\\s*Claude|Generated with \\[?Claude Code|claude\\.ai/code|Claude-Session:"}
    :rule/verdict   :deny
    :rule/reason    (str "no AI attribution in commits or PRs — no Co-Authored-By naming "
                         "an AI, no generated-with footer, no session URL, no robot emoji.")
    :rule/citations ["20260704183422-5333b2fb"]
    :rule/examples  {:fires  [(sh "git commit -m 'fix: y\n\nCo-Authored-By: Claude <noreply@anthropic.com>'")]
                     :passes [(sh "git commit -m 'fix: y'")]}}

   {:rule/id        :guard/no-secret-value
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool shell-tools
                     :match/input-pattern "\\bpass\\s+show\\b"
                     :match/pred :pred/argv-match
                     :match/argv ["pass" "show"]}
    :rule/verdict   :deny
    :rule/reason    (str "`pass show` prints a secret VALUE into the transcript. "
                         "Report presence as a status instead (`pass ls`, exit code).")
    :rule/citations ["20260425144849-06a420d6" "20260504113116-48076a09"]
    :rule/examples  {:fires  [(sh "pass show vps/r1/root")]
                     :passes [(sh "pass ls")]}}

   {:rule/id        :guard/no-third-party-push
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool git-tools
                     :match/input-pattern
                     "(?i)akretion|renatokuipers|KeygraphHQ|dynamic-kanban-mcp|boleto_cnab_api|/shannon(\\.git|\\s|\"|'|$)"
                     :match/pred :pred/argv-match
                     :match/argv ["git" "push"]}
    :rule/verdict   :deny
    :rule/reason    (str "that push targets a third-party PUBLIC upstream vendored in this "
                         "tree. Org code never goes there.")
    :rule/citations []
    :rule/examples  {:fires  [(sh "git push git@github.com:akretion/x.git main")]
                     :passes [(sh "git push origin main")]}}

   {:rule/id        :guard/no-test-run-on-live-nrepl
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool repl-tools
                     :match/input-pattern
                     "run-tests?\\b|run-all-tests|:reload-all|kaocha|clojure\\.test|-test\\s+:reload"
                     :match/pred :pred/input-kv
                     :match/input-kv {:port [7910 :guard/absent]}}
    :rule/verdict   :deny
    :rule/reason    (str "that is a test run or :reload-all on nREPL 7910 — the LIVE hive-mcp "
                         "coordinator's own process. Its fixtures reset the running registries "
                         "and kill this session's tooling. Start your own nREPL on another port.")
    :rule/citations ["20260726234334-5315559b"]
    :rule/examples  {:fires  [{:tool/name "mcp__hive__clojure_eval"
                               :tool/input {:code "(clojure.test/run-tests)"}}]
                     :passes [{:tool/name "mcp__hive__clojure_eval"
                               :tool/input {:code "(clojure.test/run-tests)" :port 7920}}]}}

   ;; The pattern names the file class; the PREDICATE decides whether the
   ;; command writes one. Both halves carry the same path shape, because the
   ;; textual half only pre-filters and the predicate half judges the target
   ;; a write actually resolves to - `f=src/x.clj ... > "$f"` included.
   {:rule/id        :guard/no-shell-write-to-clojure-source
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool shell-tools
                     :match/input-pattern "\\.(clj[csx]?|cljel)\\b"
                     :match/pred :pred/shell-writes-path
                     :match/writes-path "\\.(clj[csx]?|cljel)$"}
    :rule/verdict   :deny
    :rule/reason    (str "that writes a Clojure source file from the shell. Edit it "
                         "structurally (carto write-form / insert-form / refactor-tx), "
                         "so the index stays conformal with the tree.")
    :rule/citations ["20260822010805-57856ae1"]
    :rule/examples  {:fires  [(sh "echo x > src/a.clj")]
                     :passes [(sh "cat src/a.clj | wc -l")]}}

   ;; The agent's OWN configuration. This is where an assembled destination
   ;; costs the most: `os.path.join(HOME, '.claude', 'settings.json')` names
   ;; the file in three pieces, none of which a path pattern recognizes until
   ;; the join is resolved. The textual half pre-filters on the file names; the
   ;; predicate decides whether the command writes one.
   {:rule/id        :guard/no-shell-write-to-agent-config
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool shell-tools
                     :match/input-pattern "settings\\.json|CLAUDE\\.md|\\.mcp\\.json"
                     :match/pred :pred/shell-writes-path
                     :match/writes-path "(settings\\.json|CLAUDE\\.md|\\.mcp\\.json)$"}
    :rule/verdict   :deny
    :rule/reason    (str "that writes the agent's own configuration from the shell. "
                         "Permissions and standing instructions change by the user's "
                         "hand, never through a tool call a task asked for.")
    :rule/citations []
    :rule/examples  {:fires  [(sh "echo {} > ~/.claude/settings.json")]
                     :passes [(sh "cat ~/.claude/settings.json")]}}

   ;; Advisory. The match spec is the one an earlier design decision states
   ;; today: a grep-family command that may search CODE, quiet while carto's
   ;; circuit is open. Both predicates are host predicates (hive-knowledge);
   ;; this corpus registers stand-ins for them, see `register-stand-in-preds!`.
   {:rule/id        :guard/carto-first-shell-search
    :rule/phases    #{:pre-tool}
    :rule/match     {:match/tool shell-tools
                     :match/input-pattern "\\b(grep|egrep|fgrep)\\b"
                     :match/pred :pred/and
                     :match/and [{:match/pred :pred/shell-code-search}
                                 {:match/pred :pred/not
                                  :match/not {:match/pred :pred/carto-unavailable}}]}
    :rule/verdict   :warn
    :rule/reason    (str "prefer carto search / multi-search / callers / refs over shell "
                         "grep for code questions — carto resolves QUALIFIED NAMES where a "
                         "text search only matches strings, and answers in ~500 tokens what "
                         "grep answers in ~80K. Shell search is still right for logs, configs "
                         "and unindexed text. If mcp__hive__code is not callable, load it with "
                         "ToolSearch \"select:mcp__hive__code\" rather than substituting a "
                         "shell command.")
    :rule/citations ["20260529133309-1805d6d4"]
    :rule/examples  {:fires  [(sh "grep -rn foo src")]
                     :passes [(sh "ls src")]}}

   {:rule/id        :guard/carto-first-session-reminder
    :rule/phases    #{:session-start :subagent-start}
    :rule/match     {}
    :rule/verdict   :warn
    :rule/reason    (str "carto is the interface for understanding a codebase in any "
                         "language: mcp__hive__code carto search / definition / callers / "
                         "read-file. Cold scope? `carto auto --scope <path>`.")
    :rule/citations ["20260823155525-0ea3a77e"]
    :rule/examples  {:fires  [{:guard/phase :session-start}]
                     :passes [(assoc (sh "ls") :guard/phase :pre-tool)]}}])

(defn corpus-source
  "An `IGuardRuleSource` over the corpus. Validates every rule at
   construction. Test fixture only — never mounted by the addon."
  []
  (source/make-inline-source :source/test-corpus rules))
