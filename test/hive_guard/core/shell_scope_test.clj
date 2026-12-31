;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.shell-scope-test
  "A rule about a SHELL COMMAND must name the shell tools.

   `:match/input-pattern` is a regex over the serialized tool INPUT of
   whatever tool the event carries. A rule that declares no `:match/tool` is
   therefore judged against the free text of EVERY tool: a memory entry's
   :content, a kanban description, a commit message. Nothing in the matcher
   is wrong about that - it is how :guard/no-ai-attribution judges a commit
   message on purpose - but a rule whose subject is a shell loop has to say
   so, and every rule in `hive-knowledge.guard.rule-corpus` does.

   The published spelling of :guard/clj-diff-sweep-hand-rolled-loop declares
   no `:match/tool`, and on 2026-09-19 it warned three times on calls that ran
   no shell at all. It is kept here as a characterization, so the narrowed
   spelling's extra keys stay load-bearing instead of decorative.

   an earlier bug report. Rule entry 20260909234815-3490bbcd."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-spi.guard.ports :as gp]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.match :as gm]
            [hive-guard.core.rule-corpus :as corpus]
            [hive-guard.core.source :as source]))

(use-fixtures :once (fn [f] (gm/register-builtin-preds!) (f)))

(defn- event
  [tool input]
  {:guard/phase   :pre-tool
   :guard/harness :claude-code
   :tool/name     tool
   :tool/input    input})

(def ^:private reason
  (str "A hand-rolled shell loop invoking cljw is unreviewable and re-derives "
       "the clj_diff_sweep methodology each time. Use bb scripts/clj_diff_sweep.clj "
       "<exprs-file> (add --corpus <area> to discharge a debt row) instead."))

;;; ---------------------------------------------------------------------------
;;; The two spellings under test
;;; ---------------------------------------------------------------------------

(def ^:private published-rule
  "As authored in memory entry 20260909234815-3490bbcd: no `:match/tool`, and a
   pattern whose `for`, `in` and `cljw` need only appear in that order anywhere
   in the payload."
  {:rule/id      :guard/clj-diff-sweep-hand-rolled-loop
   :rule/phases  #{:pre-tool}
   :rule/match   {:match/input-pattern "(?s)^(?!.*clj_diff_sweep).*for .* in .*cljw"}
   :rule/verdict :warn
   :rule/reason  reason
   :rule/citations ["20260909234815-3490bbcd"]})

(def ^:private narrowed-rule
  "The proposed replacement: the shell tools by name, and a pattern that wants
   cljw in COMMAND position after a loop keyword rather than anywhere after the
   words `for` and `in`."
  {:rule/id      :guard/clj-diff-sweep-hand-rolled-loop
   :rule/phases  #{:pre-tool}
   :rule/match   {:match/tool corpus/shell-tools
                  :match/input-pattern
                  "(?s)^(?!.*clj_diff_sweep).*\\b(for|while)\\b.*(?:^|[;&|]|\\bdo\\b)\\s*cljw\\b"}
   :rule/verdict :warn
   :rule/reason  reason
   :rule/citations ["20260909234815-3490bbcd"]})

;;; ---------------------------------------------------------------------------
;;; Events: three that run no shell, three that do
;;; ---------------------------------------------------------------------------

(def ^:private memory-add
  (event "mcp__hive__memory"
         {:command "add"
          :type    "knowledge"
          :content (str "Portability gate: run the sweep for every dialect in the "
                        "matrix, then keep the gate green on cljw and cljrs.")}))

(def ^:private kanban-update
  (event "mcp__hive__project"
         {:command     "kanban update"
          :task_id     "20260919183726-7f02abff"
          :description (str "Close when the corpus is green for each area in "
                            "test/diff/clj_corpus and cljw agrees with clj.")}))

(def ^:private repl-eval
  (event "mcp__hive__clojure_eval"
         {:code (str ";; probe: the sweep runs for each area in turn, cljw first\n"
                     "(require '[hive-guard.core.match :as gm])")}))

(def ^:private bash-for-loop
  (event "mcp__hive__bash" {:command "for g in a b; do cljw -cp src dev/$g.cljc; done"}))

(def ^:private native-bash-for-loop
  (event "Bash" {:command "for g in a b; do cljw -cp src dev/$g.cljc; done"}))

(def ^:private bash-while-loop
  (event "Bash" {:command "while read -r e; do cljw -cp src -e \"$e\"; done < exprs.txt"}))

(def ^:private bash-sanctioned
  (event "Bash" {:command "bb scripts/clj_diff_sweep.clj exprs.txt --corpus strings"}))

;;; ===========================================================================
;;; The defect, stated as a test
;;; ===========================================================================

(deftest a-rule-naming-no-tool-is-judged-against-every-tool
  (testing "MEASURED 2026-09-19: the published rule fires where no shell runs"
    (is (gm/matches? published-rule memory-add))
    (is (gm/matches? published-rule kanban-update))
    (is (gm/matches? published-rule repl-eval)))
  (testing "and it fires on a shell command that only MENTIONS the sweep"
    (is (gm/matches? published-rule
                     (event "Bash" {:command "git commit -m 'green for each area in the sweep, cljw vs clj'"})))))

;;; ===========================================================================
;;; The narrowed rule: same true positives, none of the false ones
;;; ===========================================================================

(deftest a-payload-that-mentions-cljw-is-not-a-shell-loop
  (testing "a memory write whose CONTENT names cljw runs no shell"
    (is (not (gm/matches? narrowed-rule memory-add))))
  (testing "nor does a kanban description"
    (is (not (gm/matches? narrowed-rule kanban-update))))
  (testing "nor does a REPL eval whose code carries the words in a comment"
    (is (not (gm/matches? narrowed-rule repl-eval))))
  (testing "the tool name alone decides it, whatever the text says"
    (doseq [tool ["mcp__hive__memory" "mcp__hive__project" "mcp__hive__multi"
                  "mcp__hive__clojure_eval" "mcp__hive__git" "Write" "Edit"]]
      (is (not (gm/matches? narrowed-rule
                            (event tool (:tool/input bash-for-loop))))
          tool))))

(deftest the-hand-rolled-loop-still-warns
  (testing "the offender that motivated the rule"
    (is (gm/matches? narrowed-rule bash-for-loop))
    (is (gm/matches? narrowed-rule native-bash-for-loop)))
  (testing "under every shell spelling, since the rule names them all"
    (doseq [tool corpus/shell-tools]
      (is (gm/matches? narrowed-rule (event tool (:tool/input bash-for-loop))) tool)))
  (testing "a while loop is the same hand-rolled act as a for loop"
    (is (gm/matches? narrowed-rule bash-while-loop)))
  (testing "the sanctioned harness is exempt, as it was before"
    (is (not (gm/matches? narrowed-rule bash-sanctioned))))
  (testing "and a shell command that only mentions the sweep is not a loop"
    (is (not (gm/matches? narrowed-rule
                          (event "Bash" {:command "git commit -m 'green for each area in the sweep, cljw vs clj'"}))))))

;;; ===========================================================================
;;; Through the engine, since a match is only half of a verdict
;;; ===========================================================================

(def ^:private guard
  (delay (engine/make-guard [(source/make-inline-source :source/probe [narrowed-rule])])))

(deftest the-verdict-follows-the-match
  (testing "warn on the loop, allow on the payloads"
    (is (= :warn  (:guard/verdict (gp/evaluate @guard bash-for-loop))))
    (is (= :allow (:guard/verdict (gp/evaluate @guard memory-add))))
    (is (= :allow (:guard/verdict (gp/evaluate @guard kanban-update))))
    (is (= :allow (:guard/verdict (gp/evaluate @guard bash-sanctioned)))))
  (testing "the warning cites the entry that states the rule"
    (is (= ["20260909234815-3490bbcd"]
           (:guard/citations (gp/evaluate @guard bash-for-loop)))))
  (testing "under every harness, since the rule names none"
    (doseq [h [:claude-code :eca :opencode :hive-agent :mcp]]
      (is (= :warn (:guard/verdict (gp/evaluate @guard (assoc bash-for-loop :guard/harness h))))
          (str h))
      (is (= :allow (:guard/verdict (gp/evaluate @guard (assoc memory-add :guard/harness h))))
          (str h)))))

;;; ===========================================================================
;;; The class, not the instance
;;; ===========================================================================

(deftest every-shell-rule-in-the-corpus-names-its-tools
  (testing "a rule that judges a command says which tools carry one"
    (doseq [r corpus/rules
            :let [spec (:rule/match r)]
            :when (and (seq spec) (:match/input-pattern spec))]
      (is (seq (:match/tool spec))
          (str (:rule/id r) " matches on input text but names no tool")))))
