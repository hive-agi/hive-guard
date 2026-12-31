;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.examples-test
  "Contract tests for rule-carried examples: every check kind, the corpus as a
   whole, and the engine gate that refuses a rule failing its own examples."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.rule-corpus :as corpus]
            [hive-guard.core.source :as source]
            [malli.core :as m]))

(defn- sh [cmd] {:tool/name "Bash" :tool/input {:command cmd}})

(defn- rule
  "A validated rule over Bash with `match`, `verdict` and `examples`."
  [id match verdict examples]
  (gr/guard-rule {:rule/id       id
                  :rule/phases   #{:pre-tool}
                  :rule/match    (merge {:match/tool ["Bash"]} match)
                  :rule/verdict  verdict
                  :rule/reason   "test rule"
                  :rule/examples examples}))

(def ^:private rm-rule
  (rule :t/no-rm {:match/input-pattern "\\brm\\s+-rf\\b"} :deny
        {:fires [(sh "rm -rf build")] :passes [(sh "ls build")]}))

(defn- checks [failures] (set (map :check failures)))

;;; ---------------------------------------------------------------------------
;;; The corpus: every rule carries examples and every example holds
;;; ---------------------------------------------------------------------------

(deftest every-corpus-rule-honours-its-examples
  (let [report (gx/audit corpus/rules)]
    (is (pos? (:rules report)) "an empty corpus would pass vacuously")
    (is (= [] (:failed report)) (pr-str (mapcat :failures (:results report))))
    (is (= [] (:unexampled report)))
    (is (= (:rules report) (:ok report)))
    (is (m/validate gx/AuditReport report))))

;;; ---------------------------------------------------------------------------
;;; Each check kind
;;; ---------------------------------------------------------------------------

(deftest a-holding-rule-reports-no-failures
  (is (= [] (gx/check-examples rm-rule)))
  (is (= :ok (:status (gx/audit-rule rm-rule)))))

(deftest a-fires-example-the-rule-misses-is-reported
  (let [r (assoc-in rm-rule [:rule/examples :fires] [(sh "rm build")])]
    (is (= #{:check/fires} (checks (gx/check-examples r))))
    (is (= :failed (:status (gx/audit-rule r))))))

(deftest a-passes-example-the-rule-matches-is-reported
  (let [r (assoc-in rm-rule [:rule/examples :passes] [(sh "rm -rf /tmp/x")])]
    (is (= #{:check/passes} (checks (gx/check-examples r))))))

(deftest a-rule-that-ignores-its-input-is-caught-by-the-mutant
  (testing "a pattern every input satisfies still fires on an emptied input"
    (let [r (rule :t/any-input {:match/input-pattern "\\{"} :warn
                  {:fires [(sh "rm -rf build")]})]
      (is (= #{:check/input-ignored} (checks (gx/check-examples r))))))
  (testing "a rule that judges no input is not mutated"
    (let [r (rule :t/tool-only {} :warn {:fires [(sh "ls")]})]
      (is (= [] (gx/check-examples r))))))

(deftest a-deny-rule-matching-a-benign-call-is-overreach
  (let [deny (rule :t/no-git {:match/input-pattern "git"} :deny
                   {:fires [(sh "git push")]})
        warn (assoc deny :rule/verdict :warn)]
    (is (contains? (checks (gx/overreach-failures deny gx/benign-examples))
                   :check/overreach))
    (is (= [] (gx/overreach-failures warn gx/benign-examples))
        "a warning costs a line, not the call, so it is not over-reach")))

(deftest an-unjudgeable-deny-rule-is-an-error-not-a-clean-overreach
  (let [r (rule :t/unknown-pred {:match/pred :pred/never-registered} :deny nil)]
    (is (= #{:check/error} (checks (gx/overreach-failures r gx/benign-examples))))
    (is (= :failed (:status (gx/audit-rule r))))))

(deftest malformed-examples-are-reported-not-thrown
  (let [r (assoc rm-rule :rule/examples {:fires "rm -rf build"})]
    (is (= #{:check/malformed} (checks (gx/check-examples r))))))

(deftest a-matcher-that-throws-is-an-error-failure
  (let [r (rule :t/unknown-pred {:match/pred :pred/never-registered} :deny
                {:fires [(sh "ls")]})]
    (is (= #{:check/error} (checks (gx/check-examples r))))))

(deftest a-rule-without-examples-is-unexampled-not-failed
  (let [r (dissoc rm-rule :rule/examples)]
    (is (= [] (gx/check-examples r)))
    (is (true? (gx/examples-hold? r)))
    (is (= :unexampled (:status (gx/audit-rule r))))))

(deftest examples-default-phase-and-harness-from-the-rule
  (let [r   (assoc rm-rule :rule/harnesses #{:codex})
        evt (gx/example->event r (sh "rm -rf x"))]
    (is (= :pre-tool (:guard/phase evt)))
    (is (= :codex (:guard/harness evt)))
    (is (= :claude-code (:guard/harness (gx/example->event rm-rule (sh "x")))))))

;;; ---------------------------------------------------------------------------
;;; The engine gate
;;; ---------------------------------------------------------------------------

(deftest refresh-drops-a-rule-that-fails-its-own-examples
  (let [broken (assoc-in rm-rule [:rule/examples :fires] [(sh "rm build")])
        plain  (-> rm-rule (assoc :rule/id :t/plain) (dissoc :rule/examples))
        g      (engine/make-guard [(source/make-inline-source
                                    :source/test [rm-rule broken plain])])
        report (gp/refresh! g)]
    (is (= #{:t/no-rm :t/plain} (set (map :rule/id (gp/rules g)))))
    (is (= 1 (:dropped report)))
    (is (= 1 (:unexampled report)))))
