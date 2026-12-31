;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.fail-closed-test
  "GUARD-PRED-EXCEPTION-FAIL-OPEN. A rule whose predicate throws must not read
   as a non-match: a :deny rule denies, a :warn rule warns, and a throwing
   predicate nested in :pred/and, :pred/or or :pred/not still denies. The
   decision names the rule and the exception, and carries the fault."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.match :as gm]))

(use-fixtures :each
  (fn [f]
    (gm/register-pred! :pred/test-throws
                       (fn [_ _] (throw (IllegalStateException. "malformed ssh-pull-hosts"))))
    (gm/register-pred! :pred/test-true (fn [_ _] true))
    (gm/register-pred! :pred/test-false (fn [_ _] false))
    (try (f)
         (finally (doseq [k [:pred/test-throws :pred/test-true :pred/test-false]]
                    (gm/unregister-pred! k))))))

(defn- ev [cmd]
  {:guard/phase :pre-tool :guard/harness :claude-code
   :tool/name "Bash" :tool/input {:command cmd}})

(defn- rule [id verdict match]
  {:rule/id id :rule/phases #{:pre-tool} :rule/verdict verdict
   :rule/reason (str (name id) " reason") :rule/match match})

(def ^:private throws {:match/pred :pred/test-throws})

(deftest a-throwing-predicate-on-a-deny-rule-denies
  (let [d (engine/decide [(rule :t/no-secret-read :deny throws)] (ev "ls"))]
    (is (= :deny (:guard/verdict d)))
    (is (= :t/no-secret-read (:guard/rule-id d)))
    (testing "the reason names the rule and the exception"
      (is (str/includes? (:guard/reason d) ":t/no-secret-read"))
      (is (str/includes? (:guard/reason d) "java.lang.IllegalStateException"))
      (is (str/includes? (:guard/reason d) "malformed ssh-pull-hosts"))
      (is (str/ends-with? (:guard/reason d) "no-secret-read reason")))
    (testing "the fault is the decision's trace"
      (is (= [{:rule/id :t/no-secret-read :rule/verdict :deny :fault/stage :pred
               :fault/pred :pred/test-throws
               :fault/class "java.lang.IllegalStateException"
               :fault/message "malformed ssh-pull-hosts"}]
             (:guard/faults d))))
    (testing "and reaches the ledger entry, without a payload"
      (is (= [{:rule/id :t/no-secret-read :fault/stage :pred :fault/pred :pred/test-throws
               :fault/class "java.lang.IllegalStateException"}]
             (:faults (gl/ledger-entry d (ev "ls") false)))))))

(deftest a-faulted-decision-says-the-guard-errored
  (testing "the refusal leads with a guard error and does not assert the rule's reason"
    (let [r (:guard/reason (engine/decide [(rule :t/low-ram :deny throws)] (ev "ls")))]
      (is (str/starts-with? r engine/fault-preamble))
      (is (str/includes? r "predicate :pred/test-throws threw java.lang.IllegalStateException"))
      (is (< (str/index-of r engine/fault-rule-reason-note) (str/index-of r "low-ram reason"))
          "the rule's own reason is introduced as NOT established"))))

(deftest a-throwing-predicate-on-a-warn-rule-warns
  (let [d (engine/decide [(rule :t/w :warn throws)] (ev "ls"))]
    (is (= :warn (:guard/verdict d)))
    (is (str/includes? (:guard/reason d) ":t/w"))))

(deftest a-throwing-predicate-on-an-allow-rule-does-not-match
  (let [d (engine/decide [(rule :t/a :allow throws)] (ev "ls"))]
    (is (= :allow (:guard/verdict d)))
    (is (nil? (:guard/rule-id d)))
    (is (= [:t/a] (mapv :rule/id (:guard/faults d))) "still reported")))

(deftest a-fault-does-not-hide-behind-a-weaker-rule
  (let [d (engine/decide [(rule :t/w :warn {:match/pred :pred/test-true})
                          (rule :t/d :deny throws)]
                         (ev "ls"))]
    (is (= :deny (:guard/verdict d)))
    (is (= :t/d (:guard/rule-id d)))))

(deftest a-throwing-predicate-inside-a-composite-still-denies
  (doseq [[label match] {"and" {:match/pred :pred/and
                                :match/and [{:match/pred :pred/test-true} throws]}
                         "or"  {:match/pred :pred/or
                                :match/or [{:match/pred :pred/test-false} throws]}
                         "or, after a true disjunct"
                         {:match/pred :pred/or
                          :match/or [{:match/pred :pred/test-true} throws]}
                         "not" {:match/pred :pred/not :match/not throws}
                         "not of and" {:match/pred :pred/not
                                       :match/not {:match/pred :pred/and
                                                   :match/and [throws]}}
                         "not of not" {:match/pred :pred/not
                                       :match/not {:match/pred :pred/not :match/not throws}}}]
    (testing label
      (let [d (engine/decide [(rule :t/c :deny match)] (ev "ls"))]
        (is (= :deny (:guard/verdict d)))
        (is (= [:pred] (mapv :fault/stage (:guard/faults d))))))))

(deftest well-behaved-composites-are-plain-logic
  (let [t {:match/pred :pred/test-true} f {:match/pred :pred/test-false}
        fires? #(= :deny (:guard/verdict (engine/decide [(rule :t/x :deny %)] (ev "ls"))))]
    (is (fires? {:match/pred :pred/and :match/and [t t]}))
    (is (not (fires? {:match/pred :pred/and :match/and [t f]})))
    (is (not (fires? {:match/pred :pred/and :match/and []})))
    (is (fires? {:match/pred :pred/or :match/or [f t]}))
    (is (not (fires? {:match/pred :pred/or :match/or [f f]})))
    (is (fires? {:match/pred :pred/not :match/not f}))
    (is (not (fires? {:match/pred :pred/not :match/not t})))
    (is (not (fires? {:match/pred :pred/not})))
    (testing "no fault, no trace"
      (is (nil? (:guard/faults (engine/decide [(rule :t/x :deny t)] (ev "ls"))))))))

(deftest a-malformed-pattern-on-a-deny-rule-denies
  (doseq [[stage match] {:pred          {:match/pred :pred/shell-reads-path
                                         :match/reads-path "([unclosed"}
                         :input-pattern {:match/input-pattern "([unclosed"}
                         :tool-pattern  {:match/tool-pattern "([unclosed"}}]
    (testing (name stage)
      (let [d (engine/decide [(rule :t/bad :deny match)] (ev "cat ~/.ssh/id_rsa"))]
        (is (= :deny (:guard/verdict d)))
        (is (= [stage] (mapv :fault/stage (:guard/faults d))))
        (is (str/includes? (:guard/reason d) "PatternSyntaxException"))))))

(deftest composites-are-admitted-only-when-every-nested-pred-is-registered
  (is (gm/evaluable? (rule :t/ok :deny {:match/pred :pred/not :match/not throws})))
  (is (not (gm/evaluable? (rule :t/no :deny {:match/pred :pred/and
                                             :match/and [{:match/pred :pred/nope}]})))))
