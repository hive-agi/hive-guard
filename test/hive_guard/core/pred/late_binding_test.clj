;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pred.late-binding-test
  "The predicate registry dispatches late-bound: a hot reload of a pred
   namespace rebinds the var, and the registry must run the NEW fn without a
   second `register-preds!`."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.core.match :as gm]
            [hive-guard.core.pred.size :as size]))

(defn- rule-for [k]
  {:rule/id :t/late :rule/phases #{:pre-tool}
   :rule/match {:match/pred k}
   :rule/verdict :deny :rule/reason "r"})

(def ^:private event {:guard/phase :pre-tool :tool/name "Bash" :tool/input {:command "ls"}})

(defn pred-under-test [_event _spec] false)

(deftest a-var-registered-pred-follows-a-redefinition
  (let [k :pred/test-only-late-bound
        orig @#'pred-under-test]
    (try
      (gm/register-pred! k #'pred-under-test)
      (is (gm/known-pred? k))
      (is (false? (gm/matches? (rule-for k) event)))
      (alter-var-root #'pred-under-test (constantly (fn [_ _] true)))
      (testing "no re-registration: the registry reaches the new fn"
        (is (true? (gm/matches? (rule-for k) event))))
      (finally
        (alter-var-root #'pred-under-test (constantly orig))
        (gm/unregister-pred! k)))))

(deftest the-real-register-preds-path-is-late-bound
  (let [k :pred/input-lines-over
        orig @#'size/pred-input-lines-over
        rule (rule-for k)
        ev   {:tool/input {:content "a\nb\nc"}}
        rule (assoc-in rule [:rule/match :match/input-lines-over]
                       {:content {:over 1 :of :value}})]
    (try
      (size/register-preds!)
      (is (true? (gm/matches? rule ev)))
      (alter-var-root #'size/pred-input-lines-over (constantly (fn [_ _] false)))
      (is (false? (gm/matches? rule ev))
          "a reloaded pred fn is dispatched without register-preds! running again")
      (finally
        (alter-var-root #'size/pred-input-lines-over (constantly orig))
        (size/register-preds!)))))

(deftest unknown-predicates-are-unchanged
  (is (gm/known-pred? nil))
  (is (not (gm/known-pred? :pred/late-never-registered)))
  (let [ex (try (gm/matches? (rule-for :pred/late-never-registered) event)
                (catch Exception e e))]
    (is (= :guard/unknown-predicate (:error (ex-data ex))))))

(deftest every-shipped-registration-holds-a-var
  (let [shipped [:pred/argv-match :pred/argv-head :pred/input-kv :pred/input-path
                 :pred/input-kv-re :pred/input-path-exists :pred/shell-writes-path
                 :pred/shell-reads-path :pred/shell-prints-path :pred/shell-prints-env
                 :pred/eval-calls :pred/live-nrepl-test-or-reload
                 :pred/unscoped-process-kill :pred/argv-in-cwd
                 :pred/and :pred/or :pred/not
                 :pred/input-lines-over :pred/md-content-write
                 :pred/closed-source-leak :pred/pass-store-access
                 :pred/pass-value-print :pred/env-dump
                 :pred/shell-reads-credential :pred/input-credential-path]
        ;; the namespaces register at load; re-run the builtin ones in case a
        ;; sibling test replaced a key
        _ (gm/register-builtin-preds!)
        _ (size/register-preds!)
        _ (require 'hive-guard.core.pred.md-index 'hive-guard.core.pred.closed-source
                   'hive-guard.core.pred.secrets)
        _ ((requiring-resolve 'hive-guard.core.pred.md-index/register-preds!))
        _ ((requiring-resolve 'hive-guard.core.pred.closed-source/register-preds!))
        _ ((requiring-resolve 'hive-guard.core.pred.secrets/register-preds!))
        held  @@#'gm/preds]
    (doseq [k shipped]
      (is (var? (get held k)) (str k " is registered as a bare fn value")))
    (is (gm/head-preds-intact?))))
