;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.hive-runtime-test
  "Proves :guard/no-shared-hive-runtime-mutation against its own oracle, the way
   every deny rule in this repo is proved: the rule's :rule/examples over the
   REAL engine (hive-guard.core.match through hive-guard.core.examples/audit),
   plus the shared benign over-reach corpus.

   PURE. Nothing here runs a shell, starts a process or touches a port: the
   protected command strings are inert data, judged only by the matcher's own
   tokenizer."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as match]))

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/hive_runtime.edn"))))

(def rule
  (first rules))

(defn- judged
  "[fired?] for `example` under `rule`, the way examples.clj judges it."
  [example]
  (let [event (gx/example->event rule example)]
    (binding [match/*faults* (java.util.ArrayList.)]
      (let [fired? (gx/fires? rule event)
            fault  (first match/*faults*)]
        (when fault (throw (ex-info (match/fault-reason fault) {:fault fault})))
        fired?))))

(deftest the-candidate-is-one-rule-and-needs-no-new-predicate
  (is (= [:guard/no-shared-hive-runtime-mutation] (mapv :rule/id rules)))
  (is (= :deny (:rule/verdict rule)))
  (is (= #{:pre-tool} (:rule/phases rule)))
  (testing "every predicate it names is already registered"
    (is (match/evaluable? rule) (pr-str (match/registered-preds)))
    (is (contains? (match/registered-preds) :pred/argv-match))))

(deftest every-fire-example-fires-and-names-its-command
  (doseq [ex (:fires (:rule/examples rule))]
    (is (true? (judged ex))
        (str "MUST FIRE but passed: " (pr-str (get-in ex [:tool/input :command]))))))

(deftest every-pass-example-passes-and-names-its-command
  (doseq [ex (:passes (:rule/examples rule))]
    (is (false? (judged ex))
        (str "MUST PASS but fired: " (pr-str (get-in ex [:tool/input :command]))))))

(deftest the-oracle-audit-admits-the-rule
  (testing "no failure of any check, and no over-reach into the benign corpus"
    (let [report (gx/audit rules)]
      (is (= [] (:failed report)) (pr-str (:results report)))
      (is (= 1 (:ok report)))
      (is (= [] (:unexampled report))))))

(deftest the-example-counts-are-what-the-report-claims
  (is (= 22 (count (:fires (:rule/examples rule)))))
  (is (= 32 (count (:passes (:rule/examples rule))))))

(deftest an-emptied-input-never-fires
  (testing "the rule judges the input, not the tool name"
    (doseq [ex (:fires (:rule/examples rule))]
      (is (false? (judged (assoc ex :tool/input {})))
          (pr-str (:tool/name ex))))))
