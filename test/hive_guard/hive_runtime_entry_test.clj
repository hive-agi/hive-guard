;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.hive-runtime-entry-test
  "The memory entry carries the rule TWICE: as prose an operator reads, and as a
   fenced ```guard-rule block that fires. Only the fenced block executes, so the
   two must never disagree \u2014 a prose edit that left the block behind would
   make the entry describe a policy it does not enforce.

   This is the same drift gate hive-knowledge runs for
   `regex_pattern_rules.edn` (rule_copy_drift_test), done here as a pure read so
   it needs no live coordinator."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.examples :as gx]))

(def ^:private fence #"(?s)```guard-rule\s*\n(.*?)```")

(defn- resource [p]
  (some-> (io/resource p) slurp))

(def entry-text (resource "hive_guard/rules/hive_runtime.entry.md"))
(def artifact   (edn/read-string (resource "hive_guard/rules/hive_runtime.edn")))

(deftest the-entry-carries-exactly-one-fenced-block
  (is (string? entry-text) "the entry markdown is missing")
  (is (= 1 (count (re-seq fence (or entry-text ""))))))

(deftest the-fenced-block-is-the-tested-artifact
  (testing "same rules, same order, same examples"
    (let [from-entry (edn/read-string (second (re-find fence entry-text)))]
      (is (= (mapv :rule/id artifact) (mapv :rule/id from-entry)))
      (is (= 1 (count from-entry)))
      (testing "every rule field is byte-identical"
        (is (= artifact from-entry))))))

(deftest the-fenced-block-passes-its-own-oracle
  (let [from-entry (edn/read-string (second (re-find fence entry-text)))
        report     (gx/audit from-entry)]
    (is (= [] (:failed report)) (pr-str (:results report)))
    (is (= 1 (:ok report)))))

(deftest the-prose-names-the-limits-it-cannot-enforce
  (testing "the fail-open cases are disclosed, not hidden"
    (doseq [phrase ["FOO=1 hive-mcp" "$VAR" "ssh host" "xargs" "hive-guard-shapes"]]
      (is (str/includes? entry-text phrase) (str "entry must state: " phrase)))))
