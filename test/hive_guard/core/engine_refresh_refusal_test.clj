;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.engine-refresh-refusal-test
  "GUARD-REFRESH-EMPTY.

   Seen live 2026-10-20: a refresh! returned :loaded 0 and left the guard
   enforcing nothing until a retry restored 172 rules. A refresh that reads
   nothing (a store timeout answering empty, a source that throws) must never
   replace a non-empty rule set. It keeps the current set and its report says
   it refused, and why."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-spi.guard.ports :as gp]
            [hive-guard.core.engine :as engine]))

(defn- rule [id]
  {:rule/id id :rule/phases #{:pre-tool} :rule/match {}
   :rule/verdict :warn :rule/reason "r"})

(defn- switchable-source
  "A source whose next load is whatever `behaviour*` holds: a vector of rules,
   or :throw."
  [id behaviour*]
  (reify gp/IGuardRuleSource
    (source-id [_] id)
    (load-rules [_]
      (let [b @behaviour*]
        (if (= :throw b)
          (throw (ex-info "store timeout" {:error :guard/source-unavailable}))
          b)))))

(defn- ids [g] (mapv :rule/id (gp/rules g)))

(deftest an-empty-load-does-not-replace-a-non-empty-rule-set
  (let [b*  (atom [(rule :t/a) (rule :t/b)])
        g   (engine/make-guard [(switchable-source :source/s b*)])
        _   (is (= [:t/a :t/b] (ids g)))
        _   (reset! b* [])
        res (gp/refresh! g)]
    (testing "the current set stands"
      (is (= [:t/a :t/b] (ids g)))
      (is (= 2 (:loaded res))))
    (testing "the report says it refused, and why"
      (is (true? (:refused? res)))
      (is (= :empty-load (:refused-reason res)))
      (is (true? (:kept-previous? res)))
      (is (= 2 (:previous res)))
      (is (= 0 (:candidate res))))))

(deftest a-throwing-source-does-not-replace-a-non-empty-rule-set
  (let [b*  (atom [(rule :t/a)])
        g   (engine/make-guard [(switchable-source :source/s b*)])
        _   (reset! b* :throw)
        res (gp/refresh! g)]
    (is (= [:t/a] (ids g)))
    (is (= 1 (:loaded res)))
    (is (true? (:refused? res)))
    (is (= :source-failed (:refused-reason res)))
    (is (= [:source/s] (:failed-sources res)))
    (is (true? (:kept-previous? res)))))

(deftest one-failing-source-among-several-does-not-shrink-the-rule-set
  (testing "the failed source's rules are not silently dropped"
    (let [a* (atom [(rule :t/a)])
          b* (atom [(rule :t/b)])
          g  (engine/make-guard [(switchable-source :source/a a*)
                                 (switchable-source :source/b b*)])
          _  (is (= [:t/a :t/b] (ids g)))
          _  (reset! b* :throw)
          res (gp/refresh! g)]
      (is (= [:t/a :t/b] (ids g)))
      (is (true? (:refused? res)))
      (is (= :source-failed (:refused-reason res)))
      (is (= [:source/b] (:failed-sources res))))))

(deftest a-failed-source-is-named-with-its-elapsed-time-and-reason
  (testing "GUARD-REFRESH-EMPTY-LOAD: 'could not look' says which source, how long it took and why"
    (let [b*  (atom [(rule :t/a)])
          g   (engine/make-guard [(switchable-source :source/s b*)])
          _   (reset! b* :throw)
          res (gp/refresh! g)
          [f & more] (:source-failures res)]
      (is (nil? more))
      (is (= :source/s (:source-id f)))
      (is (nat-int? (:elapsed-ms f)))
      (is (= :guard/source-unavailable (:reason f)))
      (is (not (contains? f :failed?)))
      (is (= #{:source/s} (set (keys (:elapsed-ms res))))))))

(deftest a-normal-refresh-still-replaces-the-set
  (let [b*  (atom [(rule :t/a)])
        g   (engine/make-guard [(switchable-source :source/s b*)])
        _   (reset! b* [(rule :t/b) (rule :t/c)])
        res (gp/refresh! g)]
    (is (= [:t/b :t/c] (ids g)))
    (is (= 2 (:loaded res)))
    (is (not (:refused? res)))
    (is (not (:kept-previous? res)))
    (is (= [:source/s] (:sources res)))))

(deftest a-successful-refresh-reports-each-source-elapsed-time
  (let [b*  (atom [(rule :t/a)])
        g   (engine/make-guard [(switchable-source :source/s b*)])
        res (gp/refresh! g)]
    (is (nat-int? (get-in res [:elapsed-ms :source/s])))
    (is (= [] (:failed-sources res)))))

(deftest an-empty-guard-may-load-empty
  (testing "nothing to protect: an empty load into an empty guard is not a refusal"
    (let [b*  (atom [])
          g   (engine/make-guard [(switchable-source :source/s b*)])
          res (gp/refresh! g)]
      (is (= [] (ids g)))
      (is (= 0 (:loaded res)))
      (is (not (:refused? res))))))

(deftest a-recovered-source-re-arms-after-a-refusal
  (let [b* (atom [(rule :t/a)])
        g  (engine/make-guard [(switchable-source :source/s b*)])]
    (reset! b* [])
    (is (true? (:refused? (gp/refresh! g))))
    (reset! b* [(rule :t/z)])
    (let [res (gp/refresh! g)]
      (is (not (:refused? res)))
      (is (= [:t/z] (ids g))))))
