;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.engine-reseat-test
  "`engine/reseat` across a namespace MOVE, not only a reload.

   The live coordinator held a guard built by the engine's previous home,
   `hive_knowledge.guard.engine.DefaultGuard`, after the engine moved to
   `hive-guard.core.engine`. Same record name, same fields, another package.
   `reseat` compared fully qualified class names, so it never re-seated that
   guard, and every decision kept running through the orphaned
   `hive-knowledge.guard.match/matches?` and ITS predicate table: the scoped
   `:pred/ai-attribution` and the new `:pred/ai-attribution-pattern` were
   registered in `hive-guard.core.match/preds`, which that guard never read."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-spi.guard.ports :as gp]
            [hive-guard.core.engine :as engine]))

(defrecord DefaultGuard [sources rules-atom]
  ;; Stands in for a guard built by the engine's PREVIOUS namespace. Its
  ;; evaluate denies everything, so a guard that was NOT re-seated is visible.
  gp/IGuard
  (evaluate [_ _] {:guard/verdict :deny :guard/rule-id :test/legacy-engine})
  (rules [_] @rules-atom)
  (refresh! [_] {:loaded 0 :sources [] :dropped 0}))

(defrecord OtherGuard [sources rules-atom]
  gp/IGuard
  (evaluate [_ _] {:guard/verdict :deny})
  (rules [_] @rules-atom)
  (refresh! [_] {}))

(def ^:private echo-event
  {:guard/phase :pre-tool :guard/harness :claude-code
   :tool/name "Bash" :tool/input {:command "echo hello"}})

(deftest reseat-moves-a-guard-built-by-the-engines-previous-namespace
  (let [rules  (atom [])
        legacy (->DefaultGuard [:the-sources] rules)]
    (testing "precondition: the stand-in is a DefaultGuard of ANOTHER namespace"
      (is (= "DefaultGuard" (.getSimpleName (class legacy))))
      (is (not= (.getName (class legacy)) (.getName hive_guard.core.engine.DefaultGuard))))
    (let [g (engine/reseat legacy)]
      (is (instance? hive_guard.core.engine.DefaultGuard g)
          "a guard left on a moved engine namespace must be re-seated, or it judges with the old matcher and predicate table")
      (is (= [:the-sources] (:sources g)))
      (is (identical? rules (:rules-atom g)) "the rule set is shared, not copied")
      (is (= :allow (:guard/verdict (gp/evaluate g echo-event)))
          "the re-seated guard evaluates through the current engine"))))

(deftest reseat-leaves-other-guards-alone
  (let [current (engine/->DefaultGuard [] (atom []))
        other   (->OtherGuard [] (atom []))
        stub    (reify gp/IGuard
                  (evaluate [_ _] {:guard/verdict :allow})
                  (rules [_] [])
                  (refresh! [_] {}))]
    (is (nil? (engine/reseat nil)))
    (is (identical? current (engine/reseat current)))
    (is (identical? other (engine/reseat other))
        "same fields under another record name is not a DefaultGuard")
    (is (identical? stub (engine/reseat stub))
        "a stub guard is not a DefaultGuard and is never rebuilt")))
