(ns hive-guard.core.runtime-staging-port-test
  "Behaviour hive-knowledge staging added to guard/addon.clj after the step-5
   branch point, ported into hive-guard.core.{mode,runtime}:
     531eb8b  :ask is a blocking verdict: recorded in both modes, and in
              :shadow downgraded with :guard/would-verdict :ask.
     2b651a7  a gap keeps a diagnostic record (rule id and tool when known).
     3a81f66  the gap-record ring and each record field are bounded.
     03ce092  status names the ledger path being appended to; nil once closed."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.mode :as mode]
            [hive-guard.core.runtime :as rt]
            [hive-spi.guard.ports :as gp]))

(defn- recording-ledger []
  (let [entries (atom [])]
    [entries
     (reify gl/IGuardLedger
       (record! [_ e] (swap! entries conj e) nil)
       (tallies [_] gl/empty-tallies)
       (close! [_] nil))]))

(def ^:private ask-decision
  {:guard/verdict :ask :guard/rule-id :t/ask-push :guard/reason "confirm push"})

(deftest an-ask-is-recorded-and-shadowed-like-a-deny
  (testing "pure"
    (let [{:keys [decision ledger-entry shadowed]}
          (mode/apply-mode :shadow (fn [d _ s?] {:rule-id (:guard/rule-id d) :shadowed? s?})
                           ask-decision {})]
      (is (= :allow (:guard/verdict decision)))
      (is (= :ask (:guard/would-verdict decision)))
      (is (= :t/ask-push shadowed))
      (is (= {:rule-id :t/ask-push :shadowed? true} ledger-entry))))
  (testing "enforce keeps the ask and records it"
    (let [[entries l] (recording-ledger)
          r (rt/make-runtime {:mode :enforce} {:ledger l})]
      (is (= :ask (:guard/verdict (rt/apply-mode! r ask-decision {}))))
      (is (= [:t/ask-push] (map :rule-id @entries))))))

(deftest a-failing-rule-is-named-in-the-gap-record
  (let [[_ l] (recording-ledger)
        r (rt/make-runtime {} {:ledger l :clock (constantly 7)})
        g (reify gp/IGuard
            (evaluate [_ _]
              (throw (ex-info "boom" {:rule/id :t/broken}))))
        d (rt/evaluate r g {:tool/name "Bash"})]
    (is (= :deny (:guard/verdict d)) "a throwing rule FAILS CLOSED")
    (is (= :guard/error (:guard/rule-id d)))
    (is (= [{:kind :evaluation-failed :rule-id :t/broken :ex-message "boom"
             :tool "Bash" :at 7}]
           (:gap-records (rt/status r))))))

(deftest gap-records-are-bounded
  (let [huge (apply str (repeat 5000 "x"))
        recs (reduce rt/append-gap-record [] (repeat 200 {:ex-message huge}))]
    (is (= rt/gap-record-limit (count recs)))
    (is (= rt/gap-field-limit (count (:ex-message (last recs)))))))

(deftest status-names-the-ledger-path-until-closed
  (let [p (str (System/getProperty "java.io.tmpdir") "/rt-port-" (System/nanoTime) ".ednl")
        r (rt/make-runtime {:ledger-path p})]
    (try
      (is (= p (:ledger-path (rt/status r))))
      (rt/close! r)
      (is (nil? (:ledger-path (rt/status r))))
      (finally (clojure.java.io/delete-file (clojure.java.io/file p) true)))))
