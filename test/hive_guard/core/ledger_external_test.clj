(ns hive-guard.core.ledger-external-test
  "Unjudged events and EXTERNAL appends (a hook process writing the same
   file). Ported from hive-knowledge.guard.ledger-test on hive-knowledge
   staging: 2b651a7 (unjudged counter), 03ce092 (external appends visible
   live), 3a81f66 (bounded incremental tail), fc5ef3d (own writes not
   counted twice), c3ff499 (oversized external rotation)."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.generators :as gen]
            [hive-test.trifecta :refer [deftrifecta]]
            [hive-guard.core.ledger :as gl]))

(defn- tmp-path []
  (str (System/getProperty "java.io.tmpdir")
       "/guard-core-ledger-ext-test-" (System/nanoTime) ".ednl"))

(defn- entry [rule shadowed?]
  {:rule-id rule :shadowed? shadowed? :tool "Bash" :harness :mcp})

(deftest an-external-unjudged-line-survives-reopen
  (let [p (tmp-path)]
    (try
      (spit p (str (pr-str {:rule-id :guard/unjudged :reason "nREPL unreachable"
                            :tool "Bash" :at 1720000000000}) "\n"))
      (let [l (gl/file-ledger p)]
        (try
          (is (= 1 (:unjudged (gl/tallies l))))
          (is (= 0 (:denied (gl/tallies l))))
          (is (= 1 (get-in (gl/tallies l) [:by-rule :guard/unjudged])))
          (gl/record! l (entry :guard/a false))
          (is (= 1 (:denied (gl/tallies l))))
          (finally (gl/close! l))))
      (finally (io/delete-file (io/file p) true)))))

(defn unjudged-tallies
  "Reopen a ledger seeded by an external EDN line and project its counters."
  [entry]
  (let [p (tmp-path)]
    (try
      (spit p (str (pr-str entry) "\n"))
      (let [l (gl/file-ledger p)]
        (try
          (select-keys (gl/tallies l) [:unjudged :denied :shadowed :by-rule])
          (finally (gl/close! l))))
      (finally (io/delete-file (io/file p) true)))))

(deftrifecta external-unjudged-is-not-denied
  hive-guard.core.ledger-external-test/unjudged-tallies
  {:golden-path "test/golden/guard/unjudged-ledger.edn"
   :cases {:unjudged {:rule-id :guard/unjudged :reason "timeout" :tool "Bash" :at 10}
           :denied {:rule-id :guard/deny :tool "Bash" :at 11}
           :shadowed {:rule-id :guard/deny :shadowed? true :at 12}}
   :gen (gen/fmap (fn [at] {:rule-id :guard/unjudged :reason "timeout" :tool "Bash" :at at})
                  (gen/choose 1 999999))
   :pred (fn [t] (and (= 1 (+ (:unjudged t) (:denied t) (:shadowed t)))
                      (= 1 (get (:by-rule t) (first (keys (:by-rule t)))))))
   :num-tests 25
   :mutations [["count-as-denied" (fn [_] {:unjudged 0 :denied 1 :shadowed 0 :by-rule {}})]
               ["count-nothing" (fn [_] {:unjudged 0 :denied 0 :shadowed 0 :by-rule {}})]]})

(deftest external-append-visible-without-restarting-guard
  (doseq [fmt [:edn :jsonl]]
    (testing (str "ledger format " fmt)
      (let [p (tmp-path)
            l (gl/file-ledger p {:format fmt})]
        (try
          (is (= 0 (:unjudged (gl/tallies l))))
          (spit p (str (pr-str {:rule-id :guard/unjudged :reason "nREPL down"
                                :tool "Bash" :at 1720000000000}) "\n") :append true)
          (is (= 1 (:unjudged (gl/tallies l))))
          (is (= 0 (:denied (gl/tallies l))))
          (finally (gl/close! l) (io/delete-file (io/file p) true)))))))

(deftest own-writes-are-not-counted-twice
  (let [p (tmp-path)
        l (gl/file-ledger p)]
    (try
      (gl/record! l {:rule-id :guard/unjudged :tool "Bash"})
      (gl/close! l)
      (is (= 1 (:unjudged (gl/tallies l)))
          "an unjudged event this ledger wrote is not re-read as external")
      (finally (io/delete-file (io/file p) true)))))

(deftest external-append-rotates-and-remains-counted
  (let [p (tmp-path)
        l (gl/file-ledger p)
        line (str (pr-str {:rule-id :guard/unjudged :reason "down" :at 42}) "\n")]
    (try
      (spit p (apply str (repeat 200000 line)) :append true)
      (let [before (gl/tallies l)]
        (is (pos? (:unjudged before)))
        (is (< (.length (io/file p)) (* 8 1024 1024))
            "an external hook append obeys rotation at the next tally")
        (is (= before (gl/tallies l)) "a second status must not double-count")
        (spit p line :append true)
        (gl/record! l (entry :guard/deny false))
        (gl/close! l)
        (is (= (inc (:unjudged before)) (:unjudged (gl/tallies l)))))
      (is (= 1 (:denied (gl/tallies l))))
      (finally (gl/close! l)
               (io/delete-file (io/file p) true)
               (io/delete-file (io/file (str p ".1")) true)))))
