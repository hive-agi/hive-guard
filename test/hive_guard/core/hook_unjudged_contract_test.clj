(ns hive-guard.core.hook-unjudged-contract-test
  "The CONTRACT between the generated Claude Code hook and this ledger.

   The hook (hive-claude, resources/hive_claude/guard/hook_ledger.bb) is a bb
   process with no access to this namespace. Whenever it allows a call because
   the guard could not answer, it appends one EDN line to the ledger file:

     {:rule-id :guard/unjudged :reason <string> :at <epoch-ms>
      :tool <string>? :event <string>?}

   `:tool` and `:event` are absent when the payload itself was unreadable.
   This test pins the READ side of that format: every such line a hook can
   write is tallied as :unjudged (never :denied), shows under
   [:by-rule :guard/unjudged], and costs no :unreadable, so \"the guard was
   down for N calls\" stays answerable from `guard status` after the fact.
   The lines below are the ones hive-claude's own golden
   (test/golden/guard/hook-unjudged-record.edn) records."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.generators :as gen]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-test.trifecta :refer [deftrifecta]]))

(defn- tmp-path []
  (str (System/getProperty "java.io.tmpdir")
       "/guard-hook-contract-test-" (System/nanoTime) ".ednl"))

(def hook-lines
  "One record per fail-open the hook records, exactly as it prints them."
  [{:rule-id :guard/unjudged :reason ":remote-threw boom" :at 42 :tool "Edit"}
   {:rule-id :guard/unjudged :reason "7910: unreachable: Connection refused"
    :at 42 :tool "Bash" :event "PreToolUse"}
   {:rule-id :guard/unjudged :reason "unreadable payload" :at 42}])

(defn hook-appended-tallies
  "Tallies of a live ledger after a separate process appends `records` the way
   the hook does (one `prn-str` line each, to a file the ledger already holds
   open). Totals only: the part `guard status` reports."
  [records]
  (let [p (tmp-path)
        l (gl/file-ledger p)]
    (try
      (doseq [r records]
        (spit p (prn-str r) :append true))
      (select-keys (gl/tallies l) [:unjudged :denied :shadowed :unreadable :by-rule])
      (finally (gl/close! l)
               (io/delete-file (io/file p) true)))))

(def ^:private record-gen
  (gen/fmap (fn [[reason at tool event]]
              (cond-> {:rule-id :guard/unjudged :reason reason :at at}
                tool  (assoc :tool tool)
                event (assoc :event event)))
            (gen/tuple (gen/not-empty gen/string-alphanumeric)
                       (gen/choose 1 999999999)
                       (gen/one-of [(gen/return nil) (gen/elements ["Bash" "Edit" "Write"])])
                       (gen/one-of [(gen/return nil) (gen/return "PreToolUse")]))))

(deftrifecta hook-lines-are-tallied-as-unjudged
  hive-guard.core.hook-unjudged-contract-test/hook-appended-tallies
  {:golden-path "test/golden/guard/hook-unjudged-contract.edn"
   :cases {:every-fail-open hook-lines
           :unreadable-payload-only [(nth hook-lines 2)]
           :nothing []}
   :gen (gen/vector record-gen 1 12)
   :pred (fn [t] (and (pos? (:unjudged t))
                      (zero? (:denied t))
                      (zero? (:shadowed t))
                      (zero? (:unreadable t))
                      (= (:unjudged t) (get-in t [:by-rule :guard/unjudged]))))
   :num-tests 25
   :mutations [["count-as-denied" (fn [rs] {:unjudged 0 :denied (count rs) :shadowed 0
                                            :unreadable 0 :by-rule {}})]
               ["count-nothing" (fn [_] {:unjudged 0 :denied 0 :shadowed 0
                                         :unreadable 0 :by-rule {}})]]})

(deftest runtime-status-reports-hook-downtime-beside-denied
  (testing "the status a host serves carries the hook's unjudged count"
    (let [p (tmp-path)
          r (rt/make-runtime {:ledger-path p})]
      (try
        (is (= 0 (:unjudged (:ledger (rt/status r)))))
        (doseq [line hook-lines]
          (spit p (prn-str line) :append true))
        (let [t (:ledger (rt/status r))]
          (is (= 3 (:unjudged t)))
          (is (= 0 (:denied t)))
          (is (= 3 (get-in t [:by-rule :guard/unjudged]))))
        (finally (rt/close! r)
                 (io/delete-file (io/file p) true))))))

(deftest a-clipped-long-reason-and-a-torn-last-line-do-not-hide-the-rest
  (let [p (tmp-path)
        l (gl/file-ledger p)
        long-reason (apply str (repeat 512 "x"))]
    (try
      (spit p (prn-str {:rule-id :guard/unjudged :reason long-reason :at 1 :tool "Bash"})
            :append true)
      (spit p "{:rule-id :guard/unjudged :reas" :append true)
      (is (= 1 (:unjudged (gl/tallies l)))
          "a hook killed mid-append leaves an unterminated line that is not counted yet")
      (spit p (str "n \"half\" :at 2}\n") :append true)
      (is (= 2 (:unjudged (gl/tallies l)))
          "once its newline lands the completed line is counted, exactly once")
      (finally (gl/close! l)
               (io/delete-file (io/file p) true)))))
