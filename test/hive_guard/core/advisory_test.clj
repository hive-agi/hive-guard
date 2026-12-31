(ns hive-guard.core.advisory-test
  "Advisories are delivered once per session and rule; refusals every time.
   Stubs only: an inline rule source, a recording ledger and a fixed clock."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.core.advisory :as adv]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]))

(defrecord RecordingLedger [entries*]
  gl/IGuardLedger
  (record! [_ e] (swap! entries* conj e) nil)
  (tallies [_] (reduce gl/tally gl/empty-tallies @entries*))
  (close! [_] nil))

(defrecord ThrowingStore []
  adv/IAdvisoryStore
  (claim! [_ _ _] (throw (ex-info "store down" {}))))

(def rules
  [{:rule/id :t/deny-rm
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "rm -rf"}
    :rule/verdict :deny
    :rule/reason "no"}
   {:rule/id :t/ask-push
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "git push"}
    :rule/verdict :ask
    :rule/reason "push needs a yes"}
   {:rule/id :t/warn-grep
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "grep"}
    :rule/verdict :warn
    :rule/reason "prefer carto"}])

(defn- guard [] (engine/make-guard [(source/make-inline-source :source/t rules)]))

(defn- ev [cmd & {:as extra}]
  (merge {:guard/phase :pre-tool :guard/harness :claude-code :tool/name "Bash"
          :tool/input {:command cmd} :session/id "s-1"}
         extra))

(defn- runtime
  ([] (runtime {}))
  ([store-opts]
   (let [now* (atom 1000)]
     {:now* now*
      :rt   (rt/make-runtime {:mode :enforce}
                             {:ledger (->RecordingLedger (atom []))
                              :advisory-store (adv/make-store store-opts)
                              :clock #(deref now*)})})))

(deftest an-advisory-is-delivered-once-then-suppressed-for-the-same-session
  (let [{r :rt} (runtime) g (guard)
        [first-d second-d third-d] (repeatedly 3 #(rt/judge r g (ev "grep -r x src/")))]
    (is (= :warn (:guard/verdict first-d)))
    (is (= "prefer carto" (:guard/reason first-d)))
    (doseq [d [second-d third-d]]
      (is (= :allow (:guard/verdict d)))
      (is (true? (:guard/advisory-suppressed? d)))
      (is (= :warn (:guard/would-verdict d)))
      (is (= :t/warn-grep (:guard/rule-id d))))
    (is (= {:t/warn-grep 2} (:advisories-suppressed (rt/status r))))))

(deftest another-session-gets-its-own-delivery
  (let [{r :rt} (runtime) g (guard)]
    (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a")))))
    (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a" :session/id "s-2")))))
    (is (= :allow (:guard/verdict (rt/judge r g (ev "grep a" :session/id "s-2")))))
    (testing "a subagent of the same session is its own context"
      (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a" :subagent/id "sub-9")))))
      (is (= :allow (:guard/verdict (rt/judge r g (ev "grep a" :subagent/id "sub-9"))))))
    (testing "a ling identity is its own context"
      (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a" :agent/id "ling-1"))))))))

(deftest refusals-and-asks-are-never-suppressed
  (let [{r :rt} (runtime) g (guard)]
    (dotimes [_ 5]
      (let [d (rt/judge r g (ev "rm -rf /tmp/x"))]
        (is (= :deny (:guard/verdict d)))
        (is (not (:guard/advisory-suppressed? d)))))
    (dotimes [_ 5]
      (is (= :ask (:guard/verdict (rt/judge r g (ev "git push origin x"))))))
    (is (empty? (:advisories-suppressed (rt/status r))))))

(deftest changed-text-re-delivers
  (let [store (adv/make-store)
        d1 {:guard/verdict :warn :guard/reason "v1" :guard/rule-id :t/r}
        d2 (assoc d1 :guard/reason "v2")
        e  (ev "x")]
    (is (= d1 (adv/dedupe store d1 e 0)))
    (is (= :allow (:guard/verdict (adv/dedupe store d1 e 1))))
    (is (= d2 (adv/dedupe store d2 e 2)))))

(deftest what-is-not-deduplicated
  (let [store (adv/make-store)
        warn  {:guard/verdict :warn :guard/reason "r" :guard/rule-id :t/r}]
    (testing "no session id"
      (let [e (dissoc (ev "x") :session/id)]
        (is (= warn (adv/dedupe store warn e 0)))
        (is (= warn (adv/dedupe store warn e 1)))))
    (testing "a non-tool phase"
      (let [e {:guard/phase :subagent-start :guard/harness :claude-code :session/id "s-1"}]
        (is (= warn (adv/dedupe store warn e 0)))
        (is (= warn (adv/dedupe store warn e 1)))))
    (testing "no rule id"
      (let [d (dissoc warn :guard/rule-id)]
        (is (= d (adv/dedupe store d (ev "x") 0)))
        (is (= d (adv/dedupe store d (ev "x") 1)))))
    (testing "a nil store or a store that throws delivers"
      (is (= warn (adv/dedupe nil warn (ev "x") 0)))
      (is (= warn (adv/dedupe (->ThrowingStore) warn (ev "x") 0)))
      (is (= warn (adv/dedupe (->ThrowingStore) warn (ev "x") 1))))))

(deftest the-window-expires-and-the-store-is-bounded
  (let [{r :rt now* :now*} (runtime {:ttl-ms 100 :max-entries 3}) g (guard)]
    (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a")))))
    (is (= :allow (:guard/verdict (rt/judge r g (ev "grep a")))))
    (swap! now* + 100)
    (is (= :warn (:guard/verdict (rt/judge r g (ev "grep a"))))
        "past the TTL the advisory is delivered again")
    (doseq [s ["a" "b" "c" "d" "e"]]
      (swap! now* inc)
      (rt/judge r g (ev "grep a" :session/id s)))
    (is (<= (:advisory-keys (rt/status r)) 3))))

(deftest admit-is-pure-and-evicts-the-oldest
  (let [opts {:ttl-ms 1000 :max-entries 2}
        s1 (:seen (adv/admit {} :a 1 opts))
        s2 (:seen (adv/admit s1 :b 2 opts))
        {:keys [emit? seen]} (adv/admit s2 :c 3 opts)]
    (is emit?)
    (is (= #{:b :c} (set (keys seen))))
    (is (false? (:emit? (adv/admit seen :b 4 opts))))
    (is (= s2 (:seen (adv/admit s2 :a 5 opts))) "a fresh key leaves seen unchanged")))
