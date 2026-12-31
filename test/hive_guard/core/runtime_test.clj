(ns hive-guard.core.runtime-test
  "Modes, the unjudged-allow counter and the ledger, with no host.

   The equivalence test runs ONE event stream through (a) the pre-step-5
   apply-mode, kept here verbatim as the oracle, (b) a runtime built from the
   legacy-shaped addon config and (c) one built from the plain config, and
   requires identical verdicts and identical ledger entries in both modes.
   Stubs only: an inline rule source and a recording ledger."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.mode :as mode]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]
            [hive-spi.guard.ports :as gp]
            [hive-guard.fail-closed]))

(defrecord RecordingLedger [entries*]
  gl/IGuardLedger
  (record! [_ e] (swap! entries* conj e) nil)
  (tallies [_] (reduce gl/tally gl/empty-tallies @entries*))
  (close! [_] nil))

(defn- recording [] (->RecordingLedger (atom [])))

(defrecord ThrowingGuard []
  gp/IGuard
  (evaluate [_ _] (throw (ex-info "boom" {})))
  (rules [_] [])
  (refresh! [_] {}))

(def rules
  [{:rule/id :t/deny-rm
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "rm -rf"}
    :rule/verdict :deny
    :rule/reason "no"}
   {:rule/id :t/warn-grep
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "grep"}
    :rule/verdict :warn
    :rule/reason "prefer carto"}])

(defn- guard [] (engine/make-guard [(source/make-inline-source :source/t rules)]))

(defn- ev [cmd & {:as extra}]
  (merge {:guard/phase :pre-tool :guard/harness :mcp :tool/name "Bash"
          :tool/input {:command cmd}}
         extra))

(def events
  [(ev "rm -rf /")
   (ev "grep -r x src/")
   (ev "ls")
   (ev "rm -rf /tmp/x" :agent/id "ling-7" :agent/id-source :transport
       :agent/claimed-id "coordinator")
   (ev "rm -rf ." :agent/id "ling-9" :agent/id-source :args :agent/claimed-id "ling-9")
   {:guard/phase :stop :guard/harness :mcp}])

;;; The pre-step-5 hive-knowledge.guard.addon/apply-mode, minus its atoms:
;;; the ORACLE the new path must reproduce.
(defn- old-apply-mode [mode* shadowed* ledger decision event]
  (if (= :deny (:guard/verdict decision))
    (let [shadow? (= :shadow mode*)]
      (when shadow?
        (swap! shadowed* update (:guard/rule-id decision) (fnil inc 0)))
      (gl/record! ledger (gl/ledger-entry decision event shadow?))
      (if shadow?
        (assoc decision :guard/verdict :allow :guard/shadowed? true
               :guard/would-verdict :deny)
        decision))
    decision))

(defn- run-old [m]
  (let [g (guard) shadowed* (atom {}) l (recording)]
    {:decisions (mapv #(old-apply-mode m shadowed* l
                                       (assoc (gp/evaluate g %) :guard/enforcing? true) %)
                      events)
     :entries   @(:entries* l)
     :shadowed  @shadowed*}))

(defn- run-new [config]
  (let [g (guard) l (recording) r (rt/make-runtime config {:ledger l})]
    {:decisions (mapv #(rt/judge r g %) events)
     :entries   @(:entries* l)
     :shadowed  (:shadowed (rt/status r))}))

(deftest shadow-and-enforce-verdicts-are-unchanged-under-old-and-new-config
  (doseq [m [:shadow :enforce]]
    (testing (str m)
      (let [old    (run-old m)
            legacy (run-new {:mode m :ledger-path false})
            plain  (run-new {:guard/mode m :guard/ledger false})]
        (is (= old legacy) "legacy-shaped config reproduces the old addon exactly")
        (is (= old plain) "plain config reproduces it too")
        (is (= 3 (count (:entries old))) "every deny is recorded, in both modes")
        (if (= :shadow m)
          (is (= [:allow :warn :allow :allow :allow :allow]
                 (mapv :guard/verdict (:decisions old))))
          (is (= [:deny :warn :allow :deny :deny :allow]
                 (mapv :guard/verdict (:decisions old)))))))))

(deftest the-mode-defaults-to-shadow-and-unknown-modes-throw
  (is (= :shadow (rt/mode (rt/make-runtime {} {:ledger (recording)}))))
  (is (= :shadow (rt/mode (rt/make-runtime {:mode nil} {:ledger (recording)}))))
  (doseq [bad [:enforcing :off "enforce"]]
    (is (= :guard/invalid-mode
           (:error (ex-data (try (rt/make-runtime {:mode bad} {:ledger (recording)})
                                 (catch Exception e e))))))
    (is (= :guard/invalid-mode
           (:error (ex-data (try (rt/set-mode! (rt/make-runtime {} {:ledger (recording)}) bad)
                                 (catch Exception e e))))))))

(deftest unjudged-allows-are-stamped-and-counted
  (let [r (rt/make-runtime {:mode :enforce} {:ledger (recording)})]
    (is (= {:guard/verdict :allow :guard/enforcing? false :guard/gap :no-guard}
           (rt/judge r nil (ev "rm -rf /"))))
    (testing "a guard that THROWS fails CLOSED: the event is counted AND the call refused"
      (let [d (rt/judge r (->ThrowingGuard) (ev "ls"))]
        (is (= :deny (:guard/verdict d)))
        (is (= :guard/error (:guard/rule-id d)))
        (is (true? (:guard/fail-closed? d)))
        (is (= hive-guard.fail-closed/decision d)
            "the refusal is the one constant, so nothing on the error path ran a rule or a projection")))
    ;; :evaluation-failed is still the gap reason: the failure is COUNTED, it just
    ;; no longer reads as permission.
    (is (= {:no-guard 1 :evaluation-failed 1} (:gaps (rt/status r))))
    (is (= :undecodable-event (:guard/gap (rt/gap! r :undecodable-event nil))))
    (is (= 1 (get-in (rt/status r) [:gaps :undecodable-event])))))

(deftest two-runtimes-do-not-share-counters
  (let [a (rt/make-runtime {:mode :shadow} {:ledger (recording)})
        b (rt/make-runtime {:mode :shadow} {:ledger (recording)})]
    (rt/judge a (guard) (ev "rm -rf /"))
    (is (= {:t/deny-rm 1} (:shadowed (rt/status a))))
    (is (= {} (:shadowed (rt/status b))))))

(deftest normalize-config-reads-both-shapes
  (is (= {:mode :shadow :ledger {:enabled? true :path nil :format :edn}}
         (mode/normalize-config nil)))
  (is (= {:mode :enforce :ledger {:enabled? true :path "/x" :format :edn}}
         (mode/normalize-config {:mode :enforce :ledger-path "/x"})))
  (is (= {:mode :enforce :ledger {:enabled? true :path "/x" :format :jsonl}}
         (mode/normalize-config {:guard/mode :enforce
                                 :guard/ledger {:path "/x" :format :jsonl}})))
  (is (= :enforce (:mode (mode/normalize-config {:mode :shadow :guard/mode :enforce})))
      "the plain key wins")
  (is (false? (get-in (mode/normalize-config {:ledger-path false}) [:ledger :enabled?]))))

(deftest a-plain-config-file-drives-a-standalone-runtime-and-its-file-ledger
  (let [dir  (str (System/getProperty "java.io.tmpdir") "/guard-rt-" (System/nanoTime))
        cfg  (str dir "/guard.edn")
        path (str dir "/ledger.jsonl")]
    (try
      (io/make-parents cfg)
      (spit cfg (pr-str {:guard/mode :enforce :guard/ledger {:path path :format :jsonl}}))
      (let [r (rt/make-runtime (mode/read-config-file cfg))]
        (is (= :deny (:guard/verdict (rt/judge r (guard) (ev "rm -rf /")))))
        (rt/close! r)
        (is (= {:t/deny-rm 1} (:by-rule (gl/tallies (gl/file-ledger path))))))
      (is (= :shadow (:mode (mode/read-config-file (str dir "/absent.edn")))))
      (finally (run! #(io/delete-file (io/file %) true) [cfg path dir])))))
