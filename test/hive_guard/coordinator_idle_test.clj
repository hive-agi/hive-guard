(ns hive-guard.coordinator-idle-test
  "`:guard/coordinator-no-idle-wait` through its ports: the ling roster is a
   stub (`static-roster`), the engine registry a stub resolve-fn. No
   with-redefs."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.coordinator-idle :as ci]
            [hive-guard.idle-wait :as iw]
            [clojure.edn]))

(def coord "coordinator:515727")

(def working-ling {:slave/id "kb-triage-a2" :slave/status :working :slave/parent coord})
(def idle-ling    {:slave/id "done-ling"    :slave/status :idle    :slave/parent coord})
(def other-coords {:slave/id "foreign"      :slave/status :working :slave/parent "coordinator:421168"})

(defn- ev
  "A :pre-tool GuardEvent."
  [harness agent-id tool input]
  (cond-> {:guard/phase :pre-tool :guard/harness harness
           :tool/name tool :tool/input input}
    agent-id (assoc :agent/id agent-id)))

(defn- judged?
  "Run the event through the enricher over `slaves`, then the predicate: what
   the engine does, minus the engine."
  [slaves event]
  (ci/pred-coordinator-idle-wait ((ci/enricher (ci/static-roster slaves)) event)
                                 (:rule/match ci/rule)))

;;; --- the classifier -------------------------------------------------------

(deftest pure-waits-are-recognised
  (doseq [cmd ["sleep 600" "timeout 660 sleep 600" "timeout -k 5 660 sleep 600"
               "sleep 300 && echo done" "nohup sleep 60 &" "cd /tmp; sleep 30"]]
    (is (iw/sleep-only? cmd) cmd)))

(deftest real-work-is-not-a-wait
  (doseq [cmd ["clojure -M:test" "sleep 5; clojure -M:test" "git status"
               "timeout 600 clojure -J-Xmx3g -M:test" "echo sleep 600" "" nil]]
    (is (not (iw/sleep-only? cmd)) (pr-str cmd))))

(deftest collect-and-monitor-waits
  (is (= :long-collect (iw/wait-kind "mcp__hive__swarm" {:command "collect" :timeout_ms 600000})))
  (is (= :long-collect (iw/wait-kind "ling-wave" {:command "collect" :timeout_ms "120000"})))
  (is (nil? (iw/wait-kind "mcp__hive__swarm" {:command "collect" :timeout_ms 5000})))
  (is (nil? (iw/wait-kind "mcp__hive__swarm" {:command "hivemind status"})))
  (is (= :monitor-sleep (iw/wait-kind "Monitor" {:command "while true; do sleep 30; done"})))
  (is (nil? (iw/wait-kind "Monitor" {:command "while true; do git fetch; sleep 30; done"}))))

(deftest a-collect-of-a-terminal-ling-is-management-not-a-wait
  (testing "collecting a finished ling's report is the management the rule asks for"
    (doseq [[label input expected]
            [["terminal ling, long timeout"     {:command "collect" :agent_id "done-ling" :timeout_ms 600000}    false]
             ["terminal ling, default timeout"  {:command "agent collect" :agent_id "done-ling"}               false]
             ["unknown ling, long timeout"      {:command "collect" :agent_id "gone-ling" :timeout_ms 600000}    false]
             ["agent-id spelling, terminal"     {:command "collect" :agent-id "done-ling" :timeout_ms 600000}    false]
             ["working ling, long timeout"      {:command "collect" :agent_id "kb-triage-a2" :timeout_ms 600000} true]
             ["no target, long timeout"         {:command "collect" :timeout_ms 600000}                        true]
             ["working ling, short poll"        {:command "collect" :agent_id "kb-triage-a2" :timeout_ms 5000}   false]]]
      (is (= expected (judged? [working-ling idle-ling] (ev :mcp coord "swarm" input))) label))))

(deftest a-loop-condition-is-judged-not-stripped
  (testing "a condition that runs a program is work: the documented Monitor use"
    (doseq [cmd ["until curl -sf localhost:8080/health; do sleep 5; done"
                 "while ! git ls-remote origin feat/x; do sleep 10; done"
                 "until test -f /tmp/done; do sleep 5; done"
                 "while [ ! -f /tmp/done ]; do sleep 5; done"
                 "while pgrep -f kaocha; do sleep 10; done"]]
      (is (nil? (iw/wait-kind "Monitor" {:command cmd})) cmd)
      (is (nil? (iw/wait-kind "Bash" {:command cmd})) cmd)))
  (testing "an inert condition is still scaffolding"
    (doseq [cmd ["while true; do sleep 30; done" "while :; do sleep 60; done"
                 "until false; do sleep 30; done" "while ! false; do sleep 5; done"]]
      (is (= :monitor-sleep (iw/wait-kind "Monitor" {:command cmd})) cmd)
      (is (= :shell-sleep (iw/wait-kind "Bash" {:command cmd})) cmd))))

(deftest native-and-hive-bash-are-one-tool
  (is (= :shell-sleep (iw/wait-kind "Bash" {:command "timeout 660 sleep 600" :run_in_background true})))
  (is (= :shell-sleep (iw/wait-kind "mcp__hive__bash" {:command "sleep 600"}))))

;;; --- the rule, through the ports --------------------------------------------

(deftest deny-native-bash-coordinator-with-working-lings
  (testing "native Bash without a stamped session cannot claim a ling"
    (is (not (judged? [working-ling]
                      (ev :claude-code nil "Bash" {:command "timeout 660 sleep 600"
                                                   :run_in_background true}))))))

(deftest deny-hive-bash-coordinator-with-working-lings
  (is (judged? [working-ling idle-ling]
               (ev :mcp coord "mcp__hive__bash" {:command "sleep 600"}))))

(deftest deny-long-collect-and-sleeping-monitor
  (is (judged? [working-ling] (ev :mcp coord "swarm" {:command "collect" :timeout_ms 600000})))
  (is (not (judged? [working-ling] (ev :claude-code nil "Monitor" {:command "while :; do sleep 60; done"})))))

(deftest allow-a-ling-waiting-on-its-own-jvm
  (is (not (judged? [working-ling]
                    (ev :mcp "kb-triage-a2:99" "bash" {:command "sleep 20"})))))

(defn- native-ling-ev
  "A native :claude-code event from a headless ling, as the :claude-code
   projection decodes it once the hook stamped the ling identity."
  [marks tool input]
  (merge (ev :claude-code nil tool input) marks))

(deftest allow-a-native-ling-through-claude-codes-hook
  (testing "headless lings are claude CLI processes: their Bash goes through the PreToolUse hook"
    (doseq [marks [{:agent/id "kb-triage-a2" :ling/depth 1}
                   {:agent/id "kb-triage-a2"}
                   {:ling/depth 1}
                   {:ling/credential? true}]]
      (is (not (ci/coordinator-caller? (native-ling-ev marks "Bash" {:command "sleep 30"})))
          (pr-str marks))
      (is (not (judged? [working-ling]
                        (native-ling-ev marks "Bash" {:command "sleep 30"})))
          (pr-str marks))))
  (testing "depth 0 is the coordinator's own process, not a ling"
    (is (not (judged? [working-ling] (native-ling-ev {:ling/depth 0} "Bash" {:command "sleep 600"}))))))

(deftest a-non-string-agent-id-is-judged-not-thrown
  (doseq [id [:coordinator 42 'kb-ling]]
    (is (boolean? (ci/coordinator-caller? (ev :mcp id "bash" {:command "sleep 600"}))) (pr-str id))
    (is (not (judged? [working-ling] (ev :mcp id "bash" {:command "sleep 600"}))) (pr-str id))))

(deftest slave-parent-id-is-an-alias-for-parent
  (is (judged? [{:slave/id "x" :slave/status :working :slave/parent-id coord}]
               (ev :mcp coord "bash" {:command "sleep 600"}))))

(deftest root-level-lings-count-for-a-coordinator
  (testing "spawn/effective-parent leaves a session-less coordinator's spawn root-level; ownership is unknown"
    (doseq [parent [nil "coordinator" "coordinator-hive"]]
      (let [ling {:slave/id "root" :slave/status :working :slave/parent parent}]
        (is (not (judged? [ling] (ev :mcp coord "bash" {:command "sleep 600"}))) (pr-str parent))
        (is (not (judged? [ling] (ev :mcp "coordinator-hive" "bash" {:command "sleep 600"}))) (pr-str parent))
        (is (not (judged? [ling] (ev :claude-code nil "Bash" {:command "sleep 600"}))) (pr-str parent)))))
  (testing "a session-parented ling counts for its own session, suffix tolerated"
    (is (judged? [{:slave/id "s" :slave/status :working :slave/parent (str coord "-hive")}]
                 (ev :mcp coord "bash" {:command "sleep 600"}))))
  (testing "a session-less or native caller cannot claim another coordinator's ling"
    (is (not (judged? [other-coords] (ev :mcp "coordinator-hive" "bash" {:command "sleep 600"}))))
    (is (not (judged? [other-coords] (ev :claude-code nil "Bash" {:command "sleep 600"})))))
  (testing "a ling under another ling is not the coordinator's"
    (let [child {:slave/id "child" :slave/status :working :slave/parent "kb-triage-a2"}]
      (is (not (judged? [child] (ev :mcp coord "bash" {:command "sleep 600"}))))
      (is (not (judged? [child] (ev :claude-code nil "Bash" {:command "sleep 600"})))))))

(deftest coordinator-hive-is-a-coordinator-id
  (is (ci/coordinator-id? "coordinator-hive"))
  (is (not (ci/coordinator-id? "coordinatorx")))
  (is (not (ci/coordinator-id? "kb-triage-a2:99")))
  (is (not (judged? [working-ling] (ev :mcp "coordinator-hive" "bash" {:command "sleep 600"})))))

(deftest spawning-and-starting-lings-are-working
  (doseq [st [:spawning :starting "spawning" "starting"]]
    (is (judged? [{:slave/id "new" :slave/status st :slave/parent coord}]
                 (ev :mcp coord "bash" {:command "sleep 600"}))
        (pr-str st))))

(deftest swarm-roster-resolves-without-loading
  (testing "the default seam is resolve: a namespace on the classpath but not loaded stays unloaded"
    (is (nil? (ci/soft-resolve 'hive-guard.fixtures.unloaded-probe/get-all-slaves)))
    (is (nil? (find-ns 'hive-guard.fixtures.unloaded-probe))))
  (testing "a loaded var resolves"
    (is (= #'clojure.core/inc (ci/soft-resolve 'clojure.core/inc))))
  (testing "an absent host answers no lings"
    (is (= [] (ci/working-lings (ci/swarm-roster) coord)))))

(deftest the-ns-doc-names-what-exists
  (let [doc (:doc (meta (find-ns 'hive-guard.coordinator-idle)))]
    (is (not (re-find #"rule-source" doc)))
    (is (re-find #"feat/guard-ling-identity" doc))))

(deftest allow-a-coordinator-with-no-working-lings
  (is (not (judged? [] (ev :mcp coord "bash" {:command "sleep 600"}))))
  (is (not (judged? [idle-ling] (ev :claude-code nil "Bash" {:command "sleep 600"}))))
  (testing "another coordinator's lings are not this coordinator's"
    (is (not (judged? [other-coords] (ev :mcp coord "bash" {:command "sleep 600"}))))))

(deftest allow-real-work-commands
  (doseq [cmd ["clojure -J-Xmx3g -M:test --focus hive-guard.coordinator-idle-test"
               "git log --oneline -5" "sleep 2; git status"]]
    (is (not (judged? [working-ling] (ev :mcp coord "bash" {:command cmd}))) cmd))
  (is (not (judged? [working-ling] (ev :mcp coord "swarm" {:command "hivemind status"})))))

(deftest a-throwing-roster-judges-nothing
  (let [boom (reify ci/ILingRoster (working-lings [_ _] (throw (ex-info "down" {}))))
        e    ((ci/enricher boom) (ev :mcp coord "bash" {:command "sleep 600"}))]
    (is (not (ci/pred-coordinator-idle-wait e {})))
    (is (= :shell-sleep (:coordinator/wait-kind e)))))

(deftest ordinary-calls-never-reach-the-roster
  (let [asked (atom 0)
        r     (reify ci/ILingRoster (working-lings [_ _] (swap! asked inc) [working-ling]))
        e     (ev :mcp coord "bash" {:command "git status"})]
    (is (= e ((ci/enricher r) e)))
    (is (zero? @asked))))

;;; --- live adapter and wiring, through stub resolution ------------------------

(deftest swarm-roster-reads-the-resolved-registry
  (let [resolve {'hive-mcp.swarm.datascript/get-all-slaves
                 (fn [] [working-ling other-coords idle-ling])}]
    (is (= ["kb-triage-a2"]
           (mapv :slave/id (ci/working-lings (ci/swarm-roster resolve) coord)))))
  (is (= [] (ci/working-lings (ci/swarm-roster (constantly nil)) coord))))

(deftest install-registers-through-the-resolved-engine
  (let [preds (atom {}) enrichers (atom {})
        resolve {'hive-guard.core.match/register-pred!     #(swap! preds assoc %1 %2)
                 'hive-knowledge.guard.addon/register-enricher! #(swap! enrichers assoc %1 %2)
                 'hive-guard.core.match/unregister-pred!     #(swap! preds dissoc %)
                 'hive-knowledge.guard.addon/unregister-enricher! #(swap! enrichers dissoc %)}]
    (is (= {:pred? true :enricher? true} (ci/install! resolve (ci/static-roster [working-ling]))))
    (is (contains? @preds ci/pred-key))
    (let [e ((get @enrichers ci/enricher-key) (ev :mcp coord "bash" {:command "sleep 600"}))]
      (is ((get @preds ci/pred-key) e {})))
    (ci/uninstall! resolve)
    (is (empty? @preds))
    (is (empty? @enrichers)))
  (testing "no engine on the classpath: nothing installed, nothing thrown"
    (is (= {:pred? false :enricher? false}
           (ci/install! (constantly nil) (ci/static-roster []))))))

(deftest the-rule-names-the-alternative
  (is (= :guard/coordinator-no-idle-wait (:rule/id ci/rule)))
  (is (= :deny (:rule/verdict ci/rule)))
  (doseq [s ["ss drain" "hivemind status" "next wave" "land" "kanban" "conflicts"]]
    (is (re-find (re-pattern s) (:rule/reason ci/rule)) s)))

(deftest the-guard-rule-block-reads-back-as-the-rule
  (let [block (ci/guard-rule-block)
        edn   (second (re-find #"(?s)```guard-rule\s*\n(.*?)```" block))]
    (is (some? edn) "the memory source's fence regex finds the block")
    (is (= ci/rule (clojure.edn/read-string edn)))))
