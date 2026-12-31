(ns hive-guard.spawn-admission-test
  "GUARD-ROUTE-PIN. The pre-tool rule no longer
   predicts the ling default for tier=cheap; the spawn admission judges the
   route that actually runs, with the same matrix. Ports passed as data."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.spawn-model :as sm]
            [hive-guard.spawn-model.grants :as grants]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(use-fixtures :each (fn [t] (grants/clear!) (t) (grants/clear!)))

(def pin
  "The operator's 2026-12-15 pin, as an overlay merged over the shipped matrix."
  (let [base (mx/read-default)]
    (-> base
        (assoc-in [:providers :venice :models]
                  {"deepseek-v4-1-flash-1214" {:tier :cheap :roles #{:work :review :coordinator :internal}}
                   "deepseek-v4-flash" {:tier :retired}})
        (assoc-in [:policy :usage :allow-tiers] #{:cheap})
        (assoc-in [:policy :usage :roles] #{}))))

(def now (+ (inst-ms (:matrix/updated-at (mx/read-default))) 86400000))

(defn ports [& [granted?]]
  {:matrix (constantly {:matrix pin}) :config (constantly {}) :now (constantly now)
   :granted? (or granted? grants/granted?) :card-model (constantly nil) :run-model (constantly nil)})

(deftest tier-cheap-defers-to-admission-instead-of-predicting
  (let [r (p/resolve-spawn pin {:ling-default {:provider "venice" :model "deepseek-v4-1-flash-1214"}}
                           {:tier "cheap"})]
    (is (= :tier-routed (:source r)))
    (is (= [:allow :deferred-to-admission] ((juxt :outcome :why) (p/evaluate pin r now))))))

(deftest an-explicit-request-is-still-judged-at-pre-tool
  (let [v (p/evaluate pin (p/resolve-spawn pin {} {:provider "venice" :model "deepseek-v4-flash"}) now)]
    (is (= :ask (:outcome v)))))

(deftest admission-refuses-an-off-policy-route-naming-rule-model-and-allowed
  (let [r (sm/admission-refusal {:provider "venice" :model "deepseek-v4-flash"} (ports))]
    (is (some? r))
    (is (= "guard/spawn-model-policy" (:rule r)))
    (is (str/includes? (:message r) "venice:deepseek-v4-flash"))
    (is (some #{"venice:deepseek-v4-1-flash-1214"} (:allowed r)))))

(deftest admission-admits-the-pinned-routes
  (is (nil? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-1-flash-1214"} (ports))))
  (is (nil? (sm/admission-refusal {:provider :venice :model "deepseek-v4-1-flash-1214"} (ports)))))

(deftest an-operator-approval-of-the-same-triple-lets-it-run
  (let [v (sm/admission-verdict {:provider "venice" :model "deepseek-v4-flash"} (ports))]
    (grants/grant! "coordinator:s1" [(p/grant-key v)] now nil)
    (is (nil? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-flash"
                                     :sessions ["coordinator:s1"]} (ports))))
    (is (some? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-flash"
                                      :sessions ["coordinator:other"]} (ports))))))

(deftest session-key-reads-a-harness-session-and-its-coordinator-lane-as-one
  (is (= "coordinator:a2f8cfa6" (sm/session-key "a2f8cfa6-1b2c-4d5e-8f90-0123456789ab")))
  (is (= "coordinator:a2f8cfa6" (sm/session-key "A2F8CFA6-1B2C-4D5E-8F90-0123456789AB")))
  (is (= "coordinator:a2f8cfa6" (sm/session-key "coordinator:a2f8cfa6")))
  (is (= "ling-7" (sm/session-key "ling-7")))
  (is (nil? (sm/session-key " ")))
  (is (nil? (sm/session-key nil))))

(defn- realistic-yes-event
  "The pre-tool event the MCP floor hands the guard for a coordinator's
   `agent spawn` of an off-matrix model (hive-knowledge McpProjection): the
   Claude Code harness session uuid as :session/id, the transport-stamped
   coordinator lane as :agent/id."
  []
  {:guard/phase :pre-tool :guard/harness :mcp
   :session/id "a2f8cfa6-1b2c-4d5e-8f90-0123456789ab"
   :agent/id "coordinator:a2f8cfa6" :agent/id-source :transport
   :tool/name "agent"
   :tool/input {:command "spawn" :provider "venice" :model "deepseek-v4-flash"
                :_caller_id "coordinator:a2f8cfa6"}})

(deftest an-operator-yes-at-pre-tool-is-seen-by-the-spawn-admission
  ;; Finding 5 (pr-reviewer): on-operator-yes filed the approval under the
  ;; harness session uuid; admission looked it up under hive-mcp's
  ;; [spawned-by parent] (coordinator:<s>). Both now go through session-key.
  (let [ps (ports)
        route {:provider "venice" :model "deepseek-v4-flash"}]
    (is (some? (sm/admission-refusal (assoc route :sessions ["coordinator:a2f8cfa6"]) ps))
        "refused before the operator says yes")
    (is (seq (sm/on-operator-yes (realistic-yes-event) [] now ps)))
    (testing "admission with the sessions hive-mcp's route-of names (spawned-by, parent)"
      (is (nil? (sm/admission-refusal (assoc route :sessions ["coordinator:a2f8cfa6"]) ps)))
      (is (nil? (sm/admission-refusal (assoc route :sessions ["coordinator:a2f8cfa6"
                                                              "coordinator:a2f8cfa6"]) ps))))
    (testing "the pre-tool rule no longer asks again for the same event"
      (is (empty? (:asks (sm/pending-asks (realistic-yes-event) ps)))))
    (testing "another session is still refused"
      (is (some? (sm/admission-refusal (assoc route :sessions ["coordinator:bbbbbbbb"]) ps))))))

(deftest a-model-written-agent-id-earns-no-grant
  (let [ps (ports)
        ev (assoc (realistic-yes-event) :agent/id "coordinator:forged0" :agent/id-source :args
                  :session/id "s-plain")]
    (sm/on-operator-yes ev [] now ps)
    (is (some? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-flash"
                                      :sessions ["coordinator:forged0"]} ps)))))

(deftest an-invalid-matrix-refuses
  (is (some? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-1-flash-1214"}
                                   (assoc (ports) :matrix (constantly {:invalid ["bad"]}))))))
