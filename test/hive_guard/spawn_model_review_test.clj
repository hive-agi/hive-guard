(ns hive-guard.spawn-model-review-test
  "One test (or more) per finding of the opus review of the spawn-model guard,
   named R<n>. Ports are passed as data; nothing is redefined."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.spawn-model :as sm]
            [hive-guard.spawn-model.grants :as grants]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(use-fixtures :each (fn [t] (grants/clear!) (mx/clear-cache!) (t) (grants/clear!) (mx/clear-cache!)))

(def base (mx/read-default))

(def day 86400000)

(def fresh-now (+ (inst-ms (:matrix/updated-at base)) (* 10 day)))

(def cfg {:ling-default {:provider "anthropic" :model "claude-opus-5-6"}
          :default-model "claude-opus-5-6"})

(defn ports
  ([] (ports {}))
  ([{:keys [matrix config now card-model run-model]}]
   {:matrix     (constantly {:matrix (or matrix base)})
    :config     (constantly (or config cfg))
    :now        (constantly (or now fresh-now))
    :granted?   grants/granted?
    :card-model (or card-model (constantly nil))
    :run-model  (or run-model (constantly nil))}))

(defn event [tool input & [session]]
  (cond-> {:guard/phase :pre-tool :guard/harness :mcp :tool/name tool :tool/input input}
    session (assoc :session/id session)))

(defn verdicts [tool input & [ps]]
  (:verdicts (sm/evaluate-event (event tool input) (or ps (ports)))))

(defn spawn [input & [ps]]
  (first (verdicts "agent" (merge {:command "spawn" :type "ling"} input) ps)))

(def fable-review {:model "claude-fable-5-2" :presets ["reviewer"]})

;;; R1: ling-wave member provider spellings ------------------------------------

(deftest R1-wave-member-provider-spellings-resolve-to-the-vendor
  (doseq [prov ["claude:oauth" "anthropic:oauth-direct" ["anthropic" "oauth"] "anthropic" :claude]]
    (let [[v] (verdicts "ling-wave" {:command "dispatch"
                                     :providers [{:provider prov :model "claude-opus-5-6"}]})]
      (is (= [:anthropic :allow] ((juxt :provider :outcome) v)) (pr-str prov))))
  (is (= :kimi (p/provider-kw "moonshot:oauth")))
  (is (nil? (p/provider-kw nil))))

;;; R2: stale-matrix cliff -------------------------------------------------------

(def day-after-max-age
  "2027-01-09: the shipped matrix (updated 2026-12-25, max 14 days) is stale."
  (inst-ms #inst "2027-01-09T12:00:00.000-00:00"))

(deftest R2-a-stale-matrix-does-not-stall-frontier-subscription-spawns
  (is (mx/stale? base day-after-max-age) "pinned: the date really is past max age")
  (testing "opus (plan billing, frontier) still runs, with a warning"
    (let [v (spawn {:model "claude-opus-5-6"} (ports {:now day-after-max-age}))]
      (is (= [:allow :stale-matrix] ((juxt :outcome :warn) v))))
    (is (nil? (sm/detail (event "agent" {:command "spawn" :model "claude-opus-5-6"})
                         (ports {:now day-after-max-age})))))
  (testing "a usage-billed model still asks on a stale matrix"
    (is (= [:ask :stale-matrix]
           ((juxt :outcome :why) (sm/check-internal :venice "deepseek-v4-1-flash-1214" (ports {:now day-after-max-age}))))))
  (testing "fable (premium) with a valid reason still asks on a stale matrix"
    (is (= :stale-matrix (:why (spawn (assoc fable-review :task "[special-case: money] x")
                                      (ports {:now day-after-max-age})))))))

(deftest R2-a-stale-matrix-ask-is-remembered-once-per-session
  (let [ps (ports {:now day-after-max-age
                   :matrix (assoc-in base [:policy :usage :roles] #{:internal :work})})
        ev (event "agent" {:command "spawn" :model "deepseek-v4-1-flash-1214" :provider "venice"} "s-stale")]
    (is (= :stale-matrix (:why (first (:asks (sm/pending-asks ev ps))))))
    (sm/on-operator-yes ev [] day-after-max-age ps)
    (is (empty? (:asks (sm/pending-asks ev ps))) "one yes carries the session")))

;;; R3: member count ---------------------------------------------------------------

(deftest R3-a-wave-member-count-is-that-many-spawns
  (let [vs (verdicts "ling-wave" {:command "dispatch" :task "[special-case: money] review"
                                  :providers [(assoc fable-review :count 4)]})]
    (is (= 4 (count vs)))
    (is (= [:allow :ask :ask :ask] (mapv :outcome vs)))
    (is (every? #{:special-case-limit} (map :why (rest vs)))))
  (is (= 2 (count (verdicts "ling-wave" {:command "dispatch" :providers [{:model "opus" :count "2"}]}))))
  (is (= p/max-count-expansion
         (count (verdicts "ling-wave" {:command "dispatch" :providers [{:model "opus" :count 100000}]})))))

;;; R4: `role` is a RoleCard id ------------------------------------------------------

(deftest R4a-a-reviewer-card-id-is-the-review-role
  (let [v (spawn {:model "claude-fable-5-2" :role "reviewer" :task "[special-case: security] diff"})]
    (is (= :allow (:outcome v)))
    (is (= :review-special (:role v))))
  (is (= :review (p/card-role "role/reviewer")))
  (is (= :review (p/card-role :role/code-reviewer)))
  (is (nil? (p/card-role "implementer"))))

(deftest R4b-a-card-that-routes-fable-is-judged-on-fable
  (let [card-model (fn [id] (when (= "deep-review" id) {:model "claude-fable-5-2" :provider :anthropic}))
        ps (ports {:card-model card-model})]
    (testing "no explicit model: the card's model is judged, not the ling default"
      (let [v (spawn {:role "deep-review" :presets ["reviewer"]} ps)]
        (is (= ["claude-fable-5-2" :role-card :ask :special-case-required]
               ((juxt :model :source :outcome :why) v)))))
    (testing "an explicit model wins over the card"
      (is (= :allow (:outcome (spawn {:role "deep-review" :model "claude-opus-5-6"} ps)))))
    (testing "a card the port cannot resolve falls back to the default chain"
      (is (= :ling-default (:source (spawn {:role "unknown-card"} ps)))))
    (testing "a throwing port is contained"
      (is (= :ling-default (:source (spawn {:role "x"} (ports {:card-model (fn [_] (throw (ex-info "boom" {})))}))))))))

;;; R5: host model aliases ------------------------------------------------------------

(deftest R5-host-aliases-win-over-matrix-aliases
  (let [view (assoc cfg :model-aliases {:anthropic {"fable" "claude-fable-5-1"}})]
    (is (= "claude-fable-5-1" (:model (p/resolve-spawn base view {:model "fable"}))))
    (is (= :off-matrix (:why (spawn {:model "fable" :presets ["reviewer"] :task "[special-case: money] x"}
                                    (ports {:config view}))))
        "the host routes fable to 5-1, which the matrix does not list, so it asks")
    (is (= "claude-opus-5-6" (:model (p/resolve-spawn base view {:model "opus"}))) "matrix alias fallback"))
  (is (= {:anthropic {"fable" "claude-fable-5-1"}}
         (sm/host-model-aliases {:anthropic {:model-aliases {"Fable" "claude-fable-5-1"}} :venice {}}))))

;;; R7: tag anchoring and conflicts -----------------------------------------------------

(deftest R7-the-special-case-tag-must-open-the-brief
  (is (= :money (p/special-case-of {:task "  [special-case: money] review"})))
  (is (nil? (p/special-case-of {:task "review this; see [special-case: money] in the doc"})))
  (is (= p/conflicting-special-case (p/special-case-of {:task "[special-case: money] [special-case: security]"})))
  (is (= :ask (:outcome (spawn (assoc fable-review :task "[special-case: money][special-case: security] x")))))
  (testing "task wins over prompt"
    (is (nil? (p/special-case-of {:task "plain task" :prompt "[special-case: money] x"})))
    (is (= :security (p/special-case-of {:task "[special-case: security]" :prompt "[special-case: money]"}))))
  (is (= :money (p/special-case-of {:prompt "[special-case: money] x"})) "prompt alone still counts"))

;;; R8: model case ---------------------------------------------------------------------

(deftest R8-model-ids-are-case-insensitive
  (is (= :allow (:outcome (spawn {:model "Claude-Opus-5-6"}))))
  (is (= :allow (:outcome (spawn {:model "anthropic/CLAUDE-OPUS-5-6"}))))
  (is (= :special-case-required (:why (spawn {:model "CLAUDE-FABLE-5-2" :presets ["reviewer"]})))))

;;; R9: resume ---------------------------------------------------------------------------

(deftest R9-a-resume-is-judged-on-the-runs-recorded-model
  (let [run-model (fn [id] ({"run-fable" "claude-fable-5-2" "run-opus" "claude-opus-5-6"} id))
        ps (ports {:run-model run-model})
        resume (fn [id] (first (verdicts "agent" {:command "spawn" :resume {:run_id id}} ps)))]
    (is (= ["claude-opus-5-6" :resume-run :allow] ((juxt :model :source :outcome) (resume "run-opus"))))
    (is (= ["claude-fable-5-2" :ask] ((juxt :model :outcome) (resume "run-fable"))))
    (is (= [:unknown-resume :ask :unknown-resume-model]
           ((juxt :source :outcome :why) (resume "run-gone"))) "unknown model asks")
    (is (= :allow (:outcome (first (verdicts "agent" {:command "spawn" :resume {:run_id "run-gone"}
                                                      :model "claude-opus-5-6"} ps))))
        "an explicit model on the resume is judged instead")))

;;; R10: invalid matrix is not cached ---------------------------------------------------

(deftest R10-an-invalid-matrix-is-read-again-next-time
  (let [calls (atom 0)
        reader (fn [] (swap! calls inc) (if (= 1 @calls) {:matrix/version "broken"} base))
        path "/nonexistent/model-matrix.edn"]
    (is (:invalid (mx/load-matrix {:overlay-path path :read-default reader})))
    (is (= base (:matrix (mx/load-matrix {:overlay-path path :read-default reader}))) "healed")
    (is (= 2 @calls))
    (mx/load-matrix {:overlay-path path :read-default reader})
    (is (= 2 @calls) "a valid matrix is cached")))

;;; R12: ports are validated --------------------------------------------------------------

(deftest R12-set-ports-refuses-a-non-conforming-port
  (try
    (is (thrown? clojure.lang.ExceptionInfo (sm/set-ports! {:matrix "not-a-fn"})))
    (is (map? (sm/set-ports! {:now (constantly 1)})))
    (is (= 1 ((:now (sm/ports)))))
    (finally (sm/set-ports! nil)))
  (is (not= 1 ((:now (sm/ports)))) "nil restores the defaults"))

;;; R6: multi dsl and dag start -------------------------------------------------------------

(deftest R6-multi-dsl-and-dag-start-are-judged
  (is (= [:ask] (mapv :outcome (verdicts "multi" {:dsl [["a+" {:type "ling" :model "kimi-k2.6"}]
                                                        ["m+" {:c "note"}]]}))))
  (is (empty? (verdicts "multi" {:dsl [["a!" {:agent_id "x" :prompt "go"}]]}))
      "a! dispatches to a running ling: nothing starts")
  (is (= [:allow] (mapv :outcome (verdicts "swarm" {:command "dag start" :plan_id "p-1"}))))
  (is (= :ask (:outcome (first (verdicts "swarm" {:command "dag start" :plan_id "p-1"}
                                         (ports {:config {:ling-default {:model "kimi-k2.6"}}}))))))
  (testing "the ask text names an unknown resume plainly"
    (is (str/includes? (sm/detail (event "agent" {:command "spawn" :resume {:run_id "gone"}}) (ports))
                       "recorded model is unknown"))))
