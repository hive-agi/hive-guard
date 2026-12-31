(ns hive-guard.spawn-model-test
  "Acceptance for :guard/spawn-model-policy.
   Every port is passed as data; nothing is redefined."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as gm]
            [hive-guard.spawn-model :as sm]
            [hive-guard.spawn-model.grants :as grants]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(use-fixtures :each (fn [t] (grants/clear!) (mx/clear-cache!) (t) (grants/clear!) (mx/clear-cache!)))

(def base (mx/read-default))

(def fresh-now
  "Ten days after the shipped matrix's :matrix/updated-at: inside max-age."
  (+ (inst-ms (:matrix/updated-at base)) (* 10 86400000)))

(def stale-now (+ (inst-ms (:matrix/updated-at base)) (* 15 86400000)))

(def cfg {:ling-default {:provider "anthropic" :model "claude-opus-5-6"}
          :default-model "claude-opus-5-6"})

(defn ports
  ([] (ports {}))
  ([{:keys [matrix config now granted? card-model run-model]}]
   {:matrix     (constantly {:matrix (or matrix base)})
    :config     (constantly (or config cfg))
    :now        (constantly (or now fresh-now))
    :granted?   (or granted? grants/granted?)
    :card-model (or card-model (constantly nil))
    :run-model  (or run-model (constantly nil))}))

(defn spawn-event [input & [session]]
  (cond-> {:guard/phase :pre-tool :guard/harness :mcp
           :tool/name "agent" :tool/input (merge {:command "spawn" :type "ling"} input)}
    session (assoc :session/id session)))

(defn verdict [input & [ps]]
  (first (:verdicts (sm/evaluate-event (spawn-event input) (or ps (ports))))))

;;; --- matrix ---------------------------------------------------------------------

(deftest the-shipped-matrix-conforms-to-the-schema
  (is (nil? (mx/validate base)))
  (is (some? (mx/validate (dissoc base :policy))))
  (is (some? (mx/validate (assoc-in base [:providers :venice :billing] :free)))))

(deftest the-overlay-wins-and-a-change-applies-without-restart
  (let [f (java.io.File/createTempFile "model-matrix" ".edn")
        path (.getPath f)]
    (try
      (spit f (pr-str {:providers {:anthropic {:models {"claude-haiku-5-5" {:tier :frontier :roles #{:work}}}}}}))
      (let [{m :matrix ov? :overlay?} (mx/load-matrix {:overlay-path path})]
        (is ov?)
        (is (= :frontier (get-in m [:providers :anthropic :models "claude-haiku-5-5" :tier])) "overlay wins")
        (is (= :frontier (get-in m [:providers :anthropic :models "claude-opus-5-6" :tier])) "base kept"))
      (testing "an edit is read at the next load (mtime/size cache)"
        (spit f (pr-str {:providers {:anthropic {:models {"claude-haiku-5-5" {:tier :fast}}}}}))
        (.setLastModified f (+ 5000 (.lastModified f)))
        (is (= :fast (get-in (:matrix (mx/load-matrix {:overlay-path path}))
                             [:providers :anthropic :models "claude-haiku-5-5" :tier]))))
      (testing "an overlay that breaks the schema is reported, never thrown"
        (spit f (pr-str {:policy {:else :deny}}))
        (.setLastModified f (+ 10000 (.lastModified f)))
        (is (:invalid (mx/load-matrix {:overlay-path path}))))
      (finally (.delete f)))))

(deftest no-overlay-is-the-default
  (is (= base (:matrix (mx/load-matrix {:overlay-path "/nonexistent/model-matrix.edn"})))))

;;; --- resolution ------------------------------------------------------------------

(deftest resolution-follows-spawn-order
  (testing "explicit model, routed by its name"
    (is (= [:anthropic "claude-opus-5-6"] ((juxt :provider :model) (p/resolve-spawn base cfg {:model "claude-opus-5-6"}))))
    (is (= [:kimi "kimi-k2.6"] ((juxt :provider :model) (p/resolve-spawn base cfg {:model "kimi-k2.6"})))))
  (testing "a provider: prefix"
    (is (= [:venice "z-ai-glm-5-3-flash"]
           ((juxt :provider :model) (p/resolve-spawn base cfg {:model "venice:z-ai-glm-5-3-flash"})))))
  (testing "an explicit provider wins, with its aliases"
    (is (= :venice (:provider (p/resolve-spawn base cfg {:provider "venice" :model "deepseek-v4-1-flash-1214"}))))
    (is (= :anthropic (:provider (p/resolve-spawn base cfg {:provider "claude" :model "opus"})))))
  (testing "a family alias resolves through the matrix"
    (is (= "claude-fable-5-2" (:model (p/resolve-spawn base cfg {:model "fable"})))))
  (testing "tier cheap: the host routes the model, so nothing is predicted here"
    (let [r (p/resolve-spawn base cfg {:tier "cheap" :model "kimi-k2.6"})]
      (is (= [nil nil :tier-routed] ((juxt :provider :model :source) r)))))
  (testing "no ling default: [:models :default-model]"
    (let [r (p/resolve-spawn base {:default-model "venice:z-ai-glm-5-3-flash"} {})]
      (is (= [:venice "z-ai-glm-5-3-flash" :default-model] ((juxt :provider :model :source) r))))))

(deftest role-comes-from-the-preset
  (is (= :review (p/role-of {:presets ["reviewer"]})))
  (is (= :review (p/role-of {:presets "code-reviewer"})))
  (is (= :coordinator (p/role-of {:presets ["hive-coordinator"]})))
  (is (= :work (p/role-of {:presets ["clojure-expert"]})))
  (is (= :work (p/role-of {})))
  (testing "a `role` param is a RoleCard id, never a policy role"
    (is (= :review (:role (p/resolve-spawn base cfg {:role "internal" :presets ["reviewer"]}))))
    (is (= :review (:role (p/resolve-spawn base cfg {:role "role/reviewer"}))))
    (is (= :work (:role (p/resolve-spawn base cfg {:role "implementer"}))))))

;;; --- acceptance -------------------------------------------------------------------

(deftest acceptance-1-off-policy-spawns-ask-naming-provider-model-billing-and-allowed
  (doseq [[input why] [[{:model "kimi-k2.6"} :off-matrix]
                       [{:model "venice:z-ai-glm-5-3-flash"} :off-matrix]
                       [{:model "claude-haiku-5-5"} :tier-not-allowed]]]
    (let [v (verdict input)]
      (is (= :ask (:outcome v)) (pr-str input))
      (is (= why (:why v)) (pr-str input))
      (is (seq (:alternatives v)))))
  (testing "a spawn that DEFAULTS to venice GLM asks"
    (let [v (verdict {} (ports {:config {:default-model "venice:z-ai-glm-5-3-flash"}}))]
      (is (= [:ask :venice] ((juxt :outcome :provider) v)))))
  (testing "the ask text names provider, model, tier, billing, role, requester and the allowed set"
    (let [d (sm/detail (assoc (spawn-event {:model "kimi-k2.6"}) :agent/id "coordinator:abc") (ports))]
      (doseq [s ["provider kimi" "model kimi-k2.6" "billing usage" "role work"
                 "coordinator:abc" "anthropic:claude-opus-5-6"]]
        (is (str/includes? d s) s)))))

(deftest acceptance-2-opus-passes-for-work-and-review-without-an-ask
  (is (= :allow (:outcome (verdict {:model "claude-opus-5-6"}))))
  (is (= :allow (:outcome (verdict {:model "claude-opus-5-6" :presets ["reviewer"]}))) "opus review")
  (is (= :allow (:outcome (verdict {:presets ["reviewer"]}))) "a reviewer on the ling default")
  (is (= :allow (:outcome (verdict {:model "opus"}))))
  (is (= :allow (:outcome (verdict {})) ) "the configured ling default")
  (is (nil? (sm/detail (spawn-event {:model "claude-opus-5-6"}) (ports)))))

;;; --- fable: special cases only ----------------

(def reasons [:data-safety :concurrency :money :security :promotion-gate :review-tiebreak])

(deftest the-special-case-reasons-are-matrix-data
  (is (= (set reasons) (get-in base [:policy :plan :special :reasons])))
  (is (= :frontier-premium (get-in base [:providers :anthropic :models "claude-fable-5-2" :tier]))))

(deftest fable-without-a-reason-asks
  (doseq [input [{:model "claude-fable-5-2" :presets ["reviewer"]}
                 {:model "fable" :presets ["reviewer"] :task "review PR #12"}
                 {:model "claude-fable-5-2"}]]
    (let [v (verdict input)]
      (is (= [:ask :special-case-required] ((juxt :outcome :why) v)) (pr-str input))
      (is (= ["anthropic:claude-opus-5-6"] (:alternatives v)) "the alternative is the opus review"))))

(deftest fable-with-each-valid-reason-passes
  (doseq [r reasons]
    (let [task (str "[special-case: " (name r) "] review the risky diff of PR #7")
          v    (verdict {:model "claude-fable-5-2" :presets ["reviewer"] :task task})]
      (is (= :allow (:outcome v)) (name r))
      (is (= r (:special-case v)))
      (is (= :review-special (:role v)))))
  (testing "the tag is case-insensitive, opens the brief, and also rides `prompt`"
    (is (= :allow (:outcome (verdict {:model "fable" :presets ["reviewer"]
                                      :prompt "[Special-Case: MONEY] Review this."}))))
    (is (= :allow (:outcome (verdict {:model "fable" :presets ["reviewer"]
                                      :task "[special-case: :data_safety] x"}))))))

(deftest fable-with-an-invalid-reason-asks
  (doseq [task ["[special-case: style] nit pass" "[special-case: urgent] x" "special-case: money"]]
    (let [v (verdict {:model "claude-fable-5-2" :presets ["reviewer"] :task task})]
      (is (= :ask (:outcome v)) task)
      (is (#{:special-case-invalid :special-case-required} (:why v)) task)))
  (is (= :special-case-invalid
         (:why (verdict {:model "claude-fable-5-2" :presets ["reviewer"] :task "[special-case: style]"})))))

(deftest fable-for-work-asks-even-with-a-reason
  (is (= [:ask :role-not-allowed]
         ((juxt :outcome :why) (verdict {:model "claude-fable-5-2" :task "[special-case: money] build it"})))))

(deftest at-most-one-fable-per-spawn-call
  (let [op  {:model "claude-fable-5-2" :presets ["reviewer"] :task "[special-case: security] diff"}
        vs  (:verdicts (sm/evaluate-event (assoc (spawn-event nil) :tool/input {:command "batch-spawn" :operations [op op]})
                                          (ports)))]
    (is (= [:allow :ask] (mapv :outcome vs)))
    (is (= :special-case-limit (:why (second vs))))))

(deftest a-wave-reason-counts-only-when-every-task-declares-it
  (let [wave (fn [tasks] (:verdicts (sm/evaluate-event
                                     {:guard/phase :pre-tool :tool/name "ling-wave"
                                      :tool/input {:command "dispatch" :presets ["reviewer"]
                                                   :providers [{:model "claude-fable-5-2"}] :tasks tasks}}
                                     (ports))))]
    (is (= :allow (:outcome (first (wave ["[special-case: money] a" "[special-case: money] b"])))))
    (is (= :ask (:outcome (first (wave ["[special-case: money] a" "plain b"])))))))

(deftest a-yes-to-fable-without-a-reason-is-not-remembered
  (let [ev (spawn-event {:model "claude-fable-5-2" :presets ["reviewer"]} "s-f")
        ps (ports)]
    (sm/on-operator-yes ev [] fresh-now ps)
    (is (seq (:asks (sm/pending-asks ev ps))) "the next fable spawn asks again")))

(deftest the-fable-ask-names-the-accepted-reasons
  (let [d (sm/detail (spawn-event {:model "claude-fable-5-2" :presets ["reviewer"]}) (ports))]
    (is (str/includes? d "[special-case: <reason>]"))
    (is (str/includes? d "review-tiebreak"))
    (is (str/includes? d "tier frontier-premium"))))

(deftest acceptance-3-venice-deepseek-is-internal-only
  (is (= :allow (:outcome (sm/check-internal :venice "deepseek-v4-1-flash-1214" (ports)))))
  (is (= :ask (:outcome (sm/check-internal :venice "z-ai-glm-5-3-flash" (ports)))))
  (let [v (verdict {:model "venice:deepseek-v4-1-flash-1214"})]
    (is (= [:ask :role-not-allowed] ((juxt :outcome :why) v)))))

(deftest acceptance-stale-matrix-asks-except-for-frontier-subscription
  (is (= [:ask :stale-matrix] ((juxt :outcome :why) (sm/check-internal :venice "deepseek-v4-1-flash-1214" (ports {:now stale-now}))))
      "a usage-billed model on a stale matrix asks")
  (is (= [:ask :tier-not-allowed] ((juxt :outcome :why) (verdict {:model "claude-sonnet-5-5"} (ports {:now stale-now}))))
      "a policy ask keeps its own reason on a stale matrix")
  (is (= [:allow :stale-matrix] ((juxt :outcome :warn) (verdict {:model "claude-opus-5-6"} (ports {:now stale-now}))))
      "frontier subscription runs with a warning (review R2)"))

(deftest an-invalid-matrix-asks-never-allows
  (let [ps (assoc (ports) :matrix (constantly {:invalid {:read "boom"}}))
        v  (first (:verdicts (sm/evaluate-event (spawn-event {:model "claude-opus-5-6"}) ps)))]
    (is (= [:ask :matrix-invalid] ((juxt :outcome :why) v)))))

(deftest unknown-provider-asks
  (is (= :unknown-provider (:why (verdict {:provider "mystery" :model "m-1"})))))

;;; --- every spawn surface ------------------------------------------------------------

(deftest every-spawn-surface-is-read
  (let [reqs #(p/spawn-requests %1 %2)]
    (is (= 1 (count (reqs "mcp__hive__agent" {:command "spawn" :model "x"}))))
    (is (= 1 (count (reqs "agent" {:command "resume" :model "x"}))))
    (is (= 1 (count (reqs "swarm" {:command "agent spawn" :model "x"}))))
    (is (= [{:model "a" :presets ["p"]} {:model "b" :presets ["p"]}]
           (reqs "agent" {:command "batch-spawn" :presets ["p"]
                          :operations [{:model "a"} {:model "b"}]})))
    (is (= 2 (count (reqs "ling-wave" {:command "dispatch" :providers [{:model "a"} {:provider "kimi"}]}))))
    (is (= 1 (count (reqs "project" {:command "workflow forge strike" :model "x"}))))
    (is (= 1 (count (reqs "multi" {:tool "agent" :command "spawn" :model "x"}))))
    (is (= 1 (count (reqs "multi" {:operations [{:tool "agent" :command "spawn" :model "x"}
                                                {:tool "memory" :command "add"}]}))))
    (is (empty? (reqs "agent" {:command "status"})))
    (is (empty? (reqs "ling-wave" {:command "collect"})))
    (is (empty? (reqs "Bash" {:command "spawn"})))))

;;; --- remembered approval: a batch asks once --------------------------------------------

(deftest a-batch-asks-once-per-triple-and-an-approval-is-remembered
  (let [ev (assoc (spawn-event nil "s-1")
                  :tool/input {:command "batch-spawn"
                               :operations [{:model "claude-haiku-5-5"} {:model "claude-haiku-5-5"}
                                            {:model "claude-haiku-5-5"}]})
        ps (ports)]
    (is (= 1 (count (:asks (sm/pending-asks ev ps)))) "three lings, one ask")
    (is (= [[:anthropic "claude-haiku-5-5" :work]] (sm/on-operator-yes ev [] fresh-now ps)))
    (is (empty? (:asks (sm/pending-asks ev ps))) "approved: no second ask")
    (testing "the approval is per role and per session"
      (is (seq (:asks (sm/pending-asks (assoc-in ev [:tool/input :presets] ["reviewer"]) ps))))
      (is (seq (:asks (sm/pending-asks (assoc ev :session/id "s-2") ps)))))
    (testing "the approval also carries the session past a stale matrix (review R2)"
      (is (empty? (:asks (sm/pending-asks ev (ports {:now stale-now}))))))))

(deftest timed-approvals-expire
  (grants/grant! "s" [[:kimi "k" :work]] 1000 2)
  (is (grants/granted? "s" [:kimi "k" :work] (+ 1000 60000)))
  (is (not (grants/granted? "s" [:kimi "k" :work] (+ 1000 120001))))
  (is (= [] (grants/grant! "" [[:kimi "k" :work]] 0 nil)) "no owner, no approval"))

;;; --- the rule --------------------------------------------------------------------------

(def rule (first (edn/read-string (slurp (io/resource "hive_guard/rules/spawn_model.edn")))))

(deftest the-rule-asks-never-denies-and-holds-its-examples
  (sm/install! requiring-resolve)
  (is (= :ask (:rule/verdict rule)))
  (is (= sm/reason (:rule/reason rule)))
  (is (contains? (gm/registered-preds) sm/pred-key))
  (is (= [] (gx/check-examples rule)))
  (is (= [] (gx/overreach-failures rule gx/benign-examples))))

(deftest an-unknown-tier-and-billing-read-as-words
  (let [d (sm/detail (spawn-event {:provider "mystery" :model "m-1"}) (ports))]
    (is (str/includes? d "tier none"))
    (is (str/includes? d "billing unknown"))
    (is (not (str/includes? d "tier ,")))))

(deftest install-is-total-without-a-host
  (let [r (sm/install! (fn [sym] (when (= sym 'hive-guard.core.match/register-pred!) gm/register-pred!)))]
    (is (= {:pred? true :enricher? false :yes-hook? false} r))))

(deftest the-enricher-attaches-the-detail-only-when-asking
  (is (= (spawn-event {:command "status"}) (sm/enricher (spawn-event {:command "status"})))))
