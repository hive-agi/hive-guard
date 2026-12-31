(ns hive-guard.model-matrix-versions-test
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(def matrix (mx/read-default))

(deftest shipped-matrix-versions-and-unchanged-policy
  (is (nil? (mx/validate matrix)))
  (is (= "2026-12-25.1" (:matrix/version matrix)))
  (is (= #inst "2026-12-25T00:00:00.000-00:00" (:matrix/updated-at matrix)))
  (is (false? (mx/stale? matrix (inst-ms #inst "2026-12-25T23:59:59.000-00:00"))))
  (is (= #{:anthropic :venice :kimi :chatgpt :openrouter :groq :together}
         (set (keys (:providers matrix)))))
  (is (= #{:frontier} (get-in matrix [:policy :plan :allow-tiers])))
  (is (= #{:cheap} (get-in matrix [:policy :usage :allow-tiers])))
  (is (= #{:internal} (get-in matrix [:policy :usage :roles])))
  (testing "aliases resolve to named current versions"
    (doseq [alias ["claude" "anthropic" "opus"]]
      (is (= "claude-opus-5-6" (get-in matrix [:providers :anthropic :aliases alias]))))
    (is (= "claude-sonnet-5-6" (get-in matrix [:providers :anthropic :aliases "sonnet"]))))
  (testing "new and preceding versions retain the established tiers"
    (doseq [[model tier] {"claude-opus-5-6" :frontier
                          "claude-opus-5-5" :previous
                          "claude-sonnet-5-6" :previous
                          "claude-sonnet-5-5" :previous
                          "claude-fable-5-2" :frontier-premium
                          "claude-haiku-5-5" :fast}]
      (is (= tier (get-in matrix [:providers :anthropic :models model :tier])) model))
    (is (= #{:work :coordinator :review}
           (get-in matrix [:providers :anthropic :models "claude-opus-5-6" :roles]))))
  (testing "Venice replaces only the dated model version"
    (is (= {:tier :cheap :roles #{:internal}}
           (get-in matrix [:providers :venice :models "deepseek-v4-1-flash-1214"])))
    (is (= :retired
           (get-in matrix [:providers :venice :models "deepseek-v4-1-flash" :tier])))))

(deftest previous-and-retired-versions-are-not-allowed-as-new-work
  (let [now (inst-ms #inst "2026-12-25T12:00:00.000-00:00")
        cfg {:ling-default {:provider "anthropic" :model "claude-opus-5-6"}}]
    (doseq [model ["claude-opus-5-5" "claude-sonnet-5-5" "claude-sonnet-5-6"]]
      (let [resolved (p/resolve-spawn matrix cfg {:model model})
            verdict (p/evaluate matrix resolved now)]
        (is (= [:ask :tier-not-allowed]
               ((juxt :outcome :why) verdict)) model)))
    (is (= :retired (get-in matrix [:providers :venice :models "deepseek-v4-1-flash" :tier])))))
