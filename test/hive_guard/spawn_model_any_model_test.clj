(ns hive-guard.spawn-model-any-model-test
  "A plan-billed OAuth provider may take ANY model it serves (`:any-model`),
   while a usage-billed provider stays pinned to its listed models, and
   Gemini resolves to the vendor the host's spawn router answers (:google)
   from every spelling. Every port is passed as data; nothing is redefined."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.spawn-model :as sm]
            [hive-guard.spawn-model.grants :as grants]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(use-fixtures :each (fn [t] (grants/clear!) (mx/clear-cache!) (t) (grants/clear!) (mx/clear-cache!)))

(def base (mx/read-default))

(def oauth-any
  {:tier :frontier :roles #{:work :coordinator :review}})

(def overlay
  "The operator shape: venice pinned to one cheap build, the OAuth
   subscriptions open to any model, one listed model retired."
  {:providers {:venice  {:models {"deepseek-v4-1-flash-1214" {:tier :cheap}
                                  "deepseek-v4-1-flash"      {:tier :retired}}}
               :chatgpt {:billing :plan :auth :oauth
                         :models {"gpt-6-old" {:tier :retired}}
                         :any-model oauth-any}
               :google  {:billing :plan :auth :oauth :models {} :any-model oauth-any}
               :anthropic {:models {"claude-opus-5-5" {:tier :retired}
                                    "claude-opus-5-6" {:tier :retired}}}}
   :policy {:plan  {:allow-tiers #{:frontier} :roles #{:work :coordinator :review}
                    :special {:tiers #{} :reasons #{}}}
            :usage {:allow-tiers #{:cheap} :roles #{}}}})

(def matrix (mx/merge-matrix base overlay))

(def now (+ (inst-ms (:matrix/updated-at base)) (* 2 86400000)))

(defn ports []
  {:matrix     (constantly {:matrix matrix})
   :config     (constantly {:ling-default {:provider "venice" :model "deepseek-v4-1-flash-1214"}})
   :now        (constantly now)
   :granted?   grants/granted?
   :card-model (constantly nil)
   :run-model  (constantly nil)})

(defn verdict [input]
  (first (:verdicts (sm/evaluate-event {:guard/phase :pre-tool :guard/harness :mcp
                                        :tool/name "mcp__hive__swarm"
                                        :tool/input (merge {:command "spawn" :type "ling"} input)}
                                       (ports)))))

(deftest a-matrix-with-any-model-conforms
  (is (nil? (mx/validate matrix)))
  (is (some? (mx/validate (assoc-in matrix [:providers :google :any-model] {:roles #{:work}})))
      "an :any-model entry still needs a tier"))

(deftest model-entry-prefers-the-listed-model
  (let [pe (get-in matrix [:providers :chatgpt])]
    (is (= :retired (:tier (p/model-entry pe "gpt-6-old"))))
    (is (= oauth-any (p/model-entry pe "gpt-9-anything")))
    (is (nil? (p/model-entry pe nil)) "no model, no entry")
    (is (nil? (p/model-entry (get-in matrix [:providers :venice]) "deepseek-v4-2")))))

(deftest oauth-providers-take-any-model
  (doseq [input [{:provider "chatgpt" :model "gpt-6-luna"}
                 {:provider "openai" :model "gpt-5.6-luna"}
                 {:provider "codex" :model "gpt-6-codex"}
                 {:model "gpt-7-sol"}
                 {:model "gemini-4-hydrogen"}
                 {:model "gemini-3-pro"}
                 {:model "agy:gemini-4-hydrogen"}
                 {:model "google:gemini-3-flash"}
                 {:provider "agy" :model "gemini-3-pro"}
                 {:provider "gemini" :model "gemini-4-hydrogen"}
                 {:model "gpt-6-luna" :presets ["reviewer"]}]]
    (is (= [:allow :on-policy] ((juxt :outcome :why) (verdict input))) (pr-str input))))

(deftest a-listed-entry-still-refuses-on-an-open-provider
  (is (= [:ask :tier-not-allowed] ((juxt :outcome :why) (verdict {:provider "chatgpt" :model "gpt-6-old"})))))

(deftest venice-stays-pinned-and-anthropic-stays-retired
  (is (= :allow (:outcome (verdict {:provider "venice" :model "deepseek-v4-1-flash-1214"}))))
  (is (= :allow (:outcome (verdict {}))) "the ling default")
  (is (= [:ask :tier-not-allowed] ((juxt :outcome :why) (verdict {:provider "venice" :model "deepseek-v4-1-flash"}))))
  (is (= [:ask :off-matrix] ((juxt :outcome :why) (verdict {:provider "venice" :model "qwen3-235b"}))))
  (is (= :ask (:outcome (verdict {:model "claude-opus-5-5"})))))

(deftest gemini-resolves-to-google-from-every-spelling
  (doseq [req [{:model "gemini-3-pro"} {:model "google/gemini-3-pro"} {:model "agy:gemini-3-pro"}
               {:model "google:gemini-3-pro"} {:provider "agy" :model "gemini-3-pro"}
               {:provider "gemini" :model "gemini-3-pro"} {:provider "antigravity" :model "gemini-3-pro"}]]
    (is (= [:google "gemini-3-pro"] ((juxt :provider :model) (p/resolve-spawn matrix {} req))) (pr-str req)))
  (testing "an openai: prefix lands on the ChatGPT subscription row"
    (is (= [:chatgpt "gpt-6-luna"] ((juxt :provider :model) (p/resolve-spawn matrix {} {:model "openai:gpt-6-luna"}))))))

(deftest the-admission-check-reads-the-routed-vendor
  (testing "the routes the host's spawn router answers"
    (doseq [route [{:provider "google" :model "gemini-3-pro"}
                   {:provider "google" :model "gemini-4-hydrogen"}
                   {:provider "openai" :model "gpt-5.6-luna"}
                   {:provider "openai" :model "gpt-6-luna"}]]
      (is (nil? (sm/admission-refusal (assoc route :sessions ["s"]) (ports))) (pr-str route))))
  (testing "venice outside its pin is still refused"
    (is (some? (sm/admission-refusal {:provider "venice" :model "deepseek-v4-1-flash" :sessions ["s"]} (ports))))))

(deftest alternatives-name-an-open-provider-as-a-wildcard
  (let [alts (set (p/alternatives matrix :work))]
    (is (contains? alts "google:*"))
    (is (contains? alts "chatgpt:*"))
    (is (contains? alts "venice:deepseek-v4-1-flash-1214"))
    (is (not-any? #(re-find #"^anthropic:" %) alts))))

(deftest without-any-model-the-shipped-matrix-is-unchanged
  (testing "the default matrix lists no Gemini row, so a Gemini spawn still asks"
    (is (= :ask (:outcome (p/evaluate base (p/resolve-spawn base {} {:model "gemini-3-pro"}) now)))))
  (testing "nor does it open ChatGPT"
    (is (= [:ask :off-matrix]
           ((juxt :outcome :why) (p/evaluate base (p/resolve-spawn base {} {:model "gpt-6-luna"}) now))))))
