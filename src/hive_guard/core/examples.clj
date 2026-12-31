;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.examples
  "Rule-carried examples, and the checks derived from them.

   A rule may state its own oracle under `:rule/examples`:

     {:fires  [Example ...]   events the rule MUST match
      :passes [Example ...]}  events the rule must NOT match

   An Example is a partial GuardEvent: `:tool/name`, `:tool/input`, and
   optionally `:guard/phase` / `:guard/harness`, which default to the rule's
   first declared phase and its harness (or `:claude-code`).

   Checks, all pure over a rule value:

     :check/fires          a :fires example the rule does not match
     :check/passes         a :passes example the rule matches
     :check/input-ignored  a :fires example still matches with its input
                           emptied, while the rule declares an input condition
     :check/overreach      a :deny rule matches an event of the benign corpus
     :check/error          evaluating an example threw

   `audit` folds these over a rule set into one report."
  (:require [hive-spi.guard.rule :as gr]
            [hive-guard.core.match :as gm]
            [malli.core :as m]))

;;; ---------------------------------------------------------------------------
;;; Value objects
;;; ---------------------------------------------------------------------------

(def Example
  "A partial GuardEvent. Phase and harness are filled from the rule."
  [:map {:closed false}
   [:tool/name {:optional true} :string]
   [:tool/input {:optional true} [:maybe :map]]
   [:guard/phase {:optional true} :keyword]
   [:guard/harness {:optional true} :keyword]])

(def Examples
  "The value under `:rule/examples`."
  [:map {:closed false}
   [:fires {:optional true} [:sequential Example]]
   [:passes {:optional true} [:sequential Example]]])

(def Failure
  "One failed check."
  [:map
   [:rule/id :keyword]
   [:check [:enum :check/fires :check/passes :check/input-ignored
            :check/overreach :check/error :check/malformed]]
   [:example {:optional true} :any]
   [:detail {:optional true} :string]])

(def RuleReport
  "The audit of one rule."
  [:map
   [:rule/id :keyword]
   [:status [:enum :ok :failed :unexampled]]
   [:failures [:vector Failure]]])

(def AuditReport
  "The audit of a rule set."
  [:map
   [:rules :int]
   [:ok :int]
   [:failed [:vector :keyword]]
   [:unexampled [:vector :keyword]]
   [:results [:vector RuleReport]]])

(def default-harness :claude-code)

(def benign-examples
  "Everyday calls no :deny rule may refuse. Shared over-reach corpus."
  (let [shell (fn [tool k cmd] {:tool/name tool :tool/input {:command cmd k 30000}})]
    (into [{:tool/name "Read" :tool/input {:file_path "README.md"}}
           {:tool/name "Glob" :tool/input {:pattern "**/*.md"}}]
          (for [[tool k] [["Bash" :timeout] ["mcp__hive__bash" :timeout_ms]]
                cmd      ["ls -la" "pwd" "git status" "git log --oneline -5"
                          "git diff --stat" "echo hello" "wc -l README.md"]]
            (shell tool k cmd)))))

;;; ---------------------------------------------------------------------------
;;; Promote: pure checks over a rule value
;;; ---------------------------------------------------------------------------

(defn examples-of
  "The rule's `:rule/examples`, or nil when absent or empty."
  [rule]
  (let [ex (:rule/examples rule)]
    (when (or (seq (:fires ex)) (seq (:passes ex)))
      ex)))

(defn example->event
  "Complete `example` into a GuardEvent for `rule`."
  [rule example]
  (merge {:guard/phase   (first (sort (:rule/phases rule)))
          :guard/harness (or (first (sort (:rule/harnesses rule))) default-harness)}
         example))

(defn fires?
  "True when `rule` is a candidate for `event` and its match holds.
   Throws what the matcher throws."
  [rule event]
  (and (gr/candidate? rule event)
       (gm/matches? rule event)))

(defn- judge
  "{:fired? bool} or {:error msg} for `rule` over `example`. A stage that threw
   (and so failed the rule closed) is an error carrying `:fault? true`."
  [rule example]
  (binding [gm/*faults* (java.util.ArrayList.)]
    (try (let [fired? (fires? rule (example->event rule example))]
           (if-let [f (first gm/*faults*)]
             {:error (gm/fault-reason f) :fault? true}
             {:fired? fired?}))
         (catch Exception e {:error (or (ex-message e) (str (class e)))}))))

(defn- failure
  [rule check example & [detail]]
  (cond-> {:rule/id (:rule/id rule) :check check :example example}
    detail (assoc :detail detail)))

(defn- expectation-failures
  [rule examples expect-fire? check]
  (vec (for [ex examples
             :let [{:keys [fired? error fault?]} (judge rule ex)]
             :when (or error (not= expect-fire? fired?))]
         (if error
           (cond-> (failure rule :check/error ex error) fault? (assoc :fault? true))
           (failure rule check ex)))))

(defn- judges-input?
  "True when the rule's match declares a condition over the tool input."
  [rule]
  (let [spec (:rule/match rule)]
    (boolean (or (:match/input-pattern spec) (:match/pred spec)))))

(defn input-ignored-failures
  "Mutation check: each :fires example, with its tool input emptied, must stop
   firing when the rule judges input. A rule that still fires does not depend
   on the input its examples vary."
  [rule]
  (if-not (judges-input? rule)
    []
    (vec (for [ex (:fires (examples-of rule))
               :when (seq (:tool/input ex))
               :let [mutant (assoc ex :tool/input {})
                     {:keys [fired?]} (judge rule mutant)]
               :when fired?]
           (failure rule :check/input-ignored mutant)))))

(defn check-examples
  "Every failure of `rule` against its own examples, mutation included.
   [] when the rule carries none or all hold."
  [rule]
  (if-let [ex (examples-of rule)]
    (if-let [explained (m/explain Examples ex)]
      [(failure rule :check/malformed ex (pr-str (:errors explained)))]
      (into (expectation-failures rule (:fires ex) true :check/fires)
            (concat (expectation-failures rule (:passes ex) false :check/passes)
                    (input-ignored-failures rule))))
    []))

(defn overreach-failures
  "Events of `benign` that a :deny or :ask `rule` matches, and those it could
   not judge."
  [rule benign]
  (if (contains? #{:deny :ask} (:rule/verdict rule))
    (vec (for [ex benign
               :let [{:keys [fired? error]} (judge rule ex)]
               :when (or fired? error)]
           (if error
             (failure rule :check/error ex error)
             (failure rule :check/overreach ex))))
    []))

(defn audit-rule
  "RuleReport for `rule`: its example checks plus over-reach against `benign`."
  ([rule] (audit-rule rule benign-examples))
  ([rule benign]
   (let [failures (into (check-examples rule) (overreach-failures rule benign))]
     {:rule/id  (:rule/id rule)
      :status   (cond (seq failures)            :failed
                      (nil? (examples-of rule)) :unexampled
                      :else                     :ok)
      :failures failures})))

(defn audit
  "AuditReport over `rules`."
  ([rules] (audit rules benign-examples))
  ([rules benign]
   (let [results (mapv #(audit-rule % benign) rules)
         ids-of  (fn [status] (into [] (comp (filter #(= status (:status %)))
                                             (map :rule/id))
                                    results))]
     {:rules      (count results)
      :ok         (count (ids-of :ok))
      :failed     (ids-of :failed)
      :unexampled (ids-of :unexampled)
      :results    results})))

(defn examples-hold?
  "True unless `rule` carries examples and one of them fails."
  [rule]
  (empty? (check-examples rule)))

(m/=> examples-of [:=> [:cat :map] [:maybe Examples]])
(m/=> example->event [:=> [:cat :map Example] :map])
(m/=> check-examples [:=> [:cat :map] [:vector Failure]])
(m/=> overreach-failures [:=> [:cat :map [:sequential Example]] [:vector Failure]])
(m/=> audit-rule [:function [:=> [:cat :map] RuleReport]
                  [:=> [:cat :map [:sequential Example]] RuleReport]])
(m/=> audit [:function [:=> [:cat [:sequential :map]] AuditReport]
             [:=> [:cat [:sequential :map] [:sequential Example]] AuditReport]])
(m/=> examples-hold? [:=> [:cat :map] :boolean])
