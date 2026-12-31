(ns hive-guard.model-call-test
  "Acceptance for hive-guard.model-call.

   THE POLICY IS DATA. `policy-table` declares one row per
   {provider model -> expected outcome}; every assertion is derived from the
   rows, never from an ad-hoc assert. `mutants` declares named broken
   implementations of the decision and `kill-matrix` pins the single row that
   must kill each one.

   Every port is passed as data; nothing is redefined."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.ledger :as gl]
            [hive-guard.model-call :as mc]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as p]))

(def base (mx/read-default))

(def overlay
  "Today's operator overlay (~/.config/hive-mcp/model-matrix.edn of
   2026-12-15: venice:deepseek-v4-1-flash-1214 only) pinned as data, so the
   suite states the matrix it judges against and does not follow a later edit."
  {:matrix/version "2026-12-15.venice-1214-only"
   :matrix/updated-at #inst "2026-12-15T14:55:00.000-00:00"
   :matrix/max-age-days 60
   :providers {:venice {:models {"deepseek-v4-1-flash-1214" {:tier :cheap}
                                 "deepseek-v4-1-flash"      {:tier :retired}}}}
   :policy {:plan {:allow-tiers #{:cheap}
                   :special {:tiers #{} :reasons #{}}}
            :usage {:allow-tiers #{:cheap} :roles #{}}}})

(def matrix
  "The matrix the card names: today's overlay merged over the shipped default."
  (mx/merge-matrix base overlay))

(def fresh-now
  "Ten days after the merged matrix was written: inside its max age."
  (+ (inst-ms (:matrix/updated-at matrix)) (* 10 86400000)))

(def stale-now
  "Past :matrix/max-age-days (60), so the matrix is stale."
  (+ (inst-ms (:matrix/updated-at matrix)) (* 61 86400000)))

(def allowed-now
  "What the policy allows for an in-process call on this matrix."
  ["venice:deepseek-v4-1-flash-1214"])

(def policy-table
  "One row per question the card asks. :expected is the answer the decision
   must give; :why is the policy reason the deny must name; :allowed pins the
   allowed set a deny must carry; :now overrides the clock; :matrix-source
   :invalid makes the row a matrix that fails to load. :acceptance marks the
   rows the card's acceptance line names, and nothing else is marked."
  [{:id :venice-1214-allowed
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "venice" :model "deepseek-v4-1-flash-1214"}
    :expected {:outcome :allow}}
   {:id :venice-1214-keyword-provider-allowed
    :req {:consumer :hive-ingestor :phase :summarize
          :provider :venice :model "deepseek-v4-1-flash-1214"}
    :expected {:outcome :allow}}
   {:id :venice-older-flash-denied
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "venice" :model "deepseek-v4-1-flash"}
    :expected {:outcome :deny :why :tier-not-allowed :allowed allowed-now}}
   {:id :venice-mistral-denied
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "venice" :model "mistral-small-3-2-24b-instruct"}
    :expected {:outcome :deny :why :off-matrix :allowed allowed-now}}
   {:id :chatgpt-gpt-6-sol-denied
    :acceptance true
    :req {:consumer :hive-ingestor :phase :connect
          :provider "chatgpt" :model "gpt-6-sol"}
    :expected {:outcome :deny :why :off-matrix :allowed allowed-now}}
   {:id :anthropic-haiku-denied
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "anthropic" :model "claude-haiku-5-5"}
    :expected {:outcome :deny :why :tier-not-allowed :allowed allowed-now}}
   {:id :nil-provider-haiku-denied
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider nil :model "claude-haiku-5-5"}
    :expected {:outcome :deny :why :tier-not-allowed :allowed allowed-now}}
   {:id :nil-provider-1214-resolves-to-venice
    :acceptance true
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider nil :model "deepseek-v4-1-flash-1214"}
    :expected {:outcome :allow :provider :venice}}
   {:id :prefixed-model-allowed
    :req {:consumer :hive-ingestor :phase :other
          :provider nil :model "venice:deepseek-v4-1-flash-1214"}
    :expected {:outcome :allow :provider :venice}}
   {:id :anthropic-opus-denied-by-the-pin
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "anthropic" :model "claude-opus-5-5"}
    :expected {:outcome :deny :why :tier-not-allowed :allowed allowed-now}}
   {:id :special-case-tier-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "anthropic" :model "claude-fable-5-2"}
    :expected {:outcome :deny :why :tier-not-allowed :allowed allowed-now}}
   {:id :unknown-provider-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "mystery" :model "m-1"}
    :expected {:outcome :deny :why :unknown-provider :allowed allowed-now}}
   {:id :model-no-provider-lists-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider nil :model "mystery-model-1"}
    :expected {:outcome :deny :why :unknown-provider :allowed allowed-now}}
   {:id :explicit-wrong-provider-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "groq" :model "deepseek-v4-1-flash-1214"}
    :expected {:outcome :deny :why :off-matrix :allowed allowed-now}}
   {:id :stale-matrix-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "venice" :model "deepseek-v4-1-flash-1214"}
    :now stale-now
    :expected {:outcome :deny :why :stale-matrix :allowed allowed-now}}
   {:id :matrix-load-failure-denied
    :req {:consumer :hive-ingestor :phase :synthesize
          :provider "venice" :model "deepseek-v4-1-flash-1214"}
    :matrix-source :invalid
    :expected {:outcome :deny :why :matrix-invalid :allowed []}}])

;;; --- the declared policy table ------------------------------------------------------

(defn row-ports
  "The ports one table `row` is judged through; `deny!` is the ledger port."
  ([row] (row-ports row nil))
  ([{:keys [now matrix-source]} deny!]
   {:matrix (if (= :invalid matrix-source)
              (constantly {:invalid {:read "boom"}})
              (constantly {:matrix matrix}))
    :now    (constantly (long (or now fresh-now)))
    :deny!  deny!}))

(defn row-answer
  "The decision `decide` gives for one table `row`."
  ([row] (row-answer row nil))
  ([row deny!] (mc/decide (:req row) (row-ports row deny!))))

(defn expected-holds?
  "True when `res` satisfies the `row`'s expected answer: the outcome, the
   policy reason a deny must name, the allowed set, and the shape of an allow."
  [row res]
  (let [{:keys [outcome why allowed]} (:expected row)]
    (if (= :allow outcome)
      (= {:outcome :allow} res)
      (and (= :deny (:outcome res))
           (string? (:reason res))
           (seq (str/trim (:reason res)))
           (or (nil? why) (str/includes? (:reason res) (get p/why-text why)))
           (or (nil? allowed) (= allowed (:allowed res)))))))

;;; --- acceptance, derived from the table ---------------------------------------------

(deftest the-declared-policy-table-holds
  (doseq [{:keys [id req] :as row} policy-table]
    (testing (str id " " (pr-str req))
      (is (expected-holds? row (row-answer row))
          (pr-str (row-answer row))))))

(deftest the-pure-evaluate-agrees-with-decide
  (doseq [{:keys [id req now matrix-source] :as row} policy-table
          :when (not= :invalid matrix-source)]
    (testing id
      (is (= (row-answer row)
             (mc/evaluate matrix req (long (or now fresh-now))))
          "evaluate on the merged matrix answers what decide answers"))))

(deftest the-acceptance-rows-are-present
  (let [ids (set (map :id policy-table))
        required #{:venice-1214-allowed :venice-older-flash-denied
                   :venice-mistral-denied :chatgpt-gpt-6-sol-denied
                   :anthropic-haiku-denied :nil-provider-haiku-denied
                   :nil-provider-1214-resolves-to-venice}]
    (is (every? ids required) "every question the card's acceptance line names has a row")
    (is (= (set (keep #(when (:acceptance %) (:id %)) policy-table)) required)
        "and the acceptance marks name exactly those rows")))

(deftest a-nil-provider-resolves-through-the-single-listing-provider
  (doseq [{:keys [id req expected]} policy-table
          :let [want (:provider expected)]
          :when want]
    (is (= want (:provider (mc/resolve-request matrix req))) (str id)))
  (testing "two providers listing one model resolve to no provider"
    (let [both (assoc-in matrix [:providers :anthropic :models
                                 "deepseek-v4-1-flash-1214"] {:tier :frontier})]
      (is (nil? (:provider (mc/resolve-request both {:provider nil
                                                     :model "deepseek-v4-1-flash-1214"})))))))

(deftest the-in-process-role-is-what-the-matrix-judges
  (doseq [{:keys [id req matrix-source]} policy-table
          :when (not= :invalid matrix-source)]
    (is (= :internal (:role (mc/resolve-request matrix req))) (str id))))

;;; --- the pure core: a policy ask is never an allow -----------------------------------

(deftest a-policy-ask-becomes-a-deny
  (doseq [v [{:outcome :ask :why :off-matrix :alternatives []}
             {:outcome :ask :why :stale-matrix :alternatives ["a:b"]}
             {:outcome :ask :why :matrix-invalid :alternatives []}
             {:outcome :ask :why :special-case-required :alternatives []}
             {:outcome :ask :why :unknown-provider :alternatives []}
             {:outcome :deny :why :off-matrix :alternatives []}]]
    (testing (pr-str v)
      (is (= :deny (:outcome (mc/verdict->result v))))
      (is (= (:alternatives v) (:allowed (mc/verdict->result v)))))))

(deftest evaluate-is-total-on-a-broken-matrix
  (is (= :deny (:outcome (mc/evaluate {:not "a matrix"}
                                      {:provider "venice" :model "x"} fresh-now))))
  (is (= :deny (:outcome (mc/evaluate matrix {:provider "venice" :model "x"})))))

;;; --- the effect: decide --------------------------------------------------------------

(defn- recording-deny
  "A :deny! port collecting the entries it is handed."
  []
  (let [entries (atom [])]
    [entries (fn [e] (swap! entries conj e) nil)]))

(deftest decide-allows-without-touching-the-ledger-port
  (let [[entries deny!] (recording-deny)
        row {:req {:consumer :hive-ingestor :phase :synthesize
                   :provider "venice" :model "deepseek-v4-1-flash-1214"}}]
    (is (= {:outcome :allow} (row-answer row deny!)))
    (is (empty? @entries))))

(deftest decide-hands-every-deny-to-the-ledger-port
  (doseq [{:keys [id req] :as row} policy-table
          :when (= :deny (get-in row [:expected :outcome]))]
    (let [[entries deny!] (recording-deny)
          res (row-answer row deny!)]
      (testing id
        (is (= 1 (count @entries)) "one deny, one ledger entry")
        (when-let [e (first @entries)]
          (is (= mc/rule-id (:rule-id e)))
          (is (= (:reason res) (:reason e)))
          (is (= (:model req) (:model e)))
          (is (= (:consumer req) (:consumer e)))
          (is (= (:phase req) (:phase e))))))))

(deftest into-ledger-records-through-one-record-call
  (let [entries (atom [])
        l (reify gl/IGuardLedger
            (record! [_ e] (swap! entries conj e) nil)
            (tallies [_] gl/empty-tallies)
            (close! [_] nil))
        deny! (mc/into-ledger l)]
    (mc/decide {:consumer :c :phase :p :provider "chatgpt" :model "gpt-6-sol"}
               {:matrix (constantly {:matrix matrix})
                :now (constantly fresh-now) :deny! deny!})
    (is (= 1 (count @entries)))
    (is (= mc/rule-id (:rule-id (first @entries))))
    (is (nil? (mc/into-ledger nil)) "a nil ledger records nothing")))

(deftest a-failing-ledger-port-never-changes-the-answer
  (let [row {:req {:consumer :c :phase :p :provider "chatgpt" :model "gpt-6-sol"}}]
    (is (= (row-answer row)
           (row-answer row (fn [_] (throw (ex-info "ledger down" {})))))
        "the deny is reported even when the ledger throws")))

(deftest a-matrix-load-failure-is-a-deny-with-the-error-in-the-reason
  (let [[entries deny!] (recording-deny)
        row (first (filter #(= :matrix-load-failure-denied (:id %)) policy-table))
        res (row-answer row deny!)]
    (is (= :deny (:outcome res)))
    (is (str/includes? (:reason res) "boom"))
    (is (= [] (:allowed res)))
    (is (= 1 (count @entries)) "a load failure is recorded too")))

(deftest a-throwing-matrix-port-is-a-deny
  (let [res (mc/decide {:consumer :c :phase :p :provider "venice"
                        :model "deepseek-v4-1-flash-1214"}
                       {:matrix (fn [] (throw (ex-info "no disk" {})))
                        :now (constantly fresh-now) :deny! nil})]
    (is (= :deny (:outcome res)))
    (is (str/includes? (:reason res) "no disk"))))

(deftest a-broken-clock-cannot-turn-a-deny-into-a-crash
  (let [res (mc/decide {:consumer :c :phase :p :provider "chatgpt" :model "gpt-6-sol"}
                       {:matrix (constantly {:matrix matrix})
                        :now (fn [] (throw (ex-info "clock" {})))
                        :deny! nil})]
    (is (= :deny (:outcome res)))))

(deftest decide-reads-a-changed-overlay-at-the-next-call
  (let [f (java.io.File/createTempFile "model-matrix" ".edn")
        path (.getPath f)
        ps {:matrix #(mx/load-matrix {:overlay-path path})
            :now    (constantly fresh-now)
            :deny!  nil}
        req {:consumer :hive-ingestor :phase :synthesize
             :provider "venice" :model "deepseek-v4-1-flash-1214"}]
    (try
      (spit f (pr-str overlay))
      (is (= {:outcome :allow} (mc/decide req ps)))
      (testing "the operator lifts the pin: the same call is denied at the next decide"
        (spit f (pr-str {:providers {:venice {:models {"deepseek-v4-1-flash-1214"
                                                       {:tier :retired}}}}}))
        (.setLastModified f (+ 5000 (.lastModified f)))
        (mx/clear-cache!)
        (is (= :deny (:outcome (mc/decide req ps)))))
      (finally
        (.delete f)
        (mx/clear-cache!)))))

(deftest decide-judges-the-clock-it-is-given
  (let [req {:consumer :hive-ingestor :phase :synthesize
             :provider "venice" :model "deepseek-v4-1-flash-1214"}]
    (doseq [[now outcome] [[fresh-now :allow] [stale-now :deny]]]
      (is (= outcome (:outcome (mc/decide req {:matrix (constantly {:matrix matrix})
                                               :now (constantly now)
                                               :deny! nil})))
          (str "at " now)))))

(deftest set-ports-refuses-a-non-conforming-port-and-nil-restores-defaults
  (try
    (is (thrown? clojure.lang.ExceptionInfo (mc/set-ports! {:matrix "not-a-fn"})))
    (is (map? (mc/set-ports! {:now (constantly 1)})))
    (is (= 1 ((:now (mc/ports)))))
    (finally (mc/set-ports! nil)))
  (is (not= 1 ((:now (mc/ports)))) "nil restores the defaults"))

;;; --- mutants, each killed by a named table row --------------------------------------

(defn- judged
  "The spawn-model policy verdict for `row` on `m`."
  [m row]
  (p/evaluate m (mc/resolve-request m (:req row)) (long (or (:now row) fresh-now))))

(def mutants
  "Named broken implementations of the decision. Each :apply answers what that
   mutant would answer for one table row. A mutant is killed by a row when its
   answer contradicts that row's :expected."
  [{:name :ask->:allow
    :why "a policy :ask mapped to :allow instead of :deny (the spawn guard's verdict kept)"
    :apply (fn [row]
             (let [v (judged matrix row)]
               (if (= :ask (:outcome v))
                 {:outcome :allow}
                 (mc/verdict->result v))))}
   {:name :load-failure->:allow
    :why "a matrix that fails to load answers :allow instead of :deny (fail open)"
    :apply (fn [row]
             (let [{:keys [invalid]} ((:matrix (row-ports row)))]
               (if invalid {:outcome :allow} (row-answer row))))}
   {:name :stale-matrix->:allow
    :why "a stale matrix is tolerated for a usage-billed model"
    :apply (fn [row]
             (mc/verdict->result
              (judged (assoc matrix :matrix/max-age-days 100000) row)))}
   {:name :unknown-provider->:allow
    :why "a provider the matrix does not know answers :allow"
    :apply (fn [row]
             (if (= :unknown-provider (get-in row [:expected :why]))
               {:outcome :allow}
               (row-answer row)))}])

(def kill-matrix
  "mutant name -> the ONE table row pinned to kill it."
  {:ask->:allow              :chatgpt-gpt-6-sol-denied
   :load-failure->:allow     :matrix-load-failure-denied
   :stale-matrix->:allow     :stale-matrix-denied
   :unknown-provider->:allow :unknown-provider-denied})

(defn- row-by-id [id] (first (filter #(= id (:id %)) policy-table)))

(defn- rows-killing
  "The ids of the table rows a `mutant` contradicts."
  [mutant]
  (into [] (comp (filter #(not (expected-holds? % ((:apply mutant) %))))
                 (map :id))
        policy-table))

(deftest the-real-decision-survives-every-row
  (doseq [{:keys [id] :as row} policy-table]
    (is (expected-holds? row (row-answer row)) (str "the real decision holds row " id))))

(deftest every-mutant-is-killed-by-its-pinned-row
  (doseq [{:keys [name why] :as m} mutants]
    (testing (str name ": " why)
      (let [pinned (get kill-matrix name)
            killed (rows-killing m)]
        (is (some? pinned) (str name " is pinned in the kill matrix"))
        (is (some #(= pinned %) killed)
            (str name " survived its pinned row " pinned
                 "; it contradicts: " (pr-str killed)))))))

(deftest the-kill-matrix-pins-every-mutant-and-a-real-row
  (is (= (set (map :name mutants)) (set (keys kill-matrix))))
  (doseq [[n row-id] kill-matrix]
    (is (some? (row-by-id row-id)) (str n " names a row of the table"))))
