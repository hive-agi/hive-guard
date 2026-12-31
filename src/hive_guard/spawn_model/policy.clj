;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.spawn-model.policy
  "Pure core of `:guard/spawn-model-policy`: which (provider, model, role) a
   spawn request runs on, and whether the matrix allows it or asks.

     `spawn-requests`  tool call -> the spawn param maps it would start
                       (spawn, batch-spawn, resume, ling-wave dispatch, forge
                       strike, and those inside a `multi` batch)
     `resolve-spawn`   one param map + config view -> {:provider :model :role}
     `evaluate`        matrix + resolved triple -> {:outcome :allow|:ask ...}
     `alternatives`    the allowed \"provider:model\" ids for a role

   Outcomes are :allow and :ask only. Nothing here reads a file, a clock or an
   atom: the world arrives as arguments."
  (:require [clojure.string :as str]
            [hive-guard.spawn-model.matrix :as mx]
            [malli.core :as m]))

;;; --- params -------------------------------------------------------------------

(defn field
  "`m`'s value for `k`, read as a keyword or as its name."
  [m k]
  (when (map? m)
    (let [v (get m k ::absent)]
      (if (= ::absent v) (get m (name k)) v))))

(defn- text [v]
  (let [s (cond (keyword? v) (name v) (some? v) (str v))]
    (when-not (str/blank? s) (str/trim s))))

(defn tool-key
  "`tool-name` without an `mcp__<server>__` prefix, lower-cased."
  [tool-name]
  (some-> tool-name text (str/replace #"^mcp__.+?__" "") str/lower-case))

(defn- command-of [input]
  (some-> (field input :command) text str/lower-case (str/replace #"\s+" " ")))

(def spawn-param-keys
  "The keys of a spawn request that decide its model and role."
  [:model :provider :tier :presets :resume :role :task :prompt])

(defn- pick [m]
  (into {} (keep (fn [k] (let [v (field m k)] (when (some? v) [k v])))) spawn-param-keys))

(def ^:private single-spawn-commands #{"spawn" "resume" "respawn"})

(defn- agent-command
  "The agent verb of `command`, with an `agent ` subdomain prefix dropped."
  [command]
  (some-> command (str/replace #"^agent " "")))

(declare spawn-requests)

(defn- batch-requests [input]
  (let [ops    (field input :operations)
        shared (pick input)]
    (if (sequential? ops)
      (into [] (comp (filter map?) (map #(merge shared (pick %)))) ops)
      [])))

(def special-case-re
  "The tag that declares a special case: `[special-case: <reason>]`,
   case-insensitive. Only a tag OPENING the brief counts (`special-case-of`)."
  #"(?i)\[\s*special-case\s*:\s*:?([a-z0-9][a-z0-9_-]*)\s*\]")

(def conflicting-special-case
  "What `special-case-of` answers for a brief declaring two different reasons;
   it is in no matrix's reason set, so the spawn asks."
  :conflicting-special-cases)

(defn- reason-kw [s] (-> s str/lower-case (str/replace "_" "-") keyword))

(defn special-case-of
  "The special-case reason spawn request `req` declares, as a keyword, or nil.
   The brief is its `task`, else its `prompt` (task wins when both are set).
   The tag must OPEN the brief (leading whitespace allowed); a tag elsewhere
   declares nothing. A brief whose tags name different reasons answers
   `conflicting-special-case`. A wave's common reason rides ::wave-special."
  [req]
  (or (::wave-special req)
      (when-let [brief (or (text (field req :task)) (text (field req :prompt)))]
        (let [all (distinct (map (comp reason-kw second) (re-seq special-case-re brief)))]
          (cond
            (next all) conflicting-special-case
            (re-find (re-pattern (str "^" special-case-re)) brief) (first all))))))

(m/=> special-case-of [:=> [:cat :map] [:maybe :keyword]])

(def max-count-expansion
  "A member `count` above this is judged as this many spawns: enough to trip
   `limit-special`, bounded so a hostile count cannot blow up the judgement."
  64)

(defn- member-count [m]
  (let [c (field m :count)
        n (cond (integer? c) c (string? c) (parse-long (str/trim c)) :else 1)]
    (max 1 (min max-count-expansion (long (or n 1))))))

(defn- wave-requests
  "One request per wave member spawn: a member with `count` n is n spawns.
   A member's own task wins; else the wave's `task`; a reason declared
   through the wave's `tasks` counts only when EVERY task declares the same
   one, since which task lands on which member depends on the strategy."
  [input]
  (let [members (field input :providers)
        tasks   (field input :tasks)
        common  (when (and (sequential? tasks) (seq tasks))
                  (let [rs (map #(special-case-of {:task %}) tasks)]
                    (when (apply = rs) (first rs))))
        shared  (cond-> (pick input) common (assoc ::wave-special common))]
    (if (sequential? members)
      (into [] (comp (filter map?)
                     (mapcat #(repeat (member-count %) (merge shared (pick %)))))
            members)
      [])))

(def dsl-verbs
  "multi `dsl` verbs that start a ling, as the agent command they compile to.
   `a!` (agent dispatch) sends a task to a ling that already runs on its
   model, so it starts nothing and is not judged."
  {"a+" "spawn"})

(defn- dsl-requests [dsl]
  (into [] (comp (filter sequential?)
                 (mapcat (fn [[verb params]]
                           (when-let [cmd (get dsl-verbs (text verb))]
                             [(pick (assoc (if (map? params) params {}) :command cmd))]))))
        dsl))

(defn spawn-requests
  "The spawn param maps (`spawn-param-keys` only) a call to `tool-name` with
   `input` would start. [] for a call that spawns nothing. Pure.

   Covered: agent/swarm spawn, resume, respawn, batch-spawn; ling-wave
   dispatch (members expanded by `count`); forge strike; swarm `dag start`
   (its lings run on the ling default, judged as one spawn); multi
   `operations`, `tool`+`command` and `dsl` (`dsl-verbs`)."
  [tool-name input]
  (let [tool (tool-key tool-name)
        cmd  (command-of input)
        verb (agent-command cmd)]
    (cond
      (not (map? input)) []

      (= tool "multi")
      (let [dsl (field input :dsl)]
        (cond
          (sequential? dsl) (dsl-requests dsl)
          (text (field input :tool)) (spawn-requests (text (field input :tool)) input)
          (sequential? (field input :operations))
          (into [] (comp (filter map?)
                         (mapcat #(spawn-requests (or (field % :tool) "") %)))
                (field input :operations))
          :else []))

      (and (#{"agent" "swarm"} tool) (single-spawn-commands verb)) [(pick input)]
      (and (#{"agent" "swarm"} tool) (= "batch-spawn" verb))       (batch-requests input)
      (and (= "swarm" tool) (= "dag start" cmd))                    [(pick (dissoc input :model :provider))]
      (and (#{"ling-wave" "ling_wave"} tool) (= "dispatch" cmd))   (wave-requests input)
      (and (some? cmd) (str/includes? cmd "forge strike"))          [(pick input)]
      :else [])))

(m/=> spawn-requests [:=> [:cat :any :any] [:vector :map]])


;;; --- role ---------------------------------------------------------------------

(defn- preset-names [presets]
  (cond (nil? presets)        []
        (sequential? presets) (keep text presets)
        :else                 (keep text [presets])))

(def preset-roles
  "Preset-name fragments that name a policy role, first match wins."
  [["review" :review] ["coordinator" :coordinator]])

(defn role-of
  "The POLICY role a spawn plays, read from its presets (a reviewer preset
   gives :review, a coordinator preset :coordinator), else :work. A spawn's
   `role` param is a hive.roles RoleCard id, not a policy role: it is mapped
   by `card-role` in `resolve-spawn`, never read here as one."
  [{:keys [presets]}]
  (let [names (map str/lower-case (preset-names presets))]
    (or (some (fn [[frag r]] (when (some #(str/includes? % frag) names) r)) preset-roles)
        :work)))

(m/=> role-of [:=> [:cat :map] :keyword])

(defn card-role
  "The policy role a RoleCard id stands for (`role/reviewer` -> :review),
   by the same fragments as presets; nil when it names none."
  [card-id]
  (when-let [s (some-> card-id text str/lower-case (str/replace #"^:?role/" ""))]
    (some (fn [[frag r]] (when (str/includes? s frag) r)) preset-roles)))

(m/=> card-role [:=> [:cat :any] [:maybe :keyword]])

;;; --- resolution -----------------------------------------------------------------

(def subscription-routes
  "Model-name families that route to a subscription provider, first match wins:
   the reading of hive-mcp.agent.provider.policy/subscription-routes."
  [[:anthropic #"(?i)^(anthropic/)?claude-" #"(?i)^anthropic/" #{"claude" "anthropic" "opus" "sonnet" "haiku" "fable"}]
   [:chatgpt #"(?i)^(openai/)?(chatgpt|codex-|gpt-(?!oss)|o[1-9](-|$))" #"(?i)^openai/" #{"chatgpt" "gpt" "codex" "openai"}]
   [:kimi #"(?i)^(moonshotai/)?kimi-" nil #{"kimi" "moonshot"}]
   ;; Gemini, whichever substrate serves it (the Code Assist login or the
   ;; Antigravity CLI): the host's spawn router answers vendor "google".
   [:google #"(?i)^(google/|gemini/)?gemini-" #"(?i)^(google|gemini)/" #{"gemini" "google"}]])

(defn subscription-provider
  "The subscription provider `model` routes to by its name, or nil."
  [model]
  (when-let [mdl (text model)]
    (some (fn [[p re _ aliases]]
            (when (or (contains? aliases (str/lower-case mdl)) (re-find re mdl)) p))
          subscription-routes)))

(defn- strip-vendor [provider model]
  (let [strip (some (fn [[p _ s _]] (when (= p provider) s)) subscription-routes)]
    (cond-> model strip (str/replace strip ""))))

(defn parse-prefix
  "[provider model] of a `<provider>:<model>` id whose prefix names a provider
   in `known`, else [nil model]."
  [known model]
  (let [mdl (text model)]
    (if-let [i (some-> mdl (str/index-of ":"))]
      (let [p (keyword (str/lower-case (subs mdl 0 i)))]
        (if (contains? known p) [p (subs mdl (inc i))] [nil mdl]))
      [nil mdl])))

(defn- canonical-model
  "`model` as the matrix names it: a vendor prefix stripped, lower-cased, and
   a bare alias (opus, fable, ...) resolved through the HOST's model aliases
   for that provider first (the alias the spawn will actually run), then the
   matrix's `:aliases`."
  [matrix host-aliases provider model]
  (when-let [mdl (some->> model text (strip-vendor provider) str/lower-case)]
    (or (some-> (get-in host-aliases [provider mdl]) text str/lower-case)
        (get-in matrix [:providers provider :aliases mdl])
        mdl)))

(def ConfigView
  "What resolution reads from host config: the ling type default
   ([:agent-defaults :ling]), [:models :default-model], and each provider's
   `:model-aliases` ([:llm-providers <p> :model-aliases]) as
   {provider-kw {alias-lowercase model}}."
  [:map {:closed false}
   [:ling-default {:optional true} [:maybe :map]]
   [:default-model {:optional true} [:maybe :string]]
   [:model-aliases {:optional true} [:maybe [:map-of :keyword [:map-of :string :string]]]]])

(def provider-aliases
  "Provider spellings the spawn tool accepts for a matrix provider. Gemini is
   judged as vendor :google, the vendor the host's spawn router answers for
   every Gemini substrate (`agy:` included), so the pre-tool rule and the
   spawn admission check read the same matrix row."
  {:claude :anthropic :moonshot :kimi :openai :chatgpt :codex :chatgpt :gpt :chatgpt
   :gemini :google :agy :google :antigravity :google})

(defn provider-kw
  "The vendor a provider value names, as a matrix provider keyword. The
   spellings ling-wave accepts (hive-agent.swarm.wave-params/
   normalize-member-provider): a name, \"vendor:substrate\" or a
   [vendor substrate] pair; the substrate is dropped, the vendor aliased."
  [v]
  (let [vendor (cond
                 (and (sequential? v) (seq v)) (first v)
                 :else (some-> (text v) (str/split #":" 2) first))]
    (when-let [s (text vendor)]
      (let [k (keyword (str/lower-case s))] (get provider-aliases k k)))))

(m/=> provider-kw [:=> [:cat :any] [:maybe :keyword]])

(defn known-providers
  "Provider keywords a `<provider>:` model prefix may name: the matrix's,
   `extra`, and every spelling in `provider-aliases`."
  [matrix extra]
  (-> (set (keys (:providers matrix))) (into extra) (into (keys provider-aliases))))

(def ResolveOpts
  "Ports resolution may consult, each optional and total:
     :card-model (fn [card-id] -> {:model :provider} | nil)  a RoleCard's route
     :run-model  (fn [run-id] -> model-string | nil)          a recorded run's model"
  [:map {:closed false}
   [:card-model {:optional true} ifn?]
   [:run-model {:optional true} ifn?]])

(defn- resume-run-id [req]
  (let [r (field req :resume)]
    (cond (map? r) (text (or (field r :run_id) (field r :run-id)))
          :else    (text r))))

(defn- port [f & args]
  (when f (try (apply f args) (catch Throwable _ nil))))

(defn- cheap-tier? [req]
  (= :cheap (some-> (field req :tier) text str/lower-case keyword)))

(defn- tier-routed?
  "True when the HOST picks the model, not this request: `:tier cheap` with
   no RoleCard and no resume. The tier chain and the router pools choose after
   the pre-tool check, so nothing is predicted here (GUARD-ROUTE-PIN)."
  [req]
  (and (cheap-tier? req) (nil? (field req :role)) (nil? (resume-run-id req))))

(defn- recorded-model
  "[model source] a resume runs on when no card names a model: the run's
   recorded model, else [nil :unknown-resume]. nil for a spawn that is no
   resume."
  [req card run-model]
  (when-let [run-id (and (nil? (:model card)) (resume-run-id req))]
    (if-let [m (text (port run-model run-id))] [m :resume-run] [nil :unknown-resume])))

(defn- configured-model
  "[model source] from the host config view: the ling default's model, else
   `[:models :default-model]`, else [nil :none]."
  [{:keys [ling-default default-model]}]
  (cond (text (field ling-default :model)) [(text (field ling-default :model)) :ling-default]
        (text default-model)               [(text default-model) :default-model]
        :else                              [nil :none]))

(defn- model-source
  "[model source card]: which layer supplies the spawn's model, in the order
   spawn resolves it (see `resolve-spawn`), and the RoleCard route read on the
   way (nil when none)."
  [req view {:keys [card-model run-model]}]
  (let [req-model (when-not (cheap-tier? req) (text (field req :model)))
        card-id   (field req :role)
        card      (when (and (nil? req-model) (some? card-id)) (port card-model card-id))]
    (conj (cond req-model            [req-model :request]
                (tier-routed? req)   [nil :tier-routed]
                (text (:model card)) [(text (:model card)) :role-card]
                :else                (or (recorded-model req card run-model) (configured-model view)))
          card)))

(defn- spawn-provider
  "The provider a spawn runs on: an explicit `:provider`, else the model's
   `<provider>:` prefix, else the card's provider, else the subscription
   family the model routes to, else the ling default's provider."
  [req {:keys [prefix clean source card ling-default]}]
  (or (provider-kw (field req :provider))
      (get provider-aliases prefix prefix)
      (when (= :role-card source) (provider-kw (:provider card)))
      (subscription-provider clean)
      (when (#{:ling-default :default-model} source) (provider-kw (field ling-default :provider)))))

(defn resolve-spawn
  "{:provider kw|nil :model str|nil :role kw :special-case kw|nil :source kw}
   for spawn params `req`, as spawn resolves them:

     model     the request's `:model`. Under `:tier cheap` the HOST routes the
               model (tier chain, router pools), so nothing is predicted
               here: :source :tier-routed, provider and model nil, and
               `evaluate` defers the judgement to the spawn admission check,
               which sees the route that actually runs (GUARD-ROUTE-PIN
               20261215161830-1fb55723; predicting the ling default let a
               pool model run unjudged). Otherwise the
               RoleCard's routed model (`:role` card id, via :card-model),
               else for a resume the run's recorded model (via :run-model;
               none known -> :source :unknown-resume, which asks), else the
               ling default's `:model`, else `[:models :default-model]`
     provider  an explicit `:provider` (vendor part), else a `<provider>:`
               prefix on the model, else the card's provider, else the
               subscription family the model name routes to, else the ling
               default's `:provider`
     role      the RoleCard id's policy role (`card-role`), else the presets'
               (`role-of`)

   `:source` says which layer supplied the model. Pure over its ports."
  ([matrix view req] (resolve-spawn matrix view req {}))
  ([matrix {:keys [extra-providers model-aliases] :as view} req ports]
   (let [[model source card] (model-source req view ports)
         known     (known-providers matrix (concat extra-providers (map first subscription-routes)))
         [prefix clean] (parse-prefix known model)
         provider  (spawn-provider req {:prefix prefix :clean clean :source source :card card
                                        :ling-default (:ling-default view)})]
     {:provider     provider
      :model        (canonical-model matrix model-aliases provider clean)
      :role         (or (card-role (field req :role)) (role-of {:presets (field req :presets)}))
      :special-case (special-case-of req)
      :source       source})))

(m/=> resolve-spawn [:function
                     [:=> [:cat :map :map :map] :map]
                     [:=> [:cat :map :map :map ResolveOpts] :map]])

;;; --- evaluation ---------------------------------------------------------------

(defn model-entry
  "The matrix entry `model` runs under on provider entry `pe`: the provider's
   own `:models` entry for it, else its `:any-model` entry (a provider that
   allows every model it serves, such as a plan-billed OAuth subscription),
   else nil. A listed model always wins, so a `:retired` entry still refuses
   on a provider that otherwise takes any model."
  [pe model]
  (or (get-in pe [:models model])
      (when (some? model) (:any-model pe))))

(m/=> model-entry [:=> [:cat [:maybe :map] [:maybe :string]] [:maybe :map]])

(defn- allowed-by-policy? [matrix provider-entry model-entry role]
  (let [{:keys [allow-tiers roles]} (get-in matrix [:policy (:billing provider-entry)])]
    (boolean (and model-entry
                  (contains? allow-tiers (:tier model-entry))
                  (or (empty? roles) (contains? roles role))))))

(defn alternatives
  "Every \"provider:model\" the matrix allows for `role`, sorted. A provider
   whose `:any-model` entry allows the role is listed as \"provider:*\"."
  [matrix role]
  (vec (sort (concat
              (for [[p pe] (:providers matrix)
                    [mdl me] (:models pe)
                    :when (allowed-by-policy? matrix pe me role)]
                (str (name p) ":" mdl))
              (for [[p pe] (:providers matrix)
                    :let [me (:any-model pe)]
                    :when (and me (allowed-by-policy? matrix pe me role))]
                (str (name p) ":*"))))))

(m/=> alternatives [:=> [:cat :map :keyword] [:vector :string]])

(def special-role
  "The role a special-case model runs in once its reason is accepted."
  :review-special)

(defn special-tier?
  "True when `tier` is one of `billing`'s special-case tiers in `matrix`."
  [matrix billing tier]
  (contains? (get-in matrix [:policy billing :special :tiers]) tier))

(defn- special-why
  "nil when the special-case model may run for `reason` in `role`, else why
   it asks. The spawn's role must be one of the special policy's `:roles`
   (when it names any)."
  [matrix pe me role reason]
  (let [{:keys [reasons roles]} (get-in matrix [:policy (:billing pe) :special])]
    (cond
      (nil? reason)                              :special-case-required
      (not (contains? reasons reason))           :special-case-invalid
      (and (seq roles) (not (contains? roles role))) :role-not-allowed
      (not (contains? (:roles me) special-role)) :role-not-allowed)))

(defn- policy-why
  "Why the matrix asks about `triple`, matrix age aside; :on-policy when it
   allows it."
  [matrix pe me pol special? {:keys [role special-case source]}]
  (cond
    (= :unknown-resume source)                         :unknown-resume-model
    (nil? pe)                                          :unknown-provider
    (nil? me)                                          :off-matrix
    special?                                           (or (special-why matrix pe me role special-case) :on-policy)
    (not (contains? (:allow-tiers pol) (:tier me)))    :tier-not-allowed
    (not (allowed-by-policy? matrix pe me role))       :role-not-allowed
    :else                                              :on-policy))

(defn stale-tolerated?
  "True when a STALE matrix still lets this on-policy verdict through without
   an ask: a plan-billed (subscription) model of the plan's `:allow-tiers`
   (the frontier), not a special-case tier. An out-of-date table can only be
   wrong about what the frontier is, and a subscription model costs nothing
   per call, so stopping the whole swarm on the matrix's birthday is worse
   than a warning. Usage-billed and premium models still ask."
  [pe me special?]
  (and (= :plan (:billing pe)) (not special?) (some? me)))

(defn- deferred-verdict
  "The verdict for a `:tier-routed` triple: allowed here, because the host
   picks the model after this check and the spawn admission judges the route
   that actually runs (GUARD-ROUTE-PIN)."
  [triple]
  (merge (select-keys triple [:provider :model :role :source :special-case])
         {:outcome :allow :why :deferred-to-admission :alternatives []}))

(defn- matrix-why
  "Why the matrix asks about `triple`, matrix age included; :on-policy when
   it allows it. A stale matrix asks unless `stale-tolerated?`."
  [matrix {:keys [pe me pol special? stale?]} triple]
  (let [base (policy-why matrix pe me pol special? triple)]
    (cond
      (not= :on-policy base)                                base
      (and stale? (not (stale-tolerated? pe me special?)))  :stale-matrix
      :else                                                 :on-policy)))

(defn- verdict-notes
  "The optional keys of a verdict: the stale-matrix warning on an allowed
   verdict, and a special-case tier's accepted reasons."
  [{:keys [pol special? stale?]} why]
  (merge (when (and stale? (= :on-policy why)) {:warn :stale-matrix})
         (when special? {:special-reasons (vec (sort (get-in pol [:special :reasons])))})))

(defn- matrix-verdict
  "`evaluate` for a triple the request itself resolves, judged against the
   matrix."
  [matrix {:keys [provider model role] :as triple} now-ms]
  (let [pe     (get-in matrix [:providers provider])
        me     (model-entry pe model)
        facts  {:pe pe :me me
                :pol (get-in matrix [:policy (:billing pe)])
                :special? (boolean (and me (special-tier? matrix (:billing pe) (:tier me))))
                :stale? (mx/stale? matrix now-ms)}
        why    (matrix-why matrix facts triple)
        on?    (= :on-policy why)
        triple (cond-> triple (and (:special? facts) on?) (assoc :role special-role))]
    (merge (select-keys triple [:provider :model :role :source :special-case])
           {:outcome      (if on? :allow :ask)
            :why          why
            :tier         (:tier me)
            :billing      (:billing pe)
            :alternatives (if on? [] (alternatives matrix role))}
           (verdict-notes facts why))))

(defn evaluate
  "The verdict for one resolved `triple` at `now-ms`:
   {:outcome :allow|:ask :why kw :provider :model :role :tier :billing
    :alternatives [..] :warn kw?}. :why is :on-policy, :stale-matrix,
   :unknown-provider, :unknown-resume-model, :off-matrix, :tier-not-allowed,
   :role-not-allowed, :deferred-to-admission (a `:tier-routed` request,
   allowed here and judged by the spawn admission check on the route that
   actually runs), or, for a model of a special-case tier,
   :special-case-required (no reason declared) or :special-case-invalid (a
   reason outside the matrix's set, or conflicting tags). A special-case
   model with a valid reason runs in `special-role`. A stale matrix asks
   (:stale-matrix) unless `stale-tolerated?`, which allows with
   :warn :stale-matrix."
  [matrix triple now-ms]
  (if (= :tier-routed (:source triple))
    (deferred-verdict triple)
    (matrix-verdict matrix triple now-ms)))


(defn limit-special
  "`verdicts` (one spawn call's) with every allowed special-case verdict past
   the matrix's `:max-per-call` (default 1) turned into an ask
   (:special-case-limit). Pure."
  [matrix verdicts]
  (let [cap (fn [v] (get-in matrix [:policy (:billing v) :special :max-per-call] 1))]
    (first
     (reduce (fn [[acc n] v]
               (if (and (= :allow (:outcome v)) (special-tier? matrix (:billing v) (:tier v)))
                 (if (< n (cap v))
                   [(conj acc v) (inc n)]
                   [(conj acc (assoc v :outcome :ask :why :special-case-limit
                                     :role (:role v) :alternatives (alternatives matrix :review)))
                    n])
                 [(conj acc v) n]))
             [[] 0]
             verdicts))))

(m/=> limit-special [:=> [:cat :map [:sequential :map]] [:vector :map]])

(m/=> evaluate [:=> [:cat :map :map :int]
                [:map [:outcome [:enum :allow :ask]] [:why :keyword]]])

(defn grant-key
  "What an operator yes to a verdict covers: its (provider, model, role)."
  [{:keys [provider model role]}]
  [provider model role])

(def why-text
  {:stale-matrix     "the model matrix is older than its :matrix/max-age-days, so the frontier may have moved"
   :unknown-provider "the provider is not in the model matrix"
   :off-matrix       "the model is not in the provider's model matrix"
   :tier-not-allowed "the model's tier is below what this provider's billing allows"
   :role-not-allowed "this provider's billing allows the model only for other roles"
   :special-case-required "this premium model runs only for a declared special case: tag the task [special-case: <reason>]"
   :special-case-invalid  "the declared special-case reason is not one the model matrix accepts"
   :special-case-limit    "only one premium special-case spawn is allowed per call"
   :unknown-resume-model  "this resume names no model and the run's recorded model is unknown"
   :matrix-invalid        "the model matrix is unreadable or does not conform to its schema"})

(defn ask-detail
  "The operator-facing text for the asking verdicts `vs`, requested by
   `coordinator`. One line per distinct (provider, model, role)."
  [vs coordinator matrix-version]
  (str "Spawn model outside policy (matrix " matrix-version "), requested by "
       (or coordinator "an unknown caller") ":\n"
       (str/join "\n"
                 (for [v vs]
                   (str "- provider " (or (some-> (:provider v) name) "?")
                        ", model " (or (:model v) "?")
                        ", tier " (or (some-> (:tier v) name) "none")
                        ", billing " (or (some-> (:billing v) name) "unknown")
                        ", role " (name (:role v))
                        (when-let [sc (:special-case v)] (str ", declared special case " (name sc)))
                        ": " (get why-text (:why v) (some-> (:why v) name))
                        (when (seq (:special-reasons v))
                          (str " (accepted reasons: " (str/join ", " (map name (:special-reasons v))) ")"))
                        ". Allowed for this role: "
                        (if (seq (:alternatives v)) (str/join ", " (:alternatives v)) "none"))))
       "\nA yes runs the spawn on that model and is remembered for this (provider, model, role); "
       "a no, or no answer, runs nothing."))

(m/=> ask-detail [:=> [:cat [:sequential :map] :any :any] :string])
