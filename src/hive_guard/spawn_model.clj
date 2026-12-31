;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.spawn-model
  "`:guard/spawn-model-policy`: every ling spawn (spawn, batch-spawn, resume,
   ling-wave dispatch, forge strike) is checked against the provider x model
   matrix before it runs; a model outside policy raises an operator :ask.

   Strata:
     PURE    `hive-guard.spawn-model.policy` (resolution, evaluation, text)
             and `hive-guard.spawn-model.matrix` (schema, merge, staleness).
     PORTS   `Ports`: the matrix, the host config view, the clock and the
             operator approvals. `ports*` holds the live ones; tests pass their
             own to `pending-asks` and never redefine a var.
     WIRING  `pred-spawn-model-off-policy` (the `:match/pred`), `enricher`
             (the operator-facing detail), `on-operator-yes` (records the
             approval the host's ask resolution saw), `install!`.

   Approvals are remembered per (provider, model, role) and session, so a
   batch asks once and a later spawn of the same triple does not ask again.
   They are written only by `on-operator-yes`, which only the host calls,
   after the operator's yes."
  (:require [clojure.string :as str]
            [hive-guard.spawn-model.grants :as grants]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as policy]
            [malli.core :as m]
            [malli.error :as me]))

(def rule-id :guard/spawn-model-policy)
(def pred-key :pred/spawn-model-off-policy)
(def enricher-key :hive-guard/spawn-model-detail)

;;; --- ports -------------------------------------------------------------------

(def Ports
  "The world the guard reads, each a fn:
     :matrix     (fn [] {:matrix m} | {:invalid errors})
     :config     (fn [] policy/ConfigView)
     :now        (fn [] epoch-ms)
     :granted?   (fn [session [provider model role] now] bool)
     :card-model (fn [role-card-id] {:model :provider} | nil)
     :run-model  (fn [run-id] model-string | nil)"
  [:map
   [:matrix ifn?] [:config ifn?] [:now ifn?] [:granted? ifn?]
   [:card-model ifn?] [:run-model ifn?]])

(defn- soft-resolve [sym]
  (try (when (find-ns (symbol (namespace sym))) (resolve sym))
       (catch Throwable _ nil)))

(defn- host-get [get-in-config path]
  (try (get-in-config path) (catch Throwable _ nil)))

(defn host-model-aliases
  "{provider-kw {alias-lowercase model}} from the host's
   [:llm-providers <p> :model-aliases]. Pure over the config map."
  [llm-providers]
  (into {} (for [[p entry] llm-providers
                 :let [as (:model-aliases entry)]
                 :when (map? as)]
             [(keyword (name p))
              (into {} (for [[a v] as :when (string? v)] [(str/lower-case (name a)) v]))])))

(m/=> host-model-aliases [:=> [:cat :any] [:map-of :keyword [:map-of :string :string]]])

(defn host-config-view
  "The live config view, read from the host's config (hive-mcp.config.core)
   at call time, soft-resolved: an absent host answers an empty view."
  []
  (if-let [get-in-config (soft-resolve 'hive-mcp.config.core/get-in-config)]
    {:ling-default  (host-get get-in-config [:agent-defaults :ling])
     :default-model (let [v (host-get get-in-config [:models :default-model])] (when (string? v) v))
     :model-aliases (host-model-aliases (host-get get-in-config [:llm-providers]))}
    {}))

(m/=> host-config-view [:=> [:cat] policy/ConfigView])

(defn host-card-model
  "The {:model :provider} a hive.roles RoleCard routes to, through the live
   role subsystem (store + router), soft-resolved; nil when the card, the
   subsystem or its model is absent, or anything throws."
  [card-id]
  (try
    (when-let [subsystem (soft-resolve 'hive-knowledge.role-addon/role-subsystem)]
      (let [{:keys [store router]} (subsystem)
            norm     (soft-resolve 'hive-knowledge.role.composer/normalize-role-ref)
            get-role (soft-resolve 'hive-contracts.role.ports/get-role)
            resolve  (soft-resolve 'hive-contracts.role.ports/resolve-model)]
        (when (and store router norm get-role resolve)
          (when-let [card (get-role store (norm (if (keyword? card-id) card-id (str card-id))))]
            (when-let [ref (:role/model card)]
              (not-empty (select-keys (resolve router ref) [:model :provider])))))))
    (catch Throwable _ nil)))

(defn host-run-model
  "The model chat-point run `run-id` recorded, through hive-agent's default
   chat-point store, soft-resolved; nil when unknown."
  [run-id]
  (try
    (let [store   (soft-resolve 'hive-agent.loop.chat-point/default-store)
          get-run (soft-resolve 'hive-agent.loop.chat-point/get-run)]
      (when (and store get-run)
        (let [m (get-in (get-run (store) run-id) [:run/meta :model])]
          (when (string? m) m))))
    (catch Throwable _ nil)))

(defn default-ports []
  {:matrix     mx/load-matrix
   :config     host-config-view
   :now        #(System/currentTimeMillis)
   :granted?   grants/granted?
   :card-model host-card-model
   :run-model  host-run-model})

(m/=> default-ports [:=> [:cat] Ports])

(defonce ^:private ports* (atom nil))

(defn ports [] (or @ports* (default-ports)))

(m/=> ports [:=> [:cat] Ports])

(defn set-ports!
  "Replace the live ports (merged over the defaults); nil restores the
   defaults. Throws on a merge that does not conform to `Ports`, so a
   misconfigured port fails at installation, not at a spawn. Returns the
   new ports."
  [p]
  (let [merged (merge (default-ports) p)]
    (when-let [e (m/explain Ports merged)]
      (throw (ex-info "spawn-model ports do not conform" {:errors (me/humanize e)})))
    (reset! ports* (when (some? p) merged))
    merged))

(m/=> set-ports! [:=> [:cat [:maybe :map]] Ports])

;;; --- evaluation over an event --------------------------------------------------

(defn session-of
  "Who an approval belongs to: the event's session id, else its agent id."
  [event]
  (some #(when (and (string? %) (not (str/blank? %))) %)
        [(:session/id event) (:agent/id event)]))

(m/=> session-of [:=> [:cat :map] [:maybe :string]])

(def ^:private harness-uuid
  #"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

(defn session-key
  "The ONE key an operator approval is filed under (`on-operator-yes`) and
   looked up under (`pending-asks`, `admission-refusal`), so the yes given at
   pre-tool is the yes the spawn admission sees.

   A harness session uuid (Claude Code's hook `session_id`) and the
   coordinator lane the host stamps for that session (`coordinator:<first 8
   hex>`, hive-mcp's spawner and `_caller_id`) name the same session, so both
   read as `coordinator:<first 8 hex>`. Every other id is its own key. nil
   for a blank or non-string id."
  [id]
  (when (and (string? id) (not (str/blank? id)))
    (if (re-matches harness-uuid id)
      (str "coordinator:" (str/lower-case (subs id 0 8)))
      id)))

(m/=> session-key [:=> [:cat :any] [:maybe :string]])

(defn- trusted-agent-id
  "The event's agent id when the transport stamped or the host verified it;
   nil for a model-written claim."
  [event]
  (when (#{:verified :transport} (:agent/id-source event)) (:agent/id event)))

(defn grant-sessions
  "Every `session-key` an approval on `event` is filed under: the event's
   session (`session-of`), its trusted caller id (the spawner hive-mcp's
   admission route names), and the prompted call's own `sessions`."
  [event sessions]
  (vec (distinct (keep session-key (concat [(session-of event) (trusted-agent-id event)]
                                           sessions)))))

(m/=> grant-sessions [:=> [:cat :map [:maybe [:sequential :any]]] [:vector :string]])

(defn- approved-for?
  "True when the operator approved grant key `k` for any of `sessions`
   (each read through `session-key`)."
  [granted? sessions k now]
  (boolean (some #(granted? % k now) (distinct (keep session-key sessions)))))

(defn evaluate-event
  "{:verdicts [..] :matrix m} for every spawn `event`'s tool call would start,
   or {:verdicts []} when it starts none. An unreadable or invalid matrix
   asks for every spawn (:why :matrix-invalid): never a silent allow, never a
   deny."
  [event {:keys [matrix config now card-model run-model]}]
  (let [reqs (policy/spawn-requests (:tool/name event) (:tool/input event))]
    (if (empty? reqs)
      {:verdicts []}
      (let [{mtx :matrix invalid :invalid} (matrix)
            t     (long (now))
            view  (or (config) {})
            ropts {:card-model card-model :run-model run-model}]
        (if invalid
          {:verdicts (vec (for [r reqs]
                            (assoc (select-keys (policy/resolve-spawn {} view r ropts) [:provider :model :role])
                                   :outcome :ask :why :matrix-invalid :alternatives []
                                   :invalid invalid)))}
          {:matrix mtx
           :verdicts (policy/limit-special
                      mtx (mapv #(policy/evaluate mtx (policy/resolve-spawn mtx view % ropts) t) reqs))})))))

(m/=> evaluate-event [:=> [:cat :map :map] [:map [:verdicts [:vector :map]]]])

(def unremembered-whys
  "Asks an earlier approval never covers: an invalid matrix (the operator
   approved a model, not an unreadable table) and a premium model without an
   accepted special case (each such spawn is its own decision). A stale-matrix
   ask IS rememberable per (session, provider, model, role), so one yes per
   triple carries a session past the matrix's max age."
  #{:matrix-invalid :special-case-required :special-case-invalid :special-case-limit})

(defn pending-asks
  "The distinct asking verdicts of `event` its session has not already had
   approved. An ask in `unremembered-whys` is never covered by an approval."
  ([event] (pending-asks event (ports)))
  ([event {:keys [granted? now] :as ps}]
   (let [{:keys [verdicts matrix]} (evaluate-event event ps)
         sessions (grant-sessions event nil)
         t (long (now))]
     {:matrix matrix
      :asks (->> verdicts
                 (filter #(= :ask (:outcome %)))
                 (remove #(and (not (contains? unremembered-whys (:why %)))
                               (approved-for? granted? sessions (policy/grant-key %) t)))
                 (reduce (fn [acc v] (if (some #(= (policy/grant-key %) (policy/grant-key v)) acc)
                                       acc (conj acc v)))
                         []))})))

(m/=> pending-asks [:function
                    [:=> [:cat :map] [:map [:asks [:vector :map]]]]
                    [:=> [:cat :map :map] [:map [:asks [:vector :map]]]]])

(defn pred-spawn-model-off-policy
  "`:match/pred`: the call starts at least one spawn whose resolved model is
   outside policy and not yet approved for this session. Total."
  [event _match-spec]
  (boolean (seq (:asks (pending-asks event)))))

(m/=> pred-spawn-model-off-policy [:=> [:cat :map :any] :boolean])

(defn detail
  "The operator-facing ask text for `event`, or nil when nothing asks."
  ([event] (detail event (ports)))
  ([event ps]
   (let [{:keys [asks matrix]} (pending-asks event ps)]
     (when (seq asks)
       (policy/ask-detail asks (or (:agent/id event) (:session/id event))
                          (or (:matrix/version matrix) "unreadable"))))))

(m/=> detail [:function [:=> [:cat :map] [:maybe :string]] [:=> [:cat :map :map] [:maybe :string]]])

(defn enricher
  "Attach `detail` under `[:guard/details rule-id]` for a spawn that asks.
   Every other event comes back untouched. Total."
  [event]
  (try
    (if-let [d (detail event)]
      (assoc-in event [:guard/details rule-id] d)
      event)
    (catch Throwable _ event)))

(m/=> enricher [:=> [:cat :map] :map])

(defn on-operator-yes
  "The host saw the operator's yes to this rule's ask on `event` (and, for a
   native harness prompt, the prompted call's own `sessions`): approve each
   asking (provider, model, role) for each session, for the matrix's
   `:matrix/grant-minutes` or the session. Returns the keys approved."
  ([event sessions now] (on-operator-yes event sessions now (ports)))
  ([event sessions now ps]
   (let [{:keys [asks matrix]} (pending-asks event (assoc ps :granted? (constantly false)))
         ks (mapv policy/grant-key asks)
         minutes (:matrix/grant-minutes matrix)]
     (doseq [s (grant-sessions event sessions)]
       (grants/grant! s ks now minutes))
     ks)))

(m/=> on-operator-yes [:function
                       [:=> [:cat :map [:sequential :any] :int] [:vector :any]]
                       [:=> [:cat :map [:sequential :any] :int :map] [:vector :any]]])

(defn check-internal
  "The verdict for a hive-INTERNAL use (synthesis, claim-extract,
   compressor) of `provider`/`model`: role :internal, same matrix."
  ([provider model] (check-internal provider model (ports)))
  ([provider model {:keys [matrix now]}]
   (let [{mtx :matrix invalid :invalid} (matrix)]
     (if invalid
       {:outcome :ask :why :matrix-invalid :invalid invalid}
       (policy/evaluate mtx (assoc (policy/resolve-spawn mtx {} {:model model :provider provider})
                                   :role :internal)
                        (long (now)))))))

(m/=> check-internal [:function
                      [:=> [:cat :any :any] :map]
                      [:=> [:cat :any :any :map] :map]])

;;; --- spawn admission: the route that actually runs ---------------------------------

(def host-admission-port
  "The ONE definition of the admission key: the host's port var
   `hive-mcp.extensions.spawn-admission/ext-key`. hive-mcp, this addon and
   hive-agent all read it there; none carries its own copy."
  'hive-mcp.extensions.spawn-admission/ext-key)

(defn admission-ext-key
  "The host extension key hive-mcp's spawn path asks at its last point before
   a process starts, read from the host's port (`host-admission-port`) at
   call time, so no hive-mcp require. nil when the host or its port is
   absent: there is then nothing to publish under."
  []
  (try (some-> (requiring-resolve host-admission-port) deref)
       (catch Throwable _ nil)))

(m/=> admission-ext-key [:=> [:cat] [:maybe :qualified-keyword]])

(def admission-rule-id
  "The rule an admission refusal names."
  :guard/spawn-model-policy)

(defn admission-verdict
  "The matrix verdict for the ROUTE a spawn will actually run, after every
   host routing layer: {:provider :model :presets :task :sessions}. Pure
   over `ps`. Same matrix, same evaluate as the pre-tool rule, so the guard
   and the runtime cannot disagree about a model."
  [route {:keys [matrix now]}]
  (let [{mtx :matrix invalid :invalid} (matrix)
        req {:provider (:provider route) :model (:model route)
             :presets (:presets route) :task (:task route)}]
    (if invalid
      (assoc (select-keys (policy/resolve-spawn {} {} req) [:provider :model :role])
             :outcome :ask :why :matrix-invalid :alternatives [] :invalid invalid)
      (assoc (policy/evaluate mtx (policy/resolve-spawn mtx {} req) (long (now)))
             :matrix-version (:matrix/version mtx)))))

(m/=> admission-verdict [:=> [:cat :map :map] [:map [:outcome :keyword] [:why :keyword]]])

(defn admission-refusal
  "nil when ROUTE may run, else a refusal map naming the rule, the model and
   the allowed models. An asking verdict refuses here: no operator is in the
   loop at process start, so only an earlier operator approval of the same
   (provider, model, role) lets it run, and never for an ask in
   `unremembered-whys`."
  ([route] (admission-refusal route (ports)))
  ([route {:keys [granted? now] :as ps}]
   (let [v (admission-verdict route ps)
         t (long (now))
         sessions (:sessions route)]
     (when (and (= :ask (:outcome v))
                (or (contains? unremembered-whys (:why v))
                    (not (approved-for? granted? sessions (policy/grant-key v) t))))
       (let [label (str (or (some-> (:provider v) name) "?") ":" (or (:model v) "?"))
             allowed (:alternatives v)]
         {:reason "spawn-model-off-policy"
          :rule (str (namespace admission-rule-id) "/" (name admission-rule-id))
          :why (name (:why v))
          :allowed allowed
          :message (str "Spawn refused by " (namespace admission-rule-id) "/" (name admission-rule-id)
                        ": the route this spawn would actually run, " label
                        ", is outside the model matrix ("
                        (get policy/why-text (:why v) (name (:why v))) "). Allowed: "
                        (if (seq allowed) (str/join ", " allowed) "none")
                        ". Nothing was started.")})))))

(m/=> admission-refusal [:function [:=> [:cat :map] [:maybe :map]] [:=> [:cat :map :map] [:maybe :map]]])

(defn admit
  "The `:spawn/admission` fn the host calls: (admit route) -> nil | refusal.
   Reads the live ports. Throws only when the ports themselves throw, which
   the host reads as a refusal (fail closed)."
  [route]
  (admission-refusal route (ports)))

;;; --- the rule, as data -------------------------------------------------------------

(def reason
  "This spawn would run a ling on a model outside the provider x model matrix (hive-guard resources/hive_guard/model_matrix.edn, overlaid by ~/.config/hive-mcp/model-matrix.edn). Plan-billed providers run only their frontier models; usage-billed providers only their cheap allowlist, and only for hive-internal work. The operator decides: a yes runs the spawn on that model and is remembered for this (provider, model, role) in this session; a no or no answer runs nothing. To avoid the ask, spawn on one of the allowed models listed below.")

;;; --- wiring --------------------------------------------------------------------------

(defn install!
  "Register the predicate with the engine, the enricher with the host guard
   addon and the yes hook with the host's ask resolution, through
   `resolve-fn` (default `requiring-resolve`). Returns {:pred? :enricher?
   :yes-hook?}. Total."
  ([] (install! requiring-resolve))
  ([resolve-fn]
   (let [call (fn [sym & args]
                (try (when-let [f (resolve-fn sym)] (apply f args) true)
                     (catch Throwable _ false)))]
     {:pred?     (boolean (call 'hive-guard.core.match/register-pred! pred-key #'pred-spawn-model-off-policy))
      :enricher? (boolean (call 'hive-knowledge.guard.addon/register-enricher! enricher-key #'enricher))
      :yes-hook? (boolean (call 'hive-knowledge.guard.ask/register-yes-hook! rule-id #'on-operator-yes))})))
