;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.model-call
  "In-process model policy: which provider and model a hive component may
   call when it talks to an LLM itself (hive-ingestor's synthesis, summarize
   and connect phases), judged by the SAME provider x model matrix the ling
   spawn guard judges against.

     decide    the EFFECT entry point: loads the merged matrix, judges, and
               hands a deny to the ledger
     evaluate  the PURE core: matrix + request -> the answer

   ANSWER. {:outcome :allow} or {:outcome :deny :reason <string> :allowed
   [\"provider:model\" ...]}, where :allowed is what the matrix allows for an
   in-process call (spawn-model.policy/alternatives) and :reason says why.

   DENY, NEVER ASK. An in-process caller has no operator to answer an :ask, so
   a policy :ask (off-matrix, tier or role not allowed, stale matrix, a
   special-case model) is a :deny. A matrix that does not load is a :deny too
   (fail closed). A model whose provider cannot be resolved is one no single
   matrix provider lists, or an explicit provider that is not in the matrix.

   Strata:
     PURE   `resolve-request`, `reason-text`, `verdict->result`, `evaluate`
     PORTS  `Ports`: :matrix, :now, :deny!. `ports*` holds the live set; tests
            pass their own to `decide` and never redefine a var.
     WIRING `decide`, `deny-entry`, `into-ledger`."
  (:require [clojure.string :as str]
            [hive-guard.core.ledger :as ledger]
            [hive-guard.spawn-model.matrix :as mx]
            [hive-guard.spawn-model.policy :as policy]
            [malli.core :as m]
            [malli.error :as me]))

(def rule-id
  "The rule id each deny is recorded under in the guard ledger."
  :guard/model-call-deny)

(def in-process-role
  "The policy role an in-process model call plays, as
   `hive-guard.spawn-model/check-internal` judges it: the same matrix, the
   :internal role (usage-billed cheap models)."
  :internal)

;;; --- resolution (reuses the spawn guard's policy) ---------------------------------

(defn- providers-listing
  "The matrix providers whose :models name `model`."
  [matrix model]
  (when model
    (vec (sort (for [[p pe] (:providers matrix)
                     :when (contains? (:models pe) model)]
                 p)))))

(defn- listing-provider
  "The ONE matrix provider that lists `model`, or nil when none or several do:
   a model no single provider owns has no resolvable provider, and is denied."
  [matrix model]
  (let [ps (providers-listing matrix (some-> model str str/trim str/lower-case))]
    (when (= 1 (count ps)) (first ps))))

(defn resolve-request
  "The policy triple request `req` ({:provider :model}) addresses, resolved by
   the spawn guard's own rules (spawn-model.policy/resolve-spawn) and judged
   in `in-process-role`.

   The provider is the request's own (a name, an alias, \"vendor:substrate\"),
   else a `provider:` prefix on the model, else the subscription family the
   model name routes to, else the single matrix provider that lists the model.
   A model no single provider lists keeps :provider nil, which the policy
   answers as :unknown-provider. Pure."
  [matrix {:keys [provider model]}]
  (let [known (policy/known-providers matrix (map first policy/subscription-routes))
        [prefix clean] (policy/parse-prefix known model)
        p (or (policy/provider-kw provider)
              (get policy/provider-aliases prefix prefix)
              (policy/subscription-provider clean)
              (listing-provider matrix clean))]
    (assoc (policy/resolve-spawn matrix {} {:provider p :model model})
           :role in-process-role)))

(m/=> resolve-request [:=> [:cat :map :map] :map])

;;; --- the answer ---------------------------------------------------------------------

(defn reason-text
  "The one-line reason a deny carries: what was asked for, and why the matrix
   refused it. Pure."
  [{:keys [provider model tier why]}]
  (str "model " (or model "?")
       (when provider (str " on " (name provider)))
       (when tier (str " (tier " (name tier) ")"))
       " is denied: " (get policy/why-text why (some-> why name))))

(m/=> reason-text [:=> [:cat :map] :string])

(defn verdict->result
  "This guard's answer for one spawn-model policy `verdict`: {:outcome :allow}
   when the matrix allows the call, else {:outcome :deny :reason <string>
   :allowed [\"provider:model\" ...]}. A policy :ask is a :deny: an in-process
   caller has no operator to ask. Pure."
  [verdict]
  (if (= :allow (:outcome verdict))
    {:outcome :allow}
    {:outcome :deny
     :reason (reason-text verdict)
     :allowed (vec (:alternatives verdict))}))

(m/=> verdict->result [:=> [:cat :map]
                       [:or [:map [:outcome [:= :allow]]]
                        [:map [:outcome [:= :deny]] [:reason :string] [:allowed [:vector :string]]]]])

(defn- clock-or-written
  "`now-ms`, else the instant the matrix was written: a pure caller that
   supplies no clock is never blamed for the matrix's age. Zero when the
   matrix names none, which judges it stale and so denies."
  [matrix now-ms]
  (long (or now-ms (some-> (:matrix/updated-at matrix) inst-ms) 0)))

(defn evaluate
  "The answer for one in-process model-call request `req` ({:consumer :phase
   :provider :model}) against `matrix`: {:outcome :allow} or {:outcome :deny
   :reason <string> :allowed [...]}. Pure.

   Judged by the spawn guard's policy in `in-process-role`; :ask becomes
   :deny. `now-ms` is the clock the matrix's age is judged at; without one the
   matrix is judged as of its own :matrix/updated-at (`decide` always passes
   the clock, so a stale matrix denies there). Total: a matrix that cannot be
   judged denies with the error."
  ([matrix req] (evaluate matrix req nil))
  ([matrix req now-ms]
   (try
     (let [t (clock-or-written matrix now-ms)]
       (verdict->result (policy/evaluate matrix (resolve-request matrix req) t)))
     (catch Throwable e
       {:outcome :deny
        :reason (str "the model policy could not judge the call: "
                     (or (ex-message e) (str (class e))))
        :allowed []}))))

(m/=> evaluate [:function
                [:=> [:cat :map :map] :map]
                [:=> [:cat :map :map [:maybe :int]] :map]])

;;; --- ports ---------------------------------------------------------------------------

(def Ports
  "The world `decide` reads, each a fn:
     :matrix  (fn [] {:matrix m} | {:invalid errors})  the merged matrix
     :now     (fn [] epoch-ms)                          the clock
     :deny!   (fn [entry] any) | nil                    where a deny is recorded"
  [:map
   [:matrix ifn?] [:now ifn?] [:deny! {:optional true} [:maybe ifn?]]])

(defn default-ports
  "The live ports: the merged matrix through `matrix/load-matrix` (cached on
   the overlay's mtime+size, so an edit of ~/.config/hive-mcp/model-matrix.edn
   applies at the next call), the system clock, and no ledger."
  []
  {:matrix mx/load-matrix
   :now    #(System/currentTimeMillis)
   :deny!  nil})

(m/=> default-ports [:=> [:cat] Ports])

(defonce ^:private ports* (atom nil))

(defn ports [] (or @ports* (default-ports)))

(m/=> ports [:=> [:cat] Ports])

(defn set-ports!
  "Replace the live ports (merged over the defaults); nil restores the
   defaults. Throws on a merge that does not conform to `Ports`, so a
   misconfigured port fails at installation, not at a model call."
  [p]
  (let [merged (merge (default-ports) p)]
    (when-let [e (m/explain Ports merged)]
      (throw (ex-info "model-call ports do not conform" {:errors (me/humanize e)})))
    (reset! ports* (when (some? p) merged))
    merged))

(m/=> set-ports! [:=> [:cat [:maybe :map]] Ports])

;;; --- the effect ----------------------------------------------------------------------

(defn deny-entry
  "The guard-ledger entry recording one denied call, shaped for
   hive-guard.core.ledger/record!. It keeps the reason the matrix produced and
   no payload beyond it. Pure."
  [req {:keys [reason]} now-ms]
  (cond-> {:rule-id rule-id
           :shadowed? false
           :at (long (or now-ms 0))
           :reason reason}
    (:consumer req) (assoc :consumer (:consumer req))
    (:phase req)    (assoc :phase (:phase req))
    (:model req)    (assoc :model (:model req))
    (some? (:provider req)) (assoc :provider (:provider req))))

(m/=> deny-entry [:=> [:cat :any :map :any] :map])

(defn into-ledger
  "A :deny! port recording every deny in `l`, an IGuardLedger
   (hive-guard.core.ledger), with one record! call per deny. A nil ledger
   records nothing."
  [l]
  (when l (fn [entry] (ledger/record! l entry))))

(m/=> into-ledger [:=> [:cat :any] [:maybe ifn?]])

(defn- failed
  "The deny for a matrix that did not load: fail closed, with the error."
  [error]
  {:outcome :deny
   :reason (str (get policy/why-text :matrix-invalid) ": " (pr-str error))
   :allowed []})

(defn- judge-loaded
  "The answer for `req` from a matrix port's answer: a deny when the matrix
   did not load, else `evaluate`."
  [{:keys [matrix invalid]} req now-ms]
  (if invalid (failed invalid) (evaluate matrix req now-ms)))

(defn- safe-clock
  "The clock port's reading, or nil when it throws: a broken clock must not
   turn a deny into a crash."
  [now]
  (try (long (now)) (catch Throwable _ nil)))

(defn- refuse!
  "Hand one deny `entry` to the :deny! port. Best effort: a failing ledger
   never changes the answer."
  [deny! entry]
  (when (ifn? deny!)
    (try (deny! entry) (catch Throwable _ nil)))
  nil)

(defn decide
  "The in-process model policy for one request `req` ({:consumer :phase
   :provider :model}): {:outcome :allow} or {:outcome :deny :reason <string>
   :allowed [...]}.

   Loads the merged matrix (the versioned default over the operator overlay)
   through `matrix/load-matrix` and judges with `evaluate`. A matrix that does
   not load is a :deny (fail closed). Each :deny is handed to the :deny! port
   (see `into-ledger`); the default records nothing. Total: never throws."
  ([req] (decide req (ports)))
  ([req {:keys [matrix now deny!]}]
   (let [t   (safe-clock (or now #(System/currentTimeMillis)))
         res (try (judge-loaded (matrix) req t)
                  (catch Throwable e (failed (or (ex-message e) (str (class e))))))]
     (when (= :deny (:outcome res))
       (refuse! deny! (deny-entry req res t)))
     res)))

(m/=> decide [:function
              [:=> [:cat :any] :map]
              [:=> [:cat :any Ports] :map]])
