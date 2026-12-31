;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.advisory
  "Advisory delivery, once per context per rule.

   A `:warn` decision at a tool phase is delivered the first time its
   [context rule-id reason-hash] key is seen and suppressed (turned into an
   `:allow` carrying `:guard/advisory-suppressed? true` and
   `:guard/would-verdict :warn`) on every later call with the same key.

     context      [harness session-id agent-id subagent-id]
     reason-hash  hash of the decision's reason, so changed text re-delivers

   Only `:warn` is ever suppressed. `:deny` and `:ask` pass untouched, as does
   a warn with no session id, no rule id, or outside `dedupe-phases`.

     advisory-key   decision event -> key | nil            pure
     admit          seen key now opts -> {:emit? :seen}     pure
     IAdvisoryStore claim!                                  port
     make-store     opts -> AtomAdvisoryStore               adapter
     dedupe         store decision event now -> decision    total"
  (:require [clojure.string :as str]))

(def default-ttl-ms
  "How long a delivered advisory stays delivered for its key."
  (* 12 60 60 1000))

(def default-max-entries
  "Most keys a store holds; past it, expired keys go first, then the oldest."
  4096)

(def dedupe-phases
  "Phases whose advisories are delivered once per key."
  #{:pre-tool :post-tool})

(defn- present [s]
  (when (and (string? s) (not (str/blank? s))) s))

(defn context-of
  "[harness session-id agent-id subagent-id] for `event`, or nil when it
   carries no session id."
  [event]
  (when-let [sid (present (:session/id event))]
    [(:guard/harness event) sid (present (:agent/id event)) (present (:subagent/id event))]))

(defn advisory-key
  "The delivery key of `decision` for `event`, or nil when it is not a
   deduplicable advisory."
  [decision event]
  (when (and (= :warn (:guard/verdict decision))
             (contains? dedupe-phases (or (:guard/phase event) (:guard/phase decision))))
    (let [ctx     (context-of event)
          rule-id (:guard/rule-id decision)]
      (when (and ctx rule-id)
        [ctx rule-id (hash (str (:guard/reason decision)))]))))

(defn- fresh? [seen k now ttl-ms]
  (when-let [at (get seen k)]
    (< (- (long now) (long at)) (long ttl-ms))))

(defn- bound [seen now {:keys [ttl-ms max-entries]}]
  (if (<= (count seen) (long max-entries))
    seen
    (let [live (into {} (filter (fn [[_ at]] (< (- (long now) (long at)) (long ttl-ms)))) seen)]
      (loop [m live]
        (if (<= (count m) (long max-entries))
          m
          (recur (dissoc m (key (apply min-key val m)))))))))

(defn admit
  "Pure. `seen` is {key delivered-at-ms}. Answers {:emit? true :seen seen'}
   when `k` was not delivered within `:ttl-ms` (and records it at `now`,
   bounded to `:max-entries`), else {:emit? false :seen seen}."
  [seen k now opts]
  (let [opts (merge {:ttl-ms default-ttl-ms :max-entries default-max-entries} opts)
        seen (or seen {})]
    (if (fresh? seen k now (:ttl-ms opts))
      {:emit? false :seen seen}
      {:emit? true :seen (bound (assoc seen k now) now opts)})))

(defprotocol IAdvisoryStore
  (claim! [store k now]
    "True when `k` is to be delivered now, recording the delivery; false when
     it was already delivered within the store's window."))

(defrecord AtomAdvisoryStore [seen* opts]
  IAdvisoryStore
  (claim! [_ k now]
    (let [[old _] (swap-vals! seen* #(:seen (admit % k now opts)))]
      (:emit? (admit old k now opts)))))

(defn make-store
  "An in-memory `IAdvisoryStore`. opts: :ttl-ms, :max-entries."
  ([] (make-store {}))
  ([opts]
   (->AtomAdvisoryStore (atom {}) (merge {:ttl-ms default-ttl-ms
                                          :max-entries default-max-entries}
                                         opts))))

(defn size
  "How many keys `store` holds, or nil when it does not say."
  [store]
  (some-> store :seen* deref count))

(defn suppressed
  "`decision` as the silent allow a repeated advisory becomes."
  [decision]
  (assoc decision
         :guard/verdict :allow
         :guard/advisory-suppressed? true
         :guard/would-verdict :warn))

(defn dedupe
  "`decision`, or its `suppressed` form when it is an advisory `store` has
   already delivered for `event`'s context. A nil store, a non-advisory
   decision or a store that throws answers `decision` unchanged."
  [store decision event now]
  (if-let [k (and store (advisory-key decision event))]
    (if (try (claim! store k now) (catch Exception _ true))
      decision
      (suppressed decision))
    decision))
