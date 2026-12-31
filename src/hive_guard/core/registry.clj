;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.registry
  "The projection registry — harness-id -> IGuardProjection.

   An OPEN set: a harness joins by registering a projection, never by editing a
   dispatch form here.

   Contract:
     register!   [projection]  -> harness-id. Replaces any projection already
                                  registered under that id, so reloading a
                                  projection namespace re-registers rather than
                                  duplicating. Throws ex-info
                                  {:error :guard/invalid-projection} when
                                  `projection` does not satisfy
                                  IGuardProjection, or when its `harness-id` is
                                  not a keyword.
     projection  [harness-id]  -> the registered IGuardProjection, or nil.
     harnesses   []            -> sorted vector of registered harness-ids.
     unregister! [harness-id]  -> harness-id if one was removed, else nil.
     clear!      []            -> count removed. In-memory only; touches no
                                  store."
  (:require [hive-spi.guard.ports :as gp]))

(defonce ^:private registry* (atom {}))

(defn- projection-id
  "The harness-id of `projection`, or nil when it cannot supply a keyword one."
  [projection]
  (when (satisfies? gp/IGuardProjection projection)
    (let [id (try (gp/harness-id projection) (catch Exception _ nil))]
      (when (keyword? id) id))))

(defn register!
  "Register `projection` under its own `harness-id`. See ns docstring."
  [projection]
  (if-let [id (projection-id projection)]
    (do (swap! registry* assoc id projection) id)
    (throw (ex-info "guard: not a registrable IGuardProjection"
                    {:error :guard/invalid-projection
                     :satisfies? (satisfies? gp/IGuardProjection projection)
                     :class (some-> projection class .getName)}))))

(defn projection
  "The IGuardProjection registered for `harness-id`, or nil."
  [harness-id]
  (get @registry* harness-id))

(defn harnesses
  "Sorted vector of every registered harness-id."
  []
  (vec (sort (keys @registry*))))

(defn unregister!
  "Remove the projection registered for `harness-id`.
   Returns `harness-id` when one was removed, else nil."
  [harness-id]
  (when (contains? @registry* harness-id)
    (swap! registry* dissoc harness-id)
    harness-id))

(defn clear!
  "Remove every registration. Returns the number removed."
  []
  (let [n (count @registry*)]
    (reset! registry* {})
    n))
