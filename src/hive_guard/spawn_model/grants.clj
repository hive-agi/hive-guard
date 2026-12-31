;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.spawn-model.grants
  "Operator approvals of a (provider, model, role), per session.

   Written ONLY by `grant!`, which the host's ask resolution calls after the
   operator's explicit yes (consent channel, or a native harness prompt whose
   yes reached the MCP floor). Nothing an agent sends can write here. In
   memory: a restart forgets approvals rather than widening them.

   A grant lasts `minutes` when given, else the rest of the session (this
   JVM's lifetime)."
  (:require [malli.core :as m]))

(defonce ^:private store*
  ;; {[session [provider model role]] {:granted-at ms :expires-at ms|nil}}
  (atom {}))

(defn- live? [{:keys [expires-at]} now]
  (or (nil? expires-at) (< (long now) (long expires-at))))

(defn granted?
  "True when `session` holds a live approval of `k` ([provider model role])."
  [session k now]
  (boolean (some-> (get @store* [session k]) (live? now))))

(m/=> granted? [:=> [:cat :any :any :int] :boolean])

(defn grant!
  "Record the operator's yes to every key of `ks` for `session`. A blank
   session grants nothing (an approval with no owner would cover everyone).
   Returns the keys granted."
  [session ks now minutes]
  (if (and (string? session) (seq session))
    (let [exp (when (pos-int? minutes) (+ (long now) (* 60000 (long minutes))))]
      (swap! store* (fn [s]
                      (reduce (fn [acc k] (assoc acc [session k] {:granted-at now :expires-at exp}))
                              (into {} (filter (fn [[_ v]] (live? v now))) s)
                              ks)))
      (vec ks))
    []))

(m/=> grant! [:=> [:cat :any [:sequential :any] :int [:maybe :int]] [:vector :any]])

(defn revoke!
  "Drop `session`'s approval of `k`. Revoking only narrows. Returns nil."
  [session k]
  (swap! store* dissoc [session k])
  nil)

(defn active
  "Every live approval, as [{:session :key :expires-at}]."
  [now]
  (vec (for [[[s k] v] @store* :when (live? v now)]
         {:session s :key k :expires-at (:expires-at v)})))

(defn clear! [] (reset! store* {}) nil)
