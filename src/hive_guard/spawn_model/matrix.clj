;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.spawn-model.matrix
  "The provider x model MATRIX the spawn-model guard judges against.

   Two layers, merged per key with the overlay winning:
     default  `resources/hive_guard/model_matrix.edn`, versioned in this repo
     overlay  `~/.config/hive-mcp/model-matrix.edn`, the operator's (optional)

   PURE: `Matrix`, `merge-matrix`, `validate`, `stale?`, `age-days`.
   EFFECT: `load-matrix` reads both layers through ports and caches the
   result on the overlay file's (mtime, size), so an edit applies at the next
   spawn with no restart and an unchanged file costs one stat."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [malli.core :as m]
            [malli.error :as me]))

;;; --- schema ----------------------------------------------------------------

(def Billing [:enum :plan :usage])

(def Tier :keyword)

(def Role :keyword)

(def ModelEntry
  [:map {:closed false}
   [:tier Tier]
   [:roles {:optional true} [:set Role]]])

(def Provider
  "One provider row. `:models` lists the provider's models by name.
   `:any-model` is the entry for every model it serves that `:models` does
   not list: a plan-billed OAuth subscription whose catalog moves faster than
   this table (Gemini, ChatGPT) takes any model, while a usage-billed provider
   stays pinned to its named models by leaving it out. A `:models` entry
   always wins over `:any-model`."
  [:map {:closed false}
   [:billing Billing]
   [:auth {:optional true} [:enum :oauth :api-key]]
   [:aliases {:optional true} [:map-of :string :string]]
   [:models [:map-of :string ModelEntry]]
   [:any-model {:optional true} ModelEntry]])

(def SpecialCases
  "Tiers that run without an ask only when the spawn declares one of
   `:reasons`, at most `:max-per-call` per spawn call."
  [:map {:closed false}
   [:tiers [:set Tier]]
   [:reasons [:set :keyword]]
   [:roles {:optional true} [:set Role]]
   [:max-per-call {:optional true} pos-int?]])

(def BillingPolicy
  [:map {:closed false}
   [:allow-tiers [:set Tier]]
   [:roles {:optional true} [:set Role]]
   [:special {:optional true} SpecialCases]])

(def Policy
  [:map {:closed false}
   [:plan BillingPolicy]
   [:usage BillingPolicy]
   [:else [:= :ask]]])

(def Matrix
  "The merged matrix. `:matrix/grant-minutes` bounds how long an operator yes
   to one (provider, model, role) is remembered; absent = the session."
  [:map {:closed false}
   [:matrix/version :string]
   [:matrix/updated-at inst?]
   [:matrix/max-age-days pos-int?]
   [:matrix/grant-minutes {:optional true} pos-int?]
   [:providers [:map-of :keyword Provider]]
   [:policy Policy]])

;;; --- pure ------------------------------------------------------------------

(defn merge-matrix
  "`overlay` merged over `base`: maps merge key by key at every depth, any
   other value (a set, a string, an inst) is replaced. A nil overlay is base."
  [base overlay]
  (cond
    (nil? overlay) base
    (and (map? base) (map? overlay))
    (reduce-kv (fn [acc k v] (assoc acc k (merge-matrix (get acc k) v))) base overlay)
    :else overlay))

(m/=> merge-matrix [:=> [:cat :any :any] :any])

(defn validate
  "nil when `matrix` conforms to `Matrix`, else the humanized errors."
  [matrix]
  (when-let [e (m/explain Matrix matrix)]
    (me/humanize e)))

(m/=> validate [:=> [:cat :any] :any])

(def ^:private day-ms 86400000)

(defn age-days
  "Whole days between `:matrix/updated-at` and `now-ms`."
  [matrix now-ms]
  (quot (- (long now-ms) (inst-ms (:matrix/updated-at matrix))) day-ms))

(m/=> age-days [:=> [:cat Matrix :int] :int])

(defn stale?
  "True when the matrix is older than its `:matrix/max-age-days` at `now-ms`:
   the frontier may have moved since it was written."
  [matrix now-ms]
  (> (- (long now-ms) (inst-ms (:matrix/updated-at matrix)))
     (* (long (:matrix/max-age-days matrix)) day-ms)))

(m/=> stale? [:=> [:cat Matrix :int] :boolean])

;;; --- effect: the two layers ---------------------------------------------------

(def default-resource "hive_guard/model_matrix.edn")

(defn default-overlay-path
  "Where the operator overlay lives."
  []
  (str (System/getProperty "user.home") "/.config/hive-mcp/model-matrix.edn"))

(defn- read-edn [text] (edn/read-string {:default tagged-literal} text))

(defn read-default
  "The versioned default matrix, from the classpath."
  []
  (some-> (io/resource default-resource) slurp read-edn))

(defn- stamp
  "(mtime size) of `path`, or nil when there is no readable file there."
  [path]
  (let [f (io/file path)]
    (when (and (.isFile f) (.canRead f)) [(.lastModified f) (.length f)])))

(defonce ^:private cache* (atom {}))

(defn clear-cache! [] (reset! cache* {}) nil)

(defn load-matrix
  "{:matrix m} for the merged, valid matrix, or {:invalid errors} when a layer
   is unreadable or the merge does not conform. Never throws.

   opts: :overlay-path (default `default-overlay-path`), :read-default (0-arg
   port, default `read-default`). Cached on the overlay's (mtime, size) and
   the port identities, so a changed overlay is re-read at the next call.
   An :invalid answer is never cached: the next call reads again, so a
   transient read failure (an editor mid-save) heals at the next spawn."
  ([] (load-matrix {}))
  ([{:keys [overlay-path read-default] :or {read-default read-default}}]
   (let [path (or overlay-path (default-overlay-path))
         k    [path (stamp path) read-default]
         hit  (get @cache* k)]
     (or hit
         (let [res (try
                     (let [base    (read-default)
                           overlay (when (stamp path) (read-edn (slurp path)))
                           merged  (merge-matrix base overlay)]
                       (if-let [errs (validate merged)]
                         {:invalid errs}
                         {:matrix merged :overlay? (some? overlay)}))
                     (catch Exception e
                       {:invalid {:read (or (ex-message e) (str (class e)))}}))]
           (if (:invalid res)
             (reset! cache* {})
             (reset! cache* {k res}))
           res)))))

(m/=> load-matrix [:function
                   [:=> [:cat] [:or [:map [:matrix Matrix]] [:map [:invalid :any]]]]
                   [:=> [:cat :map] [:or [:map [:matrix Matrix]] [:map [:invalid :any]]]]])
