;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.addon
  "GuardProjectionsAddon — IAddon for the vendor guard projections
   (addon-id \"hive.guard.projections\").

   Ships one `IGuardProjection` per harness that has no repo of its own:
   `:antigravity`, `:codex`, `:dirge`, `:kimi`, `:opencode`. `:claude-code` is
   absent on purpose — hive-claude owns it, because a harness with its own repo
   owns its own projection.
   `:dirge` is here although dirge has repos: its fork is public and carries no hive
   names, and hive-dirge runs inside dirge, not inside the host that loads these.

   HOW IT LINKS TO hive.guard. PULL, not push. `hooks` publishes each projection
   as INERT DATA under `(gp/projection-ext-key <harness>)`; the host files those
   keys in its extension registry like any other hook, and the `hive.guard` addon
   in hive-knowledge sweeps that key namespace and adopts what it finds.

   Neither addon has to mount first, and this library never requires the host —
   publishing is data, so the guard reads it whenever it is ready.

   NO STATE, NO LIFECYCLE WORK. The projections are stateless records, so
   `initialize!` has nothing to build and `shutdown!` has nothing to tear down.
   The host deregisters the published hooks on shutdown by ownership, which is
   the whole of this addon's teardown.

   HEALTH IS A MEASUREMENT, NOT A DECLARATION. A dependency on hive.guard
   written as a keyword nobody reads would be decoration. Instead `health`
   RESOLVES the `:guard/decide` seam and reports what it found: `:ok` once the
   seam is live, `:degraded` while the projections are published but nothing has
   adopted them. `:degraded` is the honest reading of that state — the hooks
   these projections generate would be answered by nobody."
  (:require [hive-addon.protocol :as proto]
            [hive-guard.projection.codex :as codex]
            [hive-guard.projection.kimi :as kimi]
            [hive-guard.projection.opencode :as opencode]
            [hive-spi.guard.ports :as gp]
            [taoensso.timbre :as log]
            [hive-guard.projection.dirge :as dirge]
            [hive-guard.coordinator-idle :as coordinator-idle]
            [hive-guard.preds :as preds]
            [hive-guard.script :as script]
            [hive-guard.spawn-model :as spawn-model]
            [hive-guard.wip-cap :as wip-cap]
            [hive-guard.projection.antigravity :as antigravity]))

(def addon-id
  "The stable registry key for this addon."
  "hive.guard.projections")

(def projections
  "harness-id -> the projection VAR this addon publishes.

   Vars, not values: the host files the var, so reloading a projection namespace
   re-points what the guard adopted instead of leaving it holding the instance
   built before the reload."
  {antigravity/harness #'antigravity/instance
   codex/harness    #'codex/instance
   dirge/harness    #'dirge/instance
   kimi/harness     #'kimi/instance
   opencode/harness #'opencode/instance})

(defn published-hooks
  "The `hooks` map — every projection under its own extension key, plus the
   spawn admission fn under the host's admission key.

   One definition of each key shape: the projection keys in
   `hive-spi.guard.ports` (this addon and the guard's sweep both go through
   `projection-ext-key`), the admission key in the host's port
   (`spawn-model/admission-ext-key` reads
   hive-mcp.extensions.spawn-admission/ext-key). No literal copy of either.
   With no host port there is nothing to admit for, so no admission hook."
  ([] (published-hooks (spawn-model/admission-ext-key)))
  ([admission-key]
   (cond-> (into {} (map (fn [[harness v]] [(gp/projection-ext-key harness) v])) projections)
     ;; The spawn admission seam (GUARD-ROUTE-PIN): the host judges the
     ;; route a spawn actually runs through this var, after its routing.
     admission-key (assoc admission-key #'spawn-model/admit))))

(defn- seam
  "The live `:guard/decide` seam, or nil.

   SOFT resolve, never a load-time require: hive-mcp is the HOST, and a library
   that names it in a `:require` cannot load anywhere the host is absent — which
   is everywhere it is fetched from Maven. an earlier design decision."
  []
  (try
    (when-let [get-ext (requiring-resolve 'hive-mcp.extensions.registry/get-extension)]
      (get-ext gp/decide-ext-key))
    (catch Throwable _ nil)))

(defn- registrable?
  "True when `v` derefs to something that satisfies `IGuardProjection`.

   Checked rather than assumed: a projection that does not satisfy the port is
   dropped by the guard's sweep, and a silently dropped projection is a harness
   nobody is guarding."
  [v]
  (try (satisfies? gp/IGuardProjection @v) (catch Throwable _ false)))

(defn status
  "What this addon is contributing, as data.

     {:harnesses  [keyword]  — every harness published
      :invalid    [keyword]  — published but not satisfying the port (should be empty)
      :seam?      boolean    — whether :guard/decide is live to answer them}"
  []
  (let [invalid (->> projections
                     (remove (fn [[_ v]] (registrable? v)))
                     (mapv key))]
    {:harnesses (vec (sort (keys projections)))
     :invalid   (vec (sort invalid))
     :seam?     (some? (seam))}))

(defrecord GuardProjectionsAddon []
  proto/IAddon

  (addon-id [_] addon-id)

  (addon-type [_] :native)

  (capabilities [_] #{})

  (initialize! [_ _config]
    ;; Contract: {:success? bool :errors [string] :metadata map}. Idempotent by
    ;; construction: the projections carry no state, and re-installing the
    ;; effect predicates and the coordinator-idle predicate and enricher
    ;; replaces them under the same keys.
    (let [{:keys [harnesses invalid]} (status)
          preds (preds/install!)
          ;; Soft: hive.guard's registries are resolved, never required. On a
          ;; host without hive-knowledge both flags are false and nothing else
          ;; changes.
          idle (coordinator-idle/install!)
          scripts (script/install!)
          spawn-model (spawn-model/install!)
          wip (wip-cap/install!)]
      (if (seq invalid)
        (do (log/error "hive-guard: published projections that do not satisfy IGuardProjection"
                       {:invalid invalid})
            {:success? false
             :errors   [(str "projections do not satisfy IGuardProjection: " invalid)]
             :metadata {:harnesses harnesses :invalid invalid
                        :preds preds :coordinator-idle idle :scripts scripts
                        :spawn-model spawn-model :wip-cap wip}})
        (do (log/info "hive-guard: publishing vendor projections"
                      {:harnesses harnesses :coordinator-idle idle})
            {:success? true
             :errors   []
             :metadata {:harnesses harnesses :preds preds :coordinator-idle idle
                        :scripts scripts :spawn-model spawn-model :wip-cap wip}}))))

  (shutdown! [_]
    ;; The projections are stateless and the host deregisters the published
    ;; hooks by ownership. The effect predicates stay registered: unregistering
    ;; them would make every rule naming them unevaluable, and an unevaluable
    ;; deny is dropped, i.e. silently allowed. The coordinator-idle predicate
    ;; and enricher are removed here; initialize! installs them again on a
    ;; remount. Contract: returns nil.
    (coordinator-idle/uninstall!)
    (wip-cap/uninstall!)
    nil)

  (tools [_] [])

  (schema-extensions [_] [])

  (excluded-tools [_] #{})

  (hooks [_] (published-hooks))

  (health [_]
    (let [{:keys [harnesses invalid seam?] :as s} (status)]
      {:status  (cond
                  (seq invalid) :degraded
                  (not seam?)   :degraded
                  :else         :ok)
       :details (assoc s
                       :note (cond
                               (seq invalid)
                               "a published projection does not satisfy IGuardProjection and will be dropped by the guard's sweep"

                               (not seam?)
                               "projections are published but :guard/decide is not live, so nothing would answer the hooks they generate"

                               :else
                               (str "publishing " (count harnesses) " projection(s) to a live guard")))})))

(defn make-addon
  "Construct the `GuardProjectionsAddon`."
  []
  (->GuardProjectionsAddon))

(defn addon-ctor
  "The mount constructor, (config -> IAddon). Resolved by the hive-addon.mount
   composer through :addon/init-fn, which passes the host config map. Ignores it:
   the projections are stateless and there is nothing to configure. Tolerates
   mounter-injected keys such as :mount/dependencies."
  [_config]
  (make-addon))

(def ^{:doc "An addon instance, for callers outside the host. `def`, not `defonce`,
   so a reload replaces it."}
  instance
  (make-addon))
