;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.mode
  "Enforcement modes and the plain config that selects them. Pure, except
   `read-config-file`, the one boundary reader.

   MODES. `:shadow` (the default) judges every call, RECORDS what it would have
   refused, and allows it. `:enforce` refuses. Shadow exists so a rule set can
   be measured against real sessions before it is given the power to interrupt
   one. Any other value throws: a mode nobody recognises must not silently
   become the permissive one.

   CONFIG. Two shapes normalize to one map:

     legacy (the hive.guard addon config, unchanged since 2026-08)
       {:mode :enforce|:shadow|nil
        :ledger-path \"/path\" | false | <absent>}

     plain (a standalone EDN file, or any map; namespaced so it can sit inside
     a larger config without colliding)
       {:guard/mode   :enforce|:shadow
        :guard/ledger {:path \"/path\" :format :edn|:jsonl :enabled? bool}
                      | false}

   normalized
       {:mode   :enforce|:shadow
        :ledger {:enabled? bool :path string|nil :format :edn|:jsonl}}

   A plain key wins over its legacy twin when both are present. An absent
   ledger path means \"the runtime's default path\", never \"disabled\": the
   programmatic mount hands an empty config, and a ledger that only appeared
   when configured would never appear at all."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]))

(def modes #{:enforce :shadow})

(def default-mode :shadow)

(defn validate-mode
  "`m` when it is a known mode; throws ex-info {:error :guard/invalid-mode}
   otherwise."
  [m]
  (if (contains? modes m)
    m
    (throw (ex-info "guard: unknown enforcement mode"
                    {:error :guard/invalid-mode :mode m :known modes}))))

(defn- ledger-of
  "The normalized ledger spec from a raw config. Pure. An already-normalized
   `:ledger` map is accepted as is, so normalizing twice is a no-op."
  [config]
  (let [plain  (get config :guard/ledger ::absent)
        legacy (get config :ledger-path ::absent)
        normal (get config :ledger)]
    (cond
      (false? plain)       {:enabled? false :path nil :format :edn}
      (map? plain)         {:enabled? (get plain :enabled? true)
                            :path     (:path plain)
                            :format   (get plain :format :edn)}
      (false? legacy)      {:enabled? false :path nil :format :edn}
      (string? legacy)     {:enabled? true :path legacy :format :edn}
      (and (map? normal) (contains? normal :enabled?))
      (merge {:path nil :format :edn} (select-keys normal [:enabled? :path :format]))
      :else                {:enabled? true :path nil :format :edn})))

(defn normalize-config
  "Fold a legacy- or plain-shaped config into the normalized map (ns docstring).
   A nil mode is the default; an unknown one throws."
  [config]
  (let [config (or config {})
        m      (if (contains? config :guard/mode)
                 (:guard/mode config)
                 (:mode config))]
    {:mode   (validate-mode (if (nil? m) default-mode m))
     :ledger (ledger-of config)}))

(def blocking-verdicts
  "Verdicts that stop or pause the call: what :enforce refuses or asks about,
   and so what both modes record. Same set as hive-spi's `gd/blocking?`
   (hive-knowledge staging 531eb8b added :ask)."
  #{:deny :ask})

(defn apply-mode
  "What `mode` makes of `decision` for `event`. Pure.

   Returns {:decision d :ledger-entry e|nil :shadowed rule-id|nil}.

   A blocking verdict (:deny or :ask) is RECORDED in both modes: a shadow
   entry is what :enforce would have refused or asked, an enforce entry is
   what it did. In :shadow it is downgraded to an allow carrying
   `:guard/shadowed? true` and `:guard/would-verdict` (the original verdict).
   Every other verdict passes untouched.

   A FAIL-CLOSED refusal (`:guard/fail-closed?`, see hive-guard.fail-closed) is
   the guard holding no judgement at all rather than a rule's verdict, so there
   is nothing to measure in :shadow: it is refused in BOTH modes and recorded as
   a refusal that happened. A broken guard is not an observation.

   `entry-fn` is (fn [decision event shadow?] -> entry), injected so this
   namespace does not fix the ledger's entry shape."
  [mode entry-fn decision event]
  (if (contains? blocking-verdicts (:guard/verdict decision))
    (let [shadow?     (= :shadow mode)
          downgrade?  (and shadow? (not (true? (:guard/fail-closed? decision))))]
      {:decision     (if downgrade?
                       (assoc decision
                              :guard/verdict :allow
                              :guard/shadowed? true
                              :guard/would-verdict (:guard/verdict decision))
                       decision)
       :ledger-entry (entry-fn decision event downgrade?)
       :shadowed     (when downgrade? (:guard/rule-id decision))})
    {:decision decision :ledger-entry nil :shadowed nil}))

(defn read-config-file
  "Read the EDN map at `path` and normalize it. A missing file is the empty
   config (shadow, default ledger). A file that does not read, or reads to a
   non-map, throws: a config that cannot be read must not quietly become the
   defaults, because the default mode is not the one the operator wrote."
  [path]
  (let [f (io/file path)]
    (if-not (.exists f)
      (normalize-config {})
      (let [v (edn/read-string (slurp f))]
        (if (map? v)
          (normalize-config v)
          (throw (ex-info "guard: config file is not an EDN map"
                          {:error :guard/invalid-config :path (str path)})))))))
