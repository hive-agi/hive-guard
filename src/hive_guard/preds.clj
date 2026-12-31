;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.preds
  "Effect predicates for guard rules over shell execution and file creation.

   A `:match/pred` is (fn [event match-spec] -> boolean), pure and total. The
   shell ones judge what a command DOES (`hive-guard.shell`), never which
   tool carried it, so one rule covers Claude Code's `Bash` and every hive shell
   tool alike. Native tools doing the same as hive's must
   both be caught.

   Predicates over a PARSED shell (hive-shape-bash) or derived command groups
   (hive-logic) are not here: they ship in the hive-guard-shapes addon
   (not public), which registers them the same way.

   REGISTRATION is a port, not a require. The engine's predicate registry
   lives in hive-knowledge, which this library never names at load time.
   `register-all!` takes the registering fn; `install!` soft-resolves the
   engine's one and refreshes the live guard, so rules naming these
   predicates, dropped at a refresh that ran before this addon mounted, are
   admitted now."
  (:require [hive-guard.shell :as shell]
            [taoensso.timbre :as log]
            [hive-guard.carto-create :as carto-create]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.md-index :as md-index]
            [hive-guard.core.pred.closed-source :as closed-source]
            [hive-guard.core.pred.temp-cleanup :as temp-cleanup]
            [hive-guard.ling-hygiene :as ling-hygiene]))

(defn unbounded-background?
  "`:pred/shell-unbounded-background`: true when the event's tool input runs
   a shell child in the background (the harness `run_in_background` flag, or a
   shell `&`) that no `timeout` wrap bounds."
  [event _spec]
  (boolean (seq (shell/unbounded-background (:tool/input event)))))

(defn background-detail
  "Explain which backgrounded command parts have no timeout, with positions
   relative to all parsed pipelines. Returns nil when none is open."
  [input]
  (let [pipelines (shell/split-pipelines (shell/command input))
        eligible (filterv (fn [p] (or (shell/background-flag? input)
                                      (:background? p))) pipelines)
        open (keep-indexed (fn [i p]
                             (when (= :open (shell/pipeline-class p))
                               [(inc i) (clojure.string/join " | " (:stages p))]))
                           eligible)]
    (when (seq open)
      (str "Unwrapped background segment(s) (" (count eligible) " total): "
           (clojure.string/join "; "
             (map (fn [[i text]] (str "[" i "] `" text "`")) open))
           ". Wrap each in `timeout N`, or move it inside an existing timeout body."))))

(defn background-detail-enricher
  "Attach a rule-scoped diagnostic only when an unbounded child is present."
  [event]
  (if-let [detail (background-detail (:tool/input event))]
    (assoc-in event [:guard/details :guard/orphan-background-no-timeout] detail)
    event))

(defn long-foreground?
  "`:pred/shell-long-foreground`: true when the event's tool input runs a shell
   command in the foreground and declares a timeout above two minutes, under
   whichever key its tool spells it (`timeout` or `timeout_ms`)."
  [event _spec]
  (shell/long-foreground? (:tool/input event)))

(def predicates
  "pred-key -> pred fn. The whole contribution, as data. The parsed-shell and
   command-group predicates (:pred/shell-in-group,
   :pred/shell-inline-timeout-foreground, :pred/shell-poll-loop-foreground,
   :pred/shell-scratch-python) live in hive-guard-shapes, which registers them
   under the same keys. The ling tool-hygiene predicates come from
   `hive-guard.ling-hygiene`."
  (merge
   {:pred/shell-unbounded-background #'unbounded-background?
    :pred/shell-long-foreground #'long-foreground?
    :pred/carto-creates-path #'carto-create/creates-path?
    :pred/md-content-write #'md-index/pred-md-content-write
    :pred/closed-source-leak #'closed-source/pred-closed-source-leak
    :pred/temp-without-cleanup #'temp-cleanup/pred-temp-without-cleanup}
   ling-hygiene/predicates))

(def enricher-key :hive-guard/orphan-background-detail)

(defn register-all!
  "Register every entry of `predicates` through `register!`, (fn [k f]).
   Returns the registered keys."
  [register!]
  (mapv (fn [[k f]] (register! k f) k) predicates))

(defn- soft-resolve [sym]
  (try (requiring-resolve sym) (catch Throwable _ nil)))

(defn install!
  "Register the predicates with the guard engine (`hive-guard.core.match`) and,
   when a host guard addon is loaded, refresh its rules so rules naming these
   predicates that were dropped at an earlier refresh are admitted now.
   Total: answers {:installed [k] :refreshed report} or {:installed [] :reason kw};
   never throws."
  []
  (try
    (let [ks       (register-all! match/register-pred!)
          register (soft-resolve 'hive-knowledge.guard.addon/register-enricher!)
          _        (when register
                     (register enricher-key background-detail-enricher)
                     (register closed-source/detail-key closed-source/detail-enricher))
          refresh  (soft-resolve 'hive-knowledge.guard.addon/refresh!)
          report   (when refresh (refresh))]
      (log/info "hive-guard: effect predicates installed" {:preds ks :refresh report})
      {:installed ks :refreshed report})
    (catch Throwable e
      (log/warn e "hive-guard: could not install effect predicates")
      {:installed [] :reason :install-threw})))
