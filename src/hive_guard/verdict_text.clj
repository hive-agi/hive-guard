;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.verdict-text
  "What a verdict SAYS, independent of how a harness carries it.

   Every projection shows the same words: codex and dirge in a JSON field, kimi
   on stderr, opencode as a thrown error or a notice. The channel differs per
   harness; the text does not, so it is written once here.

   Pure; no I/O."
  (:require [clojure.string :as str]))

(defn refusal-text
  "The body shown for a refused call."
  [{:keys [:guard/reason :guard/rule-id :guard/citations]}]
  (str "REFUSED by the hive guard.\n\n" reason
       (when (seq citations)
         (str "\n\nStated by: " (str/join ", " citations)))
       (when rule-id (str "\nRule: " rule-id))))

(defn advisory-text
  "The body shown as additional context for an advisory."
  [{:keys [:guard/reason :guard/rule-id]}]
  (str "GUARD — " reason (when rule-id (str " [" rule-id "]"))))

(defn ask-text
  "The body shown when asking the operator before a call runs."
  [{:keys [:guard/reason :guard/rule-id :guard/citations]}]
  (str "The hive guard asks you before this call runs.\n\n" reason
       (when (seq citations)
         (str "\n\nStated by: " (str/join ", " citations)))
       (when rule-id (str "\nRule: " rule-id))))

(defn block-text
  "The body shown when blocking ending a turn."
  [{:keys [:guard/reason :guard/rule-id :guard/citations]}]
  (str "NOT DONE — the hive guard blocked ending this turn.\n\n" reason
       (when (seq citations)
         (str "\n\nStated by: " (str/join ", " citations)))
       (when rule-id (str "\nRule: " rule-id))))
