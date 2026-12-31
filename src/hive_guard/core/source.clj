;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.source
  "InlineRuleSource — the `IGuardRuleSource` concretion over a rule vector held
   in memory.

   The simplest source, and the one the other sources are tested against: it
   validates through `hive-spi.guard.rule/guard-rule`, so a malformed rule
   fails where it is authored rather than by never firing.

   The memory-axiom source (rules carried as a `:guard/rule` datum on the hive
   memory entry that states the axiom) is a separate concretion satisfying the
   same port; nothing above it learns which source a rule came from except
   through `source-id`."
  (:require [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]))

(defrecord InlineRuleSource [id rules]
  gp/IGuardRuleSource
  (source-id [_] id)
  (load-rules [_] (vec rules)))

(defn make-inline-source
  "Construct an `InlineRuleSource` from `rule-maps`.

   Each map is normalized through `guard-rule`, so defaults are filled and a
   malformed rule throws {:error :guard/invalid-rule} HERE, at construction,
   rather than being loaded and silently never matching.

   `id` defaults to :source/inline."
  ([rule-maps] (make-inline-source :source/inline rule-maps))
  ([id rule-maps]
   (->InlineRuleSource id (mapv gr/guard-rule rule-maps))))
