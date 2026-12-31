;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.hook-json
  "Claude Code's hook ANSWER, for every harness that reads it.

   codex and dirge both answer a hook the way Claude Code does: a
   `hookSpecificOutput` map on stdout. One encoder serves them, parameterised by
   the harness's own phase -> event-name table, so a harness that speaks this
   shape is a table row rather than a second copy of the encoder.

   Pure; no I/O."
  (:require [hive-guard.verdict-text :refer [refusal-text advisory-text]]))

(defn- hook-event-for
  "The hook event name a decision applies to, through `phase->event`.

   Normally the phase the guard stamped onto the decision. A `:deny` with no
   phase still resolves, because `:pre-tool` is the only DENIABLE phase. A
   `:warn` with no phase resolves to nil and encodes to silence: a lost advisory
   costs a line of context, where a lost refusal would cost the refusal."
  [phase->event decision]
  (or (phase->event (:guard/phase decision))
      (when (contains? #{:deny :ask} (:guard/verdict decision)) (phase->event :pre-tool))))

(defn hook-output
  "The `hookSpecificOutput` answer for `decision`, naming events through
   `phase->event`.

   `:deny`  -> permissionDecision \"deny\" + the reason.
   `:ask`   -> the same refusal. The guard addon answers an ask for these
               harnesses before encoding (operator yes = :allow), so one that
               reaches here was granted by nobody.
   `:warn`  -> additionalContext only; the call proceeds under the user's own
               approval policy, untouched.
   `:allow` -> {} — silence, so nothing the guard says can widen an approval.
   Pure; never throws."
  [phase->event decision]
  (let [event (hook-event-for phase->event decision)]
    (case (:guard/verdict decision)
      (:deny :ask) (if event
               {:hookSpecificOutput {:hookEventName            event
                                     :permissionDecision       "deny"
                                     :permissionDecisionReason (refusal-text decision)}}
               {})
      :warn  (if event
               {:hookSpecificOutput {:hookEventName     event
                                     :additionalContext (advisory-text decision)}}
               {})
      {})))

(defn rule-events
  "The hook event names `rule-set` carries rules for, through `phase->event`,
   in a stable order. A rule set with no :stop rule registers no Stop hook."
  [phase->event rule-set]
  (->> rule-set
       (mapcat :rule/phases)
       set
       (keep phase->event)
       sort
       vec))
