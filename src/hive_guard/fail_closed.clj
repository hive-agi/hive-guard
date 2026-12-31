;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.fail-closed
  "The answer when the GUARD ITSELF failed: a Throwable, or a timeout.

   FAIL CLOSED. Until this namespace a failure on the decision path was an
   ALLOW, end to end: `rt/evaluate` caught only Exception, so an
   OutOfMemoryError or a StackOverflowError raised while judging escaped it,
   `hive-knowledge.guard.addon/decide` re-threw it, the bb dispatcher caught the
   rethrow and printed `{}`, and the harness read `{}` as \"no decision\" and ran
   the call unjudged. Nothing in that chain refused anything.

   THE ERROR ANSWER IS ONE CONSTANT, built at load from literals: no rule, no
   predicate, no projection lookup, no clock, no logger, no formatting. Nothing
   on the error path runs a function that can throw again, so an answer exists
   even when the JVM has no heap left to build one.

   IT IS A DECISION, NOT A SECOND ENCODER. `decision` is an ordinary
   GuardDecision \u2014 a `:deny` at `:pre-tool`, stamped `:guard/fail-closed?` \u2014
   so every harness's own `encode-decision` turns it into that harness's wire
   shape: codex and dirge through `hook-json/hook-output`, kimi to exit 2,
   opencode to `status \"deny\"`, mcp to the decision itself. A generated hook
   embeds the JSON that projection produced at RENDER time
   (`wire-json-for`), never one written here.

   NOT A RULE VERDICT. `:shadow` has nothing to shadow here: a rule's deny is a
   judgement the operator may want to measure for a while before enforcing,
   while this is the guard holding no judgement at all. So `mode/apply-mode`
   refuses to downgrade it in `:shadow`; a broken guard is not an observation."
  (:require [cheshire.core :as json]
            [hive-spi.guard.ports :as gp]
            [malli.core :as m]))

(def reason
  "The reason a fail-closed refusal carries: the words the card asks for."
  "guard error, refused")

(def rule-id
  "The rule id a fail-closed refusal is recorded under, so the ledger and
   `status` count it apart from a rule's own refusal."
  :guard/error)

(def body
  "What happened and what was done about it. A literal, built once at load."
  "the guard failed while judging this call, so the call was not allowed")

(def refusal-text
  "The text a harness shows, in the words `verdict-text/refusal-text` writes
   for a rule deny, so a fail-closed refusal reads like every other refusal."
  (str "REFUSED by the hive guard.\n\n" reason " \u2014 " body ".\nRule: " rule-id))

(def decision
  "The GuardDecision a failure answers. Pure data: a deny at the only deniable
   phase, marked so no mode can soften it. Decoded by every projection, and the
   in-process gate reads `:guard/verdict` off it directly."
  {:guard/verdict      :deny
   :guard/phase        :pre-tool
   :guard/rule-id      rule-id
   :guard/reason       (str reason " \u2014 " body ".")
   :guard/citations    [rule-id]
   :guard/enforcing?   true
   :guard/fail-closed? true})

(defn at-phase
  "`decision` at `phase` \u2014 the moment the raw payload named, when one is known.

   A Stop (or SubagentStop) hook is read on the TOP-LEVEL channel by Claude Code
   and codex, not on `hookSpecificOutput`, so a fail-closed answer at that moment
   has to name it. An absent or unknown phase answers the refusal unchanged:
   `:pre-tool` is the only deniable phase. Pure, allocates one small map."
  [phase]
  (if (keyword? phase)
    (assoc decision :guard/phase phase)
    decision))

(m/=> at-phase [:=> [:cat :any] [:map]])

(defn answer-for
  "The harness's REFUSAL for projection `p`, as data: `p`'s own `encode-decision`
   of the fail-closed `decision`, keeping `ks`.

   Called at RENDER time by a projection building its dispatcher script, so the
   generated hook carries the literal and the running hook never encodes anything
   on the failure path. Pure."
  [p ks]
  (select-keys (gp/encode-decision p decision) ks))

(m/=> answer-for [:=> [:cat some? sequential?] [:map]])

(defn wire-json-for
  "`answer-for` as the JSON text a generated dispatcher PRINTS when the guard
   could not answer \u2014 the same encoder, and the same keys, as that harness's
   live answer, so the two paths cannot disagree. Pure."
  [p ks]
  (json/generate-string (answer-for p ks)))

(m/=> wire-json-for [:=> [:cat some? sequential?] :string])

(defn fail-closed-decision?
  "True when `decision` is a fail-closed refusal. Pure."
  [decision]
  (true? (:guard/fail-closed? decision)))

(m/=> fail-closed-decision? [:=> [:cat :any] :boolean])
