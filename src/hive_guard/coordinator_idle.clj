;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.coordinator-idle
  "`:guard/coordinator-no-idle-wait`: a coordinator with working lings does not
   park on a pure wait. It plans the next wave and manages the running one.

   Three strata:

     PURE      `coordinator-caller?`, `lings-working-for`,
               `pred-coordinator-idle-wait`: read only their arguments. The
               pred reads `:coordinator/working-lings`, a fact the enricher
               attached.
     PORT      `ILingRoster`: which lings are WORKING for a caller. The rule
               never names the swarm registry.
     EFFECT    `enricher`: asks the roster, and only for an event that IS a
               pure wait, so ordinary calls cost nothing. `swarm-roster`
               adapts the live registry by SOFT resolution (`soft-resolve`:
               an already-loaded var or nil, never a load), never a load-time
               require of the host.

   WHO IS A COORDINATOR. The transport stamps `_caller_id` on every hive call:
   `coordinator:<session>` for a session that is not a ling, `<ling>:<instance>`
   for a ling (bb-mcp.core/caller-id); a lane may also be spelled without a
   session (`coordinator`, `coordinator-<project>`). The :mcp projection
   resolves that into `:agent/id`.

   Headless lings ARE `claude` CLI processes and DO go through Claude Code's
   PreToolUse hook, so a native :claude-code event is not proof of a
   coordinator. The hook reads the ling's process identity from its
   environment (CLAUDE_SWARM_SLAVE_ID, HIVE_LING_DEPTH, HIVE_AGENT_CREDENTIAL
   presence) and the :claude-code projection decodes it into `:agent/id`,
   `:ling/depth` and `:ling/credential?`. An event carrying a positive depth or
   the credential mark is a ling's; a slave id is judged as a caller id. Only a
   native event carrying none of them is the operator's coordinator session.

   WHOSE LINGS. See `lings-working-for`: root-level lings (parent nil,
   `coordinator`, `coordinator-<project>`, where spawn/effective-parent leaves
   a session-less coordinator's spawn) cannot be attributed to a session and
   count for no coordinator; a session-parented ling counts only for its own
   session. A caller without a session (including native events) has no
   attributable lings; uncertain ownership must not refuse another session's wait.

   LIVE. `rule` is data. `install!` registers the predicate and the enricher
   with the engine; `guard-rule-block` renders the fenced block for the memory
   entry that states the convention, and that entry is what makes it fire.

   DEPLOY ORDER. The guard-rule block must not reach that memory entry until
   hive-claude feat/guard-ling-identity is live and the dispatcher hook stamps
   `:hive_ling` (the ling identity above). Before that, a headless ling's
   native events carry no ling mark and read as the coordinator's, so lings
   would be refused their own sleeps."
  (:require [clojure.string :as str]
            [hive-guard.idle-wait :as iw]))

;;; --- PURE -------------------------------------------------------------------

(def working-status
  "The ling statuses that count as working: running, or on its way to running
   (a ling still spawning will work in a moment). The registry stores
   keywords; a status that crossed a wire arrives as a string."
  #{:working "working" :spawning "spawning" :starting "starting"})

(def coordinator-prefix "coordinator")

(defn coordinator-id?
  "True for a caller id on the coordinator lane: `coordinator`,
   `coordinator-<project>` (e.g. `coordinator-hive`) or
   `coordinator:<session>[-<project>]`. The lane spellings of
   hive-mcp.channel.audience/coordinator-reader?, minus its nil."
  [id]
  (and (string? id)
       (or (= id coordinator-prefix)
           (str/starts-with? id (str coordinator-prefix ":"))
           (str/starts-with? id (str coordinator-prefix "-")))))

(defn coordinator-session
  "The session token of a coordinator-lane id, or nil when the id names the
   lane without one (`coordinator`, `coordinator-hive`). A session is spelled
   `coordinator:<session>` and may carry a `-<project>` suffix; a session
   token never contains a dash, so the first dash ends it (the reading of
   hive-mcp.channel.audience/coordinator-session)."
  [id]
  (when (coordinator-id? id)
    (second (re-find #"^coordinator:([^-]+)" id))))

(defn- ling-marked?
  "True when a native event carries a ling's process identity, stamped by the
   hook from the ling's environment (see the ns doc): a positive
   `:ling/depth` (HIVE_LING_DEPTH) or `:ling/credential?`
   (HIVE_AGENT_CREDENTIAL present)."
  [event]
  (let [d (:ling/depth event)]
    (boolean (or (and (number? d) (pos? d))
                 (true? (:ling/credential? event))))))

(defn coordinator-caller?
  "True when `event` was issued by a coordinator, not a ling. See the ns doc.
   Total: an `:agent/id` that is not a string is no caller id at all, and is
   never a coordinator's."
  [event]
  (let [id (:agent/id event)]
    (cond
      (ling-marked? event) false
      (nil? id)            (= :claude-code (:guard/harness event))
      (not (string? id))   false
      (str/blank? id)      (= :claude-code (:guard/harness event))
      :else                (coordinator-id? id))))

(defn lings-working-for
  "The working lings among `slaves` that belong to `caller-id`. Pure.

   A ling is ROOT-LEVEL when its parent is nil or a session-less lane id
   (`coordinator`, `coordinator-hive`): hive-mcp.tools.agent.spawn/
   effective-parent leaves a spawn there whenever the spawning coordinator
   named no session. Root-level lings historically counted toward every
   coordinator caller, since nothing said whose they were. In fact they cannot
   safely be attributed to any caller, so they do not count for this rule.

   A caller that names a session (`coordinator:<s>[-<project>]`) counts only
   lings parented to that same session, project suffix ignored. A caller
   that names none (a session-less lane id, or a native event with no id)
   historically counted every ling parented to any coordinator session. Without
   a session the rule cannot establish ownership and counts no lings.
   A ling parented to another ling never counts. The parent is read under
   every name the registry uses: `:slave/parent`, `:slave/parent-id`,
   `:parent`, `:parent-id`. `working-status` includes lings still spawning."
  [slaves caller-id]
  (if-let [session (coordinator-session caller-id)]
    (filterv (fn [s]
               (let [parent (or (:slave/parent s) (:slave/parent-id s)
                                (:parent s) (:parent-id s))]
                 (and (working-status (or (:slave/status s) (:status s)))
                      (= session (coordinator-session parent)))))
             slaves)
    []))

(defn pred-coordinator-idle-wait
  "`:pred/coordinator-idle-wait`: a pure wait, by a coordinator, with at least
   one working ling attached by the enricher. Pure and total."
  [event _match-spec]
  (boolean
   (and (coordinator-caller? event)
        (iw/event-wait-kind event)
        (pos? (long (or (:coordinator/working-lings event) 0))))))

;;; --- PORT -------------------------------------------------------------------

(defprotocol ILingRoster
  "Which lings are working for a caller."
  (working-lings [this caller-id]
    "Seq of slave maps (`:slave/id :slave/status :slave/parent`) working for
     `caller-id`; empty when none. May throw: the enricher contains it."))

(defn static-roster
  "An ILingRoster over a fixed seq of slave maps. For tests and offline use."
  [slaves]
  (reify ILingRoster
    (working-lings [_ caller-id] (lings-working-for slaves caller-id))))

(defn soft-resolve
  "The var `sym` names when its namespace is ALREADY loaded, else nil. Never
   loads a namespace: the guard must not pull the host's swarm registry into
   an image as a side effect of judging a sleep. Total."
  [sym]
  (try (when (find-ns (symbol (namespace sym))) (resolve sym))
       (catch Throwable _ nil)))

(defn swarm-roster
  "The live ILingRoster: the host's swarm registry, soft-resolved at call time.
   `resolve-fn` is the resolution seam (default `soft-resolve`, which never
   loads the registry namespace). An absent or unloaded host answers no
   lings, so the rule stays silent rather than wrong (fail open)."
  ([] (swarm-roster soft-resolve))
  ([resolve-fn]
   (reify ILingRoster
     (working-lings [_ caller-id]
       (if-let [all (try (resolve-fn 'hive-mcp.swarm.datascript/get-all-slaves)
                         (catch Throwable _ nil))]
         (lings-working-for (all) caller-id)
         [])))))

;;; --- EFFECT -----------------------------------------------------------------

(defn collect-target
  "The ling a collect `event` names (`agent_id`, `agent-id`, `slave_id`), or
   nil when it names none. Only a :long-collect has a target. Pure."
  [event]
  (let [in (:tool/input event)]
    (when (map? in)
      (some (fn [k] (let [v (or (get in k) (get in (name k)))]
                      (when (and (string? v) (not (str/blank? v))) v)))
            [:agent_id :agent-id :slave_id :slave-id]))))

(defn- slave-id [s] (or (:slave/id s) (:id s)))

(defn enricher
  "An enricher, (fn [event] -> event), over `roster`. Attaches
   `:coordinator/working-lings` (a count) and `:coordinator/wait-kind` to a
   coordinator's pure-wait event, and returns every other event untouched.
   A collect that names a ling counts only that ling, and only while it is
   working: collecting a ling that has ended returns at once.
   Total: a roster that throws attaches nothing."
  [roster]
  (fn [event]
    (if-let [kind (and (coordinator-caller? event) (iw/event-wait-kind event))]
      (let [target (when (= :long-collect kind) (collect-target event))
            n      (try (let [ws (working-lings roster (:agent/id event))]
                          (count (if target (filter #(= target (slave-id %)) ws) ws)))
                        (catch Throwable _ nil))]
        (cond-> (assoc event :coordinator/wait-kind kind)
          n (assoc :coordinator/working-lings n)))
      event)))

;;; --- the rule, as data --------------------------------------------------------

(def reason
  "You are a coordinator with working lings, and this call only waits. Do not park on a sleep, a long collect or a sleeping Monitor: a ling's completion interrupts you anyway. Use the time on planning and management: verify the next wave's cards (owning repo, files, test gate), check the running lings for file or branch conflicts, review and land finished ling branches, refine the kanban (split epics, mark swarm-ready, record decisions). Between steps read ling signals with `ss drain` / `mcp__hive__swarm command=\"hivemind status\"`, and answer asks at once.")

(def rule
  "The GuardRule this namespace's predicate serves. Ships as data so the memory
   entry that states it can carry it verbatim in its guard-rule block."
  {:rule/id      :guard/coordinator-no-idle-wait
   :rule/phases  #{:pre-tool}
   :rule/match   {:match/pred :pred/coordinator-idle-wait}
   :rule/verdict :deny
   :rule/reason  reason})

(defn guard-rule-block
  "The fenced ```guard-rule block that makes `rule` live, as text, for the
   memory entry that states the convention. The
   guard's memory source reads that block; editing the entry is what changes
   what fires. Pure."
  []
  (str "```guard-rule\n"
       "{:rule/id      " (pr-str (:rule/id rule)) "\n"
       " :rule/phases  " (pr-str (:rule/phases rule)) "\n"
       " :rule/match   " (pr-str (:rule/match rule)) "\n"
       " :rule/verdict " (pr-str (:rule/verdict rule)) "\n"
       " :rule/reason  " (pr-str (:rule/reason rule)) "}\n"
       "```"))

;;; --- wiring -------------------------------------------------------------------

(def pred-key :pred/coordinator-idle-wait)
(def enricher-key :hive-guard/coordinator-lings)

(defn install!
  "Register the predicate with the guard engine and the enricher with the host
   guard addon, through `resolve-fn` (default `requiring-resolve`). The engine
   is `hive-guard.core.match`; the enricher seam is the host's
   (`hive-knowledge.guard.addon`), never required. Returns
   {:pred? bool :enricher? bool}. Total."
  ([] (install! requiring-resolve (swarm-roster)))
  ([resolve-fn roster]
   (let [call (fn [sym & args]
                (try (when-let [f (resolve-fn sym)] (apply f args) true)
                     (catch Throwable _ false)))]
     {:pred?     (boolean (call 'hive-guard.core.match/register-pred!
                                pred-key #'pred-coordinator-idle-wait))
      :enricher? (boolean (call 'hive-knowledge.guard.addon/register-enricher!
                                enricher-key (enricher roster)))})))

(defn uninstall!
  "Undo `install!`. Total."
  ([] (uninstall! requiring-resolve))
  ([resolve-fn]
   (doseq [[sym k] [['hive-guard.core.match/unregister-pred! pred-key]
                    ['hive-knowledge.guard.addon/unregister-enricher! enricher-key]]]
     (try (when-let [f (resolve-fn sym)] (f k)) (catch Throwable _ nil)))
   nil))
