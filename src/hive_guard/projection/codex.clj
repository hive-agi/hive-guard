;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.projection.codex
  "CodexProjection — the `IGuardProjection` for codex-cli's hook system.

   `harness-id` is :codex.

   RAW SHAPE. A parsed codex hook payload, keywordized. Measured against
   codex-cli 0.155.1's own embedded `pre-tool-use.command.input` schema: the
   input is snake_case, and codex speaks a near-copy of Claude Code's hook
   vocabulary:

     {:hook_event_name \"PreToolUse\"   the moment; maps onto :guard/phase
      :tool_name       string          present at the tool phases
      :tool_input      map             the tool's arguments
      :tool_response   any             :post-tool only
      :prompt          string          :prompt-submit only
      :source          string          :session-start trigger
      :agent_type      string          :subagent-start only
      :session_id      string
      :cwd             string
      :turn_id :tool_use_id :model :permission_mode :transcript_path}

   camelCase input keys are still read, for a payload relayed by a tool that
   re-spells them.

   TOOL NAMES (codex-rs/core/src/tools/hook_names.rs at rust-v0.155.1). Shell
   calls arrive as `Bash` with `{:command}`, MCP calls as `mcp__<server>__<tool>`,
   and every file edit as `apply_patch` with the patch text under `:command`.
   Rules are written against `Write`/`Edit` + `:file_path`, so a single-file
   patch decodes as the call it amounts to (`hive-guard.dialect`) and a
   multi-file one is split per file by `split-payload` and judged through
   `decide-each`.

   TWO EVENTS, ONE PHASE. codex reports `PermissionRequest` as well as
   `PreToolUse`; both are a call about to run, so both decode to `:pre-tool`.
   `phase->event` is therefore written out rather than inverted.

   codex also reports `PreCompact`, `PostCompact`, `SessionEnd`, `SubagentStop`
   and `Interrupt`, which the guard phase vocabulary does not name. They are
   absent from `event->phase`, so `decode-event` answers nil and the call is
   allowed rather than judged on a guessed phase.

   encode-decision
     codex's `hookSpecificOutput` map. A deny is the only verdict that spends
     the `permissionDecision` channel; an allow encodes to `{}` and a warn to
     `additionalContext` alone. `ask` is never emitted.

   render-config
     The dispatcher script and the `hooks.json` content. Writes nothing."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [hive-guard.dialect :as dialect]
            [hive-guard.dispatcher :as dispatcher]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-guard.hook-json :as hook-json]
            [hive-guard.fail-closed :as fail-closed]))

(def harness
  "The `:guard/harness` this projection stamps, and the id it registers under."
  :codex)

(def event->phase
  "codex hook event names, mapped onto guard phases.

   An event absent from this map is one the guard does not judge; `decode-event`
   answers nil for it rather than guessing a phase."
  {"PreToolUse"        :pre-tool
   "PermissionRequest" :pre-tool
   "PostToolUse"       :post-tool
   "SessionStart"      :session-start
   "SubagentStart"     :subagent-start
   "UserPromptSubmit"  :prompt-submit
   "Stop"              :stop})

(def phase->event
  "The event a phase registers under. Written out, not inverted: `:pre-tool` has
   two events and an inverse map would pick one by hash order."
  {:pre-tool       "PreToolUse"
   :post-tool      "PostToolUse"
   :session-start  "SessionStart"
   :subagent-start "SubagentStart"
   :prompt-submit  "UserPromptSubmit"
   :stop           "Stop"})

(def ^:private trigger-keys
  "SessionStart `source` values, as phase triggers."
  {"startup" :startup "resume" :resume "clear" :clear "compact" :compact})

;;; ===========================================================================
;;; Decode — codex payload -> GuardEvent
;;; ===========================================================================

(defn- pick
  "The first non-nil of `ks` in `raw`. The snake_case/camelCase tolerance."
  [raw & ks]
  (some #(get raw %) ks))

(defn- optional-entries
  "The common GuardEvent entries `raw` actually carries."
  [raw]
  (let [sid (pick raw :session_id :sessionId)
        cwd (pick raw :cwd :workingDirectory)]
    (cond-> {}
      (not (str/blank? sid)) (assoc :session/id sid)
      (not (str/blank? cwd)) (assoc :cwd cwd))))

(defn- phase-entries
  "The phase-specific GuardEvent entries for `phase` out of `raw`."
  [phase raw]
  (let [tool-name (pick raw :tool_name :toolName)
        tool-in   (pick raw :tool_input :toolInput)
        tool-res  (pick raw :tool_response :toolResponse)
        prompt    (pick raw :prompt)
        source    (pick raw :source :trigger)
        agent-ty  (pick raw :agent_type :agentType)]
    (case phase
      :pre-tool       (cond-> {:tool/name tool-name}
                        (map? tool-in) (assoc :tool/input tool-in))
      :post-tool      (cond-> {:tool/name tool-name}
                        (map? tool-in)    (assoc :tool/input tool-in)
                        (some? tool-res)  (assoc :tool/result tool-res))
      :session-start  (cond-> {}
                        (trigger-keys source) (assoc :session/trigger (trigger-keys source)))
      :subagent-start (cond-> {}
                        (string? agent-ty) (assoc :agent/type agent-ty))
      :prompt-submit  {:prompt (or prompt "")}
      :stop           {})))

(def patch-tool
  "The tool_name codex serializes for a file edit."
  "apply_patch")

(defn- patch-calls
  "The Claude-dialect calls an apply_patch `raw` amounts to, or nil when `raw`
   is not an apply_patch call."
  [raw]
  (when (= patch-tool (pick raw :tool_name :toolName))
    (dialect/patch->calls (pick raw :cwd :workingDirectory)
                          (:command (pick raw :tool_input :toolInput)))))

(def patch-text-key
  "The raw key a split piece carries the ORIGINAL apply_patch text under, so
   the piece, once restated as its Write or Edit, can still be previewed from
   the patch's hunks (context lines included) rather than from the restated
   `old_string`, which drops them."
  :hive_apply_patch)

(defn- patch-text
  "The apply_patch text `raw` carries: a split piece's `patch-text-key`, or
   the `:command` of an apply_patch call itself. nil otherwise."
  [raw]
  (let [carried (get raw patch-text-key)
        own     (when (= patch-tool (pick raw :tool_name :toolName))
                  (:command (pick raw :tool_input :toolInput)))]
    (cond
      (string? carried) carried
      (string? own)     own
      :else             nil)))

(defn split-payload
  "`raw` as the payloads the guard judges one at a time: one per file an
   apply_patch touches, `[raw]` for anything else. Each piece keeps every other
   key of `raw`, plus the original patch text under `patch-text-key`."
  [raw]
  (let [calls (patch-calls raw)]
    (if (next calls)
      (let [text (patch-text raw)]
        (mapv #(cond-> (merge raw %) text (assoc patch-text-key text)) calls))
      [raw])))

(defn- restated
  "`raw` with a single-file apply_patch restated as its Write or Edit."
  [raw]
  (let [calls (patch-calls raw)]
    (when (next calls)
      (throw (ex-info "guard: a multi-file apply_patch must be split with split-payload first"
                      {:error :guard/undecodable-event :files (count calls)})))
    (if-let [c (first calls)] (merge raw c) raw)))

(defn ->event
  "Assemble the GuardEvent `raw` describes, or nil when it describes none.
   A single-file apply_patch decodes as the Write or Edit it amounts to; a
   multi-file one throws, see `split-payload`. Either way the original patch
   text rides along as `:tool/patch` (open GuardEvent key), so the diff
   preview locates hunks by their context lines instead of trusting the
   restated `old_string`."
  [raw]
  (when (map? raw)
    (when-let [phase (event->phase (pick raw :hook_event_name :hookEventName))]
      (when (and (ge/tool-phase? phase)
                 (str/blank? (pick raw :tool_name :toolName)))
        (throw (ex-info "guard: a codex tool hook carries no tool name"
                        {:error :guard/undecodable-event :raw raw})))
      (let [patch (when (ge/tool-phase? phase) (patch-text raw))
            raw   (cond-> raw (ge/tool-phase? phase) restated)]
        (try
          (ge/guard-event (cond-> (merge {:guard/phase phase :guard/harness harness}
                                         (optional-entries raw)
                                         (phase-entries phase raw))
                            patch (assoc :tool/patch patch)))
          (catch Exception e
            (throw (ex-info "guard: could not decode a codex hook payload"
                            {:error :guard/undecodable-event :raw raw} e))))))))

;;; ===========================================================================
;;; Encode — GuardDecision -> hookSpecificOutput
;;; ===========================================================================

(defn ->hook-output
  "codex's hook output for `decision`: Claude's `hookSpecificOutput`, through
   `hive-guard.hook-json`. A deny is the only verdict that spends the
   `permissionDecision` channel; an allow encodes to {} and a warn to
   additionalContext alone. Pure; never throws."
  [decision]
  (hook-json/hook-output phase->event decision))

(defn fold-outputs
  "One codex answer from the per-piece answers `outs` of a split payload.

   The first deny wins. Otherwise the first unjudged piece (one carrying
   `:guard/gap`) is returned, so the dispatcher opens loudly rather than
   reporting the whole call as judged. Otherwise every advisory is joined into
   one additionalContext, and no advisory answers {}."
  [outs]
  (let [hso   #(get % :hookSpecificOutput)
        deny  (first (filter #(= "deny" (:permissionDecision (hso %))) outs))
        gap   (first (filter :guard/gap outs))
        notes (into [] (comp (keep #(:additionalContext (hso %))) (distinct)) outs)]
    (cond
      deny        deny
      gap         gap
      (seq notes) {:hookSpecificOutput
                   (assoc (select-keys (hso (first (filter hso outs))) [:hookEventName])
                          :additionalContext (str/join "\n\n" notes))}
      :else       {})))

(defn decide-each
  "Judge codex payload `raw` one piece at a time through `decide` (a fn of one
   raw payload answering the encoded codex output) and fold the answers."
  [decide raw]
  (fold-outputs (mapv (comp #(into {} %) decide) (split-payload raw))))

;;; ===========================================================================
;;; Render — the dispatcher and hooks.json
;;; ===========================================================================

(def ^:private dispatcher-path
  "Where the generated hook lives. One script for every hook event; the payload
   names its own moment, so a second script would be a second copy of the same
   transport."
  "~/.codex/hooks/hive-guard.bb")

(def ^:private hooks-path
  "codex reads its hook registrations from here."
  "~/.codex/hooks.json")

(defn- rule-events
  "The codex hook events `rule-set` actually carries rules for, in a stable
   order. A rule set with no :stop rule registers no Stop hook."
  [rule-set]
  (hook-json/rule-events phase->event rule-set))

(declare instance)

(defn dispatcher-script
  "The bb dispatcher for codex, as text. See `hive-guard.dispatcher/bb-script`.
   Fans out through `decide-each`, so a multi-file apply_patch is judged per file.

   FAIL CLOSED: `:fail-body` is codex's own refusal, produced by codex's own
   encoder (`hive-guard.fail-closed/wire-json-for`) at render time, so a guard
   that cannot answer refuses instead of printing `{}`."
  [provenance]
  (dispatcher/bb-script
   {:harness     harness
    :generator   "hive-guard.projection.codex/render-config"
    :provenance  provenance
    :fan-out     "hive-guard.projection.codex/decide-each"
    :fail-body   (str "  (println " (pr-str (fail-closed/wire-json-for instance [:hookSpecificOutput])) ")\n")
    ;; The seam already encoded this through the :codex projection. Print it.
    ;; Re-deriving the hook shape here would be a second encoder, and the one
    ;; nobody regenerates is the one that rots.
    :answer-body "    (println (json/generate-string (select-keys dec [:hookSpecificOutput])))\n"}))

(defn hooks-json
  "The `~/.codex/hooks.json` content for `rule-set`, as a JSON string.

   `*` as the matcher because the guard decides which tools it cares about from
   the rule set — narrowing here would put the tool list in a second place.

   The timeout key is `timeout`. Measured against codex-cli 0.155.1 through the
   app-server's `hooks/list`: `timeout_sec` is silently ignored and the hook
   runs under the 600 s default, which a guard that must answer fast cannot
   afford."
  [rule-set]
  (json/generate-string
   {:hooks (into {}
                 (map (fn [event]
                        [event [{:matcher "*"
                                 :hooks   [{:type    "command"
                                            :command dispatcher-path
                                            :timeout 10}]}]]))
                 (rule-events rule-set))}
   {:pretty true}))

(defrecord CodexProjection []
  gp/IGuardProjection

  (harness-id [_] harness)

  (decode-event [_ raw] (->event raw))

  (encode-decision [_ decision] (->hook-output decision))

  (render-config [_ rule-set]
    (let [events (rule-events rule-set)
          prov   (str "Generated from " (count rule-set) " rule(s) covering "
                      (str/join ", " events) ".")]
      {:files [{:path    dispatcher-path
                :content (dispatcher-script prov)
                :mode    "0755"}
               {:path    hooks-path
                :content (hooks-json rule-set)
                :mode    "0644"}]
       :notes [(str "Hook events registered: " (str/join ", " events)
                    " — derived from the phases the rule set carries, not from a list kept here.")
               "The script holds no rules. Rule edits land in hive memory and take effect without regenerating it."
               (str "The envelope was verified against codex-cli 0.155.1 through its app-server "
                    "`hooks/list` RPC: every event loads with enabled true. Check it yourself the same "
                    "way; `codex doctor` does not report hooks.")
               (str "codex loads a new hook as trustStatus \"untrusted\" and records trust per hook "
                    "hash under [hooks.state] in ~/.codex/config.toml. Approve the hooks in codex "
                    "before they run. That is a human review gate, so this projection never writes it. "
                    "Regenerating the file changes the hash and asks for review again.")
               "codex's third permissionDecision value, \"ask\", is never emitted: ask interrupts the human, and a warn is addressed to the model."]})))

(defn make-projection
  "Construct the `CodexProjection`."
  []
  (->CodexProjection))

(def ^{:doc "The single `CodexProjection` this library publishes to the guard.

   The record is stateless, so one instance is the whole vendor surface. The
   addon publishes THIS VAR under `(gp/projection-ext-key harness)`; the guard
   sweeps that key namespace and adopts whatever it finds.

   `def`, not `defonce`: a reload must replace it, or the published instance
   keeps calling the previous load's code."}
  instance
  (make-projection))
