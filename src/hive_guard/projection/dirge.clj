;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.projection.dirge
  "DirgeProjection — the `IGuardProjection` for dirge's command hooks.

   `harness-id` is :dirge.

   RAW SHAPE. dirge speaks Claude Code's command-hook contract on purpose (dirge
   `src/agent/command_hooks`), so its payload is Claude's, keywordized:

     {:hook_event_name \"PreToolUse\"
      :tool_name       string   Claude's names: Bash, Read, Edit, Write, ...
      :tool_input      map      dirge's keys plus Claude's (file_path,
                                old_string, new_string)
      :tool_response   any      :post-tool only
      :prompt          string   :prompt-submit only
      :source          string   :session-start trigger
      :agent_type      string   :subagent-start only
      :session_id      string
      :cwd             string
      :harness         \"dirge\"}

   dirge restates its calls before sending them: tool names map onto Claude's,
   and `apply_patch` is split into one hook call per file on the dirge side. So
   there is nothing to split here, unlike codex, and a rule written in Claude's
   dialect fires on a dirge call unchanged.

   dirge also reports `SubagentStop`, which the guard phase vocabulary does not
   name. It is absent from `event->phase`, so `decode-event` answers nil and the
   call is allowed rather than judged on a guessed phase.

   encode-decision
     Claude's `hookSpecificOutput`, through `hive-guard.hook-json`. dirge's
     `policy::read_json_answer` reads exactly that shape.

   render-config
     The `hooks` block for `~/.config/dirge/config.json` as DATA, in two
     transports: `:config-block` routes each moment to the hive.dirge addon
     (an addon-typed entry, no process per call), and `:fallback-config-block`
     runs the dispatcher script in `:files`, for a dirge built without the
     addon host. Neither is written: that file also holds the user's models
     and provider settings, and a generated file that clobbers those is a
     worse failure than no guard."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [hive-guard.dispatcher :as dispatcher]
            [hive-guard.hook-json :as hook-json]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-guard.fail-closed :as fail-closed]))

(def harness
  "The `:guard/harness` this projection stamps, and the id it registers under."
  :dirge)

(def event->phase
  "dirge hook event names, mapped onto guard phases.

   An event absent from this map is one the guard does not judge; `decode-event`
   answers nil for it rather than guessing a phase."
  {"PreToolUse"       :pre-tool
   "PostToolUse"      :post-tool
   "SessionStart"     :session-start
   "SubagentStart"    :subagent-start
   "UserPromptSubmit" :prompt-submit
   "Stop"             :stop})

(def phase->event
  "The inverse of `event->phase`, for naming events in answers and registrations.
   Safe to invert: every phase has exactly one dirge event."
  (into {} (map (fn [[e p]] [p e])) event->phase))

(def ^:private trigger-keys
  "SessionStart `source` values, as phase triggers."
  {"startup" :startup "resume" :resume "clear" :clear "compact" :compact})

;;; ===========================================================================
;;; Decode — dirge payload -> GuardEvent
;;; ===========================================================================

(defn- optional-entries
  "The common GuardEvent entries `raw` actually carries. dirge sends an empty
   session_id when it has none, so blank counts as absent."
  [{:keys [session_id cwd]}]
  (cond-> {}
    (not (str/blank? session_id)) (assoc :session/id session_id)
    (not (str/blank? cwd))        (assoc :cwd cwd)))

(defn- phase-entries
  "The phase-specific GuardEvent entries for `phase` out of `raw`."
  [phase {:keys [tool_name tool_input tool_response prompt source agent_type]}]
  (case phase
    :pre-tool       (cond-> {:tool/name tool_name}
                      (map? tool_input) (assoc :tool/input tool_input))
    :post-tool      (cond-> {:tool/name tool_name}
                      (map? tool_input)     (assoc :tool/input tool_input)
                      (some? tool_response) (assoc :tool/result tool_response))
    :session-start  (cond-> {}
                      (trigger-keys source) (assoc :session/trigger (trigger-keys source)))
    :subagent-start (cond-> {}
                      (string? agent_type) (assoc :agent/type agent_type))
    :prompt-submit  {:prompt (or prompt "")}
    :stop           {}))

(defn ->event
  "Assemble the GuardEvent `raw` describes, or nil when it describes none."
  [raw]
  (when (map? raw)
    (when-let [phase (event->phase (:hook_event_name raw))]
      (when (and (ge/tool-phase? phase) (str/blank? (:tool_name raw)))
        (throw (ex-info "guard: a dirge tool hook carries no tool_name"
                        {:error :guard/undecodable-event :raw raw})))
      (try
        (ge/guard-event (merge {:guard/phase phase :guard/harness harness}
                               (optional-entries raw)
                               (phase-entries phase raw)))
        (catch Exception e
          (throw (ex-info "guard: could not decode a dirge hook payload"
                          {:error :guard/undecodable-event :raw raw} e)))))))

;;; ===========================================================================
;;; Render — the dispatcher and the config.json hooks block
;;; ===========================================================================

(def ^:private dispatcher-path
  "Where the generated hook lives. dirge runs a hook command through `sh -c`, so
   the `~` expands."
  "~/.config/dirge/hooks/hive-guard.bb")

(def ^:private config-path
  "The dirge config file the hooks block merges into."
  "~/.config/dirge/config.json")

(def hook-timeout-secs
  "The per-hook timeout written into the block. dirge reads `timeout` in
   seconds and defaults to 60, which a guard that must answer fast cannot
   afford."
  10)

(declare instance)

(defn dispatcher-script
  "The bb dispatcher for dirge, as text. See `hive-guard.dispatcher/bb-script`.

   FAIL CLOSED: `:fail-body` is dirge's own refusal, produced by dirge's own
   encoder (`hive-guard.fail-closed/wire-json-for`), so a guard that cannot
   answer refuses instead of printing `{}`."
  [provenance]
  (dispatcher/bb-script
   {:harness     harness
    :generator   "hive-guard.projection.dirge/render-config"
    :provenance  provenance
    :fail-body   (str "  (println " (pr-str (fail-closed/wire-json-for instance [:hookSpecificOutput])) ")\n")
    ;; The seam already encoded this through the :dirge projection. Print it.
    :answer-body "    (println (json/generate-string (select-keys dec [:hookSpecificOutput])))\n"}))

(def addon-hook
  "The hook entry that routes a moment to the hive.dirge addon's \"guard\"
   handler, which asks the guard over dirge's MCP connection: no process per
   tool call, and fail-open at every hop (dirge `src/addons/command_hooks.rs`,
   hive.dirge `guard-hook`, hive-knowledge `guard decide`)."
  {:type "addon" :addon "hive.dirge" :handler "guard"})

(defn hooks-block
  "The `hooks` block to merge into `~/.config/dirge/config.json`, as a JSON
   string. The same shape as Claude Code's settings `hooks` key, which is the
   shape dirge reads.

   `transport` picks the entry: :addon (the default) answers through the
   hive.dirge addon in-process; :command runs the bb dispatcher, for a dirge
   built without the `addons` feature. Install one, never both: each would
   judge the moment.

   `*` as the matcher because the guard decides which tools it cares about from
   the rule set; narrowing here would put the tool list in a second place."
  ([rule-set] (hooks-block rule-set :addon))
  ([rule-set transport]
   (let [entry (case transport
                 :addon   (assoc addon-hook :timeout hook-timeout-secs)
                 :command {:type    "command"
                           :command dispatcher-path
                           :timeout hook-timeout-secs})]
     (json/generate-string
      {:hooks (into {}
                    (map (fn [event] [event [{:matcher "*" :hooks [entry]}]]))
                    (hook-json/rule-events phase->event rule-set))}
      {:pretty true}))))

(defrecord DirgeProjection []
  gp/IGuardProjection

  (harness-id [_] harness)

  (decode-event [_ raw] (->event raw))

  (encode-decision [_ decision] (hook-json/hook-output phase->event decision))

  (render-config [_ rule-set]
    (let [events (hook-json/rule-events phase->event rule-set)
          prov   (str "Generated from " (count rule-set) " rule(s) covering "
                      (str/join ", " events) ".")]
      {:files [{:path    dispatcher-path
                :content (dispatcher-script prov)
                :mode    "0755"}]
       :config-block          (hooks-block rule-set :addon)
       :fallback-config-block (hooks-block rule-set :command)
       :notes [(str "Merge :config-block into " config-path ". It is returned as data rather "
                    "than written because that file also holds the user's models and provider "
                    "settings.")
               (str ":config-block routes each moment to the hive.dirge addon's \"guard\" handler "
                    "(type \"addon\"), which asks the guard over dirge's MCP connection instead of "
                    "starting a bb process per tool call. It needs a dirge built with the `addons` "
                    "feature and the hive.dirge addon installed. Every hop fails open; SessionStart, "
                    "UserPromptSubmit and SubagentStart run on dirge's event loop, where the MCP call "
                    "is refused, so on those moments the addon transport allows unjudged.")
               (str ":fallback-config-block runs the dispatcher in :files instead (type \"command\"), "
                    "for a dirge without the addon host, and judges every moment. Install ONE of the "
                    "two blocks: both would judge each moment twice.")
               (str "Hook events registered: " (str/join ", " events)
                    " — derived from the phases the rule set carries, not from a list kept here.")
               "Neither transport holds rules. Rule edits land in hive memory and take effect without regenerating anything."
               (str "Replaces claude_hooks: true for the guard. That setting runs Claude Code's "
                    "dispatcher, which stamps :claude-code, so dirge's calls were ledgered as Claude's.")]})))

(defn make-projection
  "Construct the `DirgeProjection`."
  []
  (->DirgeProjection))

(def ^{:doc "The single `DirgeProjection` this library publishes to the guard.
   `def`, not `defonce`, so a reload replaces it."}
  instance
  (make-projection))
