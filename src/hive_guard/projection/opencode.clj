;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.projection.opencode
  "OpencodeProjection — the `IGuardProjection` for opencode's plugin system.

   `harness-id` is :opencode.

   NOT A HOOK PROCESS. opencode has no external-command hook surface: its seam
   is an in-process JS/TS plugin (`@opencode-ai/plugin`) whose `Hooks` interface
   was read off the installed types of opencode 1.18.31.

     \"tool.execute.before\" (input {tool, sessionID, callID}, output {args})
     \"tool.execute.after\"  (input {tool, sessionID, callID, args},
                             output {title, output, metadata})

   So the generated plugin is a thin JS shim that spawns the SAME bb dispatcher
   every other harness uses and speaks the same Claude-shaped payload to it. One
   transport, one evaluator; the plugin adds no rules and no second encoder.

   ARGS ARE camelCase (`filePath`, `oldString`). Decode adds a snake_case twin
   for each, so rules written against `:file_path` reach opencode's file tools.
   Tool names already match: rule tool names compare case-folded.

   THE TWO CHANNELS.

     deny  -> `tool.execute.before` THROWS. opencode surfaces the thrown message
              to the model as the tool's error, which is the only way to stop a
              call there.
     warn  -> there is no advisory channel at `before`: its `output` carries the
              tool ARGS and nothing the model reads as prose. So the shim stashes
              the advisory by `callID` and appends it to `output.output` in
              `tool.execute.after`, which IS model-visible, one beat late.
     allow -> nothing.

   NO `permission.ask`. The plugin types still declare it, but opencode 1.18.31
   never triggers it: the binary's plugin trigger sites are chat.*, command.*,
   experimental.*, file.open, shell.env, tab.new, tool.definition and
   tool.execute.{before,after}, with no permission hook. Permission prompts move
   through the `permission.asked` bus event instead, which a plugin cannot
   answer. `tool.execute.before` is therefore the only deny channel there is.

   `encode-decision` returns `{:status \"deny\"|\"allow\" :notice string}` — plain,
   unqualified keys, because the JSON this becomes is read by JavaScript."
  (:require [clojure.string :as str]
            [hive-guard.dialect :as dialect]
            [hive-guard.dispatcher :as dispatcher]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-guard.verdict-text :refer [refusal-text advisory-text]]
            [hive-guard.fail-closed :as fail-closed]))

(def harness
  "The `:guard/harness` this projection stamps, and the id it registers under."
  :opencode)

(def event->phase
  "The synthetic event names the generated plugin sends, mapped onto guard
   phases. The plugin speaks Claude Code's vocabulary so one dispatcher and one
   payload shape serve every harness here."
  {"PreToolUse"  :pre-tool
   "PostToolUse" :post-tool})

(def phase->event
  "The inverse of `event->phase`."
  (into {} (map (fn [[e p]] [p e])) event->phase))

;;; ===========================================================================
;;; Decode — plugin payload -> GuardEvent
;;; ===========================================================================

(defn- optional-entries
  [{:keys [session_id cwd]}]
  (cond-> {}
    (not (str/blank? session_id)) (assoc :session/id session_id)
    (not (str/blank? cwd))        (assoc :cwd cwd)))

(defn- phase-entries
  "The phase-specific GuardEvent entries for `phase` out of `raw`. Tool input
   gains a snake_case twin for every camelCase key (`:filePath` -> `:file_path`)."
  [phase {:keys [tool_name tool_input tool_response]}]
  (let [tool-in (dialect/snake-keys tool_input)]
    (case phase
      :pre-tool  (cond-> {:tool/name tool_name}
                   (map? tool-in) (assoc :tool/input tool-in))
      :post-tool (cond-> {:tool/name tool_name}
                   (map? tool-in)        (assoc :tool/input tool-in)
                   (some? tool_response) (assoc :tool/result tool_response)))))

(defn ->event
  "Assemble the GuardEvent `raw` describes, or nil when it describes none."
  [raw]
  (when (map? raw)
    (when-let [phase (event->phase (:hook_event_name raw))]
      (when (str/blank? (:tool_name raw))
        (throw (ex-info "guard: an opencode tool hook carries no tool_name"
                        {:error :guard/undecodable-event :raw raw})))
      (try
        (ge/guard-event (merge {:guard/phase phase :guard/harness harness}
                               (optional-entries raw)
                               (phase-entries phase raw)))
        (catch Exception e
          (throw (ex-info "guard: could not decode an opencode plugin payload"
                          {:error :guard/undecodable-event :raw raw} e)))))))

;;; ===========================================================================
;;; Encode — GuardDecision -> {status, notice}
;;; ===========================================================================

(defn ->plugin-answer
  "opencode's answer for `decision`, as `{:status string :notice string}`.

   A `:deny` outside `:pre-tool` degrades to a notice: `tool.execute.after` has
   already run the call, and throwing there would report a failure for work that
   succeeded. The reason is still carried, so a refusal that arrived too late is
   visible rather than dropped. An `:ask` nothing granted refuses the same way:
   the plugin has no prompt of its own.

   Pure; never throws."
  [decision]
  (case (:guard/verdict decision)
    (:deny :ask) (if (or (nil? (:guard/phase decision))
                   (= :pre-tool (:guard/phase decision)))
             {:status "deny" :notice (refusal-text decision)}
             {:status "allow" :notice (refusal-text decision)})
    :warn  {:status "allow" :notice (advisory-text decision)}
    {:status "allow" :notice ""}))

;;; ===========================================================================
;;; Render — the plugin and the dispatcher it spawns
;;; ===========================================================================

(def ^:private dispatcher-path
  "Where the generated transport lives. The plugin resolves it against $HOME at
   run time, because JavaScript does not expand a tilde."
  "~/.config/opencode/hive-guard.bb")

(def ^:private plugin-path
  "opencode auto-loads every module in its plugin directory."
  "~/.config/opencode/plugin/hive-guard.js")

(defn- rule-phases*
  "The phases `rule-set` carries rules for that this projection can serve."
  [rule-set]
  (->> rule-set
       (mapcat :rule/phases)
       set
       (keep phase->event)
       sort
       vec))

(declare instance)

(defn dispatcher-script
  "The bb dispatcher for opencode, as text. See `hive-guard.dispatcher/bb-script`.

   FAIL CLOSED: `:fail-body` is opencode's own refusal (`status \"deny\"` with
   the notice), produced by opencode's own encoder
   (`hive-guard.fail-closed/wire-json-for`)."
  [provenance]
  (dispatcher/bb-script
   {:harness     harness
    :generator   "hive-guard.projection.opencode/render-config"
    :provenance  provenance
    :fail-body   (str "  (println " (pr-str (fail-closed/wire-json-for instance [:status :notice])) ")\n")
    :answer-body "    (println (json/generate-string (select-keys dec [:status :notice])))\n"}))

(defn plugin-source
  "The opencode plugin, as JavaScript text.

   Transport only: it carries no rules and no verdict logic. It shapes a payload,
   spawns the dispatcher, and performs whatever the seam answered.

   FAIL-OPEN: any failure to reach or read the guard lets the call through and
   says so on stderr, matching every other harness here."
  [provenance]
  (str "// GENERATED by hive-guard.projection.opencode/render-config — DO NOT EDIT.\n"
       "// " provenance "\n"
       "//\n"
       "// Transport only: this plugin carries NO rules. It forwards each tool call to\n"
       "// the live :guard/decide seam through the hive-guard bb dispatcher, which\n"
       "// evaluates the rule set held in hive memory. Editing the memory entry that\n"
       "// states a rule is what changes what fires.\n"
       "\n"
       "const DISPATCHER = (process.env.HOME || \"\") + \"/.config/opencode/hive-guard.bb\";\n"
       "\n"
       "// callID -> advisory text decided at :pre-tool, delivered at :post-tool.\n"
       "// `tool.execute.before` has no channel the model reads as prose; its output\n"
       "// carries the tool ARGS. `tool.execute.after` does.\n"
       "const pending = new Map();\n"
       "\n"
       "async function decide($, payload) {\n"
       "  try {\n"
       "    const res = await $`${DISPATCHER} < ${new Response(JSON.stringify(payload))}`\n"
       "      .quiet()\n"
       "      .nothrow();\n"
       "    const text = res.stdout.toString().trim();\n"
       "    if (!text) return null;\n"
       "    return JSON.parse(text);\n"
       "  } catch (e) {\n"
       "    // Fail open, loudly. A guard that cannot answer must not hold a tool call,\n"
       "    // and an allow-because-unreachable must never be silent.\n"
       "    console.error(\"hive-guard: allowed unjudged —\", e && e.message ? e.message : e);\n"
       "    return null;\n"
       "  }\n"
       "}\n"
       "\n"
       "export const HiveGuard = async ({ $, directory, worktree }) => ({\n"
       "  \"tool.execute.before\": async (input, output) => {\n"
       "    const dec = await decide($, {\n"
       "      hook_event_name: \"PreToolUse\",\n"
       "      tool_name: input.tool,\n"
       "      tool_input: output.args,\n"
       "      session_id: input.sessionID,\n"
       "      cwd: worktree || directory,\n"
       "    });\n"
       "    if (!dec) return;\n"
       "    if (dec.status === \"deny\") throw new Error(dec.notice);\n"
       "    if (dec.notice) pending.set(input.callID, dec.notice);\n"
       "  },\n"
       "\n"
       "  \"tool.execute.after\": async (input, output) => {\n"
       "    const notice = pending.get(input.callID);\n"
       "    if (!notice) return;\n"
       "    pending.delete(input.callID);\n"
       "    output.output = (output.output || \"\") + \"\\n\\n\" + notice;\n"
       "  },\n"
       "});\n"))

(defrecord OpencodeProjection []
  gp/IGuardProjection

  (harness-id [_] harness)

  (decode-event [_ raw] (->event raw))

  (encode-decision [_ decision] (->plugin-answer decision))

  (render-config [_ rule-set]
    (let [phases (rule-phases* rule-set)
          prov   (str "Generated from " (count rule-set) " rule(s) covering "
                      (str/join ", " phases) ".")]
      {:files [{:path    dispatcher-path
                :content (dispatcher-script prov)
                :mode    "0755"}
               {:path    plugin-path
                :content (plugin-source prov)
                :mode    "0644"}]
       :notes [(str "opencode has no external-command hook surface, so the seam is a plugin. "
                    "The plugin is a shim over the same bb dispatcher every other harness uses — "
                    "one transport, one evaluator, no second encoder.")
               (str "A :warn is delivered at tool.execute.after, one beat after the call it is "
                    "about, because tool.execute.before has no model-visible prose channel. The "
                    "advisory text says so rather than pretending it arrived in time.")
               (str "No permission.ask: opencode 1.18.31 declares it in the plugin types but never "
                    "triggers it, so tool.execute.before is the only deny channel.")
               "The plugin holds no rules. Rule edits land in hive memory and take effect without regenerating it."
               (str "Autoload verified on opencode 1.18.31: `opencode debug config` lists the file "
                    "under plugin_origins with scope global.")]})))

(defn make-projection
  "Construct the `OpencodeProjection`."
  []
  (->OpencodeProjection))

(def ^{:doc "The single `OpencodeProjection` this library publishes to the guard.
   `def`, not `defonce`, so a reload replaces it."}
  instance
  (make-projection))
