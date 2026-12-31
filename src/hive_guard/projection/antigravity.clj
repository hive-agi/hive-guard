;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;;
;; pattern-exempt: the only regex literals here live INSIDE the generated bb script's source text (the conversation-id sanitiser and the advisory separator), so bb compiles them at hook time, not this namespace.

(ns hive-guard.projection.antigravity
  "AntigravityProjection — the `IGuardProjection` for `agy` (Antigravity CLI and
   its plugin hook surface).

   `harness-id` is :antigravity.

   RAW SHAPE. Measured against agy 1.5.25 and the published hook contract
   (https://antigravity.google/docs/hooks.md); payloads are camelCase JSON,
   keywordized before they reach us:

     {:hookEventName \"PreToolUse\"          the moment; maps onto :guard/phase
      :toolCall      {:id string :name string :args map}
      :error         string                    :post-tool only, empty on success
      :conversationId string
      :workspacePaths [string]
      :cwd            string
      :lastUserInput  string
      :invocationNum  integer                 :prompt-submit only
      :terminationReason string               :stop only}

   The snake_case twins are read too, so a payload relayed by a tool that
   re-spells it still decodes.

   TOOL NAMES. Antigravity's own vocabulary (`run_command`, `read_file`,
   `edit_file`, `call_mcp_tool`, …), restated into the Claude dialect rules are
   written in by `hive-guard.projection.antigravity.tools`. That restatement is
   pure and total: an unknown tool keeps its own name and no call is dropped.

   THE ENVELOPE IS NOT CLAUDE'S, and three of its edges were measured:

     * `PreToolUse` DENIES on `{}`. An allow must be written as
       `{\"decision\": \"allow\"}` — the one place in this library where silence
       is wrong, because silence is a refusal there.
     * `\"allow\"` delegates to the user's own approval policy, where
       `\"auto_approve\"` would override it. A warn therefore answers `\"allow\"`
       plus a reason, the same rule the other harnesses follow in their words.
     * `\"force_ask\"` prompts even when \"Always Allow\" is cached, so an :ask
       arriving here (nothing granted it) uses that, never `\"allow\"`.

   A reason on either is ALSO stashed per conversation and drained into the next
   `PreInvocation`: a prompt the operator answers leaves the model no visible
   trace of why the guard stopped it, and `PostToolUse` returns `{}` by
   contract, so a late advisory has no field to ride either.

   `encode-decision` returns Antigravity's stdout JSON, keyed by phase. Only
   `:pre-tool` and `:stop` carry an enforced `decision`.

   NOT MAPPED. `PostInvocation` and anything Antigravity adds later are absent
   from `event->phase`, so `decode-event` answers nil and the call is allowed
   rather than judged on a guessed phase.

   render-config
     A whole plugin directory: `plugin.json` (`agy plugin validate --strict` is
     clean on it), `hooks.json`, and the dispatcher under `hooks/`. Nothing is
     written."
  (:require [cheshire.core :as json]
            [clojure.string :as str]
            [hive-guard.dispatcher :as dispatcher]
            [hive-guard.projection.antigravity.tools :as tools]
            [hive-guard.verdict-text :refer [advisory-text ask-text block-text refusal-text]]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-guard.fail-closed :as fail-closed]))

(def harness
  "The `:guard/harness` this projection stamps, and the id it registers under."
  :antigravity)

(def event->phase
  "Antigravity hook event names, mapped onto guard phases.

   An event absent from this map is one the guard does not judge; `decode-event`
   answers nil for it rather than guessing a phase. `PostInvocation` is absent
   on purpose: it fires after the model already spoke, where the guard has
   nothing to enforce."
  {"PreToolUse"    :pre-tool
   "PostToolUse"   :post-tool
   "SessionStart"  :session-start
   "PreInvocation" :prompt-submit
   "Stop"          :stop})

(def phase->event
  "The inverse of `event->phase`, for naming events in answers and
   registrations. Safe to invert: every phase has exactly one event here."
  (into {} (map (fn [[e p]] [p e])) event->phase))

(def ^:private trigger-keys
  "SessionStart trigger values, as phase triggers."
  {"startup" :startup "resume" :resume "clear" :clear "compact" :compact})

;;; ===========================================================================
;;; Decode — Antigravity payload -> GuardEvent
;;; ===========================================================================

(defn- pick
  "The first non-nil of `ks` in `raw`. The snake_case/camelCase tolerance."
  [raw & ks]
  (some #(get raw %) ks))

(defn- non-blank
  "`x` when it is a non-blank string, else nil."
  [x]
  (when (and (string? x) (not (str/blank? x))) x))

(defn- tool-name-of
  "The tool name `raw` reports, from the nested call or the flat twin."
  [raw]
  (or (get-in raw [:toolCall :name]) (pick raw :tool_name :toolName)))

(defn- tool-input-of
  "The tool arguments `raw` reports, from the nested call or the flat twin."
  [raw]
  (or (get-in raw [:toolCall :args]) (pick raw :tool_input :toolInput)))

(defn- optional-entries
  "The common GuardEvent entries `raw` actually carries."
  [raw]
  (let [sid (non-blank (pick raw :conversationId :session_id :sessionId))
        cwd (or (non-blank (pick raw :cwd :workingDirectory))
                (non-blank (first (:workspacePaths raw))))]
    (cond-> {}
      sid (assoc :session/id sid)
      cwd (assoc :cwd cwd))))

(defn- tool-entries
  "The tool entries for `phase`: the call restated, its id, and at :post-tool
   whatever the tool answered."
  [phase raw]
  (let [[name in] (tools/restate-tool (tool-name-of raw) (tool-input-of raw))
        use-id    (tools/use-id raw)
        result    (or (:result raw)
                      (pick raw :tool_response :toolResponse)
                      (when-let [e (non-blank (:error raw))] {:error e}))]
    (cond-> {:tool/name name}
      (map? in)                                 (assoc :tool/input in)
      use-id                                    (assoc :tool/use-id use-id)
      (and (= :post-tool phase) (some? result)) (assoc :tool/result result))))

(defn- phase-entries
  "The phase-specific GuardEvent entries for `phase` out of `raw`."
  [phase raw]
  (case phase
    (:pre-tool :post-tool) (tool-entries phase raw)
    :session-start  (cond-> {}
                      (trigger-keys (pick raw :source :trigger))
                      (assoc :session/trigger (trigger-keys (pick raw :source :trigger))))
    :prompt-submit  {:prompt (or (pick raw :lastUserInput :prompt) "")}
    :stop           {}))

(defn- judged?
  "False for the two moments where judging again only repeats the same context."
  [phase raw]
  (case phase
    ;; Invocation 0 is the prompt; later invocations re-report the same
    ;; lastUserInput, and injected steps stay in the conversation.
    :prompt-submit (not (when-let [n (pick raw :invocationNum :invocation_num)]
                          (pos? (if (number? n) (long n) (parse-long (str n))))))
    ;; A Stop is only worth judging when the model chose to stop. With
    ;; USER_CANCELED, ERROR or MAX_INVOCATIONS the loop ends whatever the guard
    ;; answers, so fighting it only re-opens a turn that was already over.
    :stop          (not (when-let [t (pick raw :terminationReason :termination_reason)]
                          (not= "NO_TOOL_CALL" t)))
    true))

(defn ->event
  "Assemble the GuardEvent `raw` describes, or nil when it describes none."
  [raw]
  (when (map? raw)
    (when-let [phase (event->phase (pick raw :hookEventName :hook_event_name))]
      (when (and (ge/tool-phase? phase) (str/blank? (tool-name-of raw)))
        (throw (ex-info "guard: an antigravity tool hook carries no tool name"
                        {:error :guard/undecodable-event :raw raw})))
      (when (judged? phase raw)
        (try
          (ge/guard-event (merge {:guard/phase phase :guard/harness harness}
                                 (optional-entries raw)
                                 (phase-entries phase raw)))
          (catch Exception e
            (throw (ex-info "guard: could not decode an antigravity hook payload"
                            {:error :guard/undecodable-event :raw raw} e))))))))

;;; ===========================================================================
;;; Encode — GuardDecision -> Antigravity stdout JSON
;;; ===========================================================================

(defn- system-step
  "One `injectSteps` entry carrying `text` as a system message."
  [text]
  {:systemMessage {:systemMessage text}})

(defn- pre-tool-output
  "`{}` DENIES here; PreToolUse requires a decision field. WARN answers
   \"allow\", never \"auto_approve\": the user's own policy still decides."
  [decision]
  (case (:guard/verdict decision)
    :deny  {:decision "deny" :reason (refusal-text decision)}
    :ask   {:decision "force_ask" :reason (ask-text decision)}
    :warn  {:decision "allow" :reason (advisory-text decision)}
    {:decision "allow"}))

(defn- post-tool-output
  "PostToolUse answers `{}` by contract; a note rides the side channel the
   dispatcher stashes for the next invocation."
  [decision]
  (case (:guard/verdict decision)
    :warn        {:antigravity/advisory (advisory-text decision)}
    (:deny :ask) {:antigravity/advisory (refusal-text decision)}
    {}))

(defn- session-start-output
  "SessionStart carries a note as an injected system step."
  [decision]
  (case (:guard/verdict decision)
    :warn        {:injectSteps [(system-step (advisory-text decision))]}
    (:deny :ask) {:injectSteps [(system-step (refusal-text decision))]}
    {}))

(defn- prompt-submit-output
  "PreInvocation: a warn is a system step; a refusal is an error step that
   ends the invocation."
  [decision]
  (case (:guard/verdict decision)
    :warn        {:injectSteps [(system-step (advisory-text decision))]}
    (:deny :ask) {:injectSteps [{:errorMessage {:userMessage (refusal-text decision)}}]
                  :terminationBehavior "terminate"}
    {}))

(defn- stop-output
  "Stop: a refusal continues the loop; a warn allows the stop with a reason."
  [decision]
  (case (:guard/verdict decision)
    (:deny :ask) {:decision "continue" :reason (block-text decision)}
    :warn        {:decision "allow" :reason (advisory-text decision)}
    {}))

(defn- unmapped-output
  "A phase this projection has no event for: only an advisory has a place."
  [decision]
  (case (:guard/verdict decision)
    :warn {:antigravity/advisory (advisory-text decision)}
    {}))

(def ^:private phase-output
  "Guard phase -> the fn encoding a decision at it."
  {:pre-tool      pre-tool-output
   :post-tool     post-tool-output
   :session-start session-start-output
   :prompt-submit prompt-submit-output
   :stop          stop-output})

(defn ->hook-output
  "Antigravity's answer for `decision`, keyed by the phase it applies to.

   A deny and an ask with no phase still resolve, because :pre-tool is the only
   deniable phase and the only one with a prompt. Pure; never throws."
  [decision]
  (let [phase (or (:guard/phase decision)
                  (when (contains? #{:deny :ask} (:guard/verdict decision)) :pre-tool))]
    ((get phase-output phase unmapped-output) decision)))

;;; ===========================================================================
;;; Render — a plugin directory, as data
;;; ===========================================================================

(def plugin-dir
  "The plugin root. Antigravity stages an installed plugin under the CLI config
   directory, one folder per plugin name."
  "~/.gemini/config/plugins/hive-guard")

(def plugin-manifest-path
  "The manifest `agy` reads. `plugin.json` at the plugin root."
  "~/.gemini/config/plugins/hive-guard/plugin.json")

(def hooks-path
  "The hook registration file Antigravity reads from the plugin root."
  "~/.gemini/config/plugins/hive-guard/hooks.json")

(def dispatcher-path
  "The generated transport, inside the plugin."
  "~/.gemini/config/plugins/hive-guard/hooks/hive-guard.bb")

(def ^:private command-path
  "The command a hook entry runs. A plugin hook runs with the plugin root as its
   cwd, so a relative path is both correct and portable."
  "./hooks/hive-guard.bb")

(def hook-timeout-secs
  "The per-hook timeout written into the registration. Antigravity defaults to
   30 s, which a guard that must answer fast cannot afford."
  10)

(defn rule-events
  "The Antigravity hook events `rule-set` needs registered, sorted and distinct.

   Beyond the phases the rules name, two events earn a registration:

     * `PostToolUse` when an :ask rule covers :pre-tool — the force_ask reason
       is stashed at the pre-tool hook, and the post-tool hook is what marks the
       call finished.
     * `PreInvocation` when a :warn rule covers a tool phase — the advisory is
       raised at the tool, and the next invocation is the only place the model
       reads it.

   Derived, never a list kept here: a rule set with no :warn tool rule
   registers no PreInvocation."
  [rule-set]
  (let [phases (set (mapcat :rule/phases rule-set))]
    (->> (concat (keep phase->event phases)
                 (when (some #(and (= :ask (:rule/verdict %))
                                   (contains? (:rule/phases %) :pre-tool))
                             rule-set)
                   ["PostToolUse"])
                 (when (some (fn [r]
                               (and (= :warn (:rule/verdict r))
                                    (some #(contains? (:rule/phases r) %) [:pre-tool :post-tool])))
                             rule-set)
                   ["PreInvocation"]))
         distinct
         sort
         vec)))

(def ^:private group-events
  "Events whose handlers are wrapped in a matcher object. The rest take a flat
   handler array and ignore a matcher."
  #{"PreToolUse" "PostToolUse"})

(defn hooks-json
  "The `hooks.json` content for `rule-set`, as a JSON string.

   `*` as the matcher because the guard decides which tools it cares about from
   the rule set; narrowing here would put the tool list in a second place. A
   named top-level group, because `hooks.json` maps names to their events."
  ([rule-set] (hooks-json rule-set command-path))
  ([rule-set command-path]
   (json/generate-string
    {"hive-guard"
     (into {}
           (map (fn [event]
                  [event (if (group-events event)
                           [{:matcher "*"
                             :hooks   [{:type "command" :command command-path
                                        :timeout hook-timeout-secs}]}]
                           [{:type "command" :command command-path
                             :timeout hook-timeout-secs}])]))
           (rule-events rule-set))}
    {:pretty true})))

(defn plugin-manifest
  "The `plugin.json` content, as a JSON string. Every key is one the published
   schema recognises; `agy plugin validate --strict` is clean on it."
  []
  (json/generate-string
   {"$schema"     "https://antigravity.google/schemas/v1/plugin.json"
    "name"        "hive-guard"
    "displayName" "Hive Guard"
    "description" (str "Forwards Antigravity hook payloads to the live hive guard seam; "
                       "the rule set is held in hive memory and carried by no file here.")
    "version"     "0.1.0"}
   {:pretty true}))

(def ^:private preamble
  "bb helpers the answer body needs, spliced ABOVE everything that can fail.

   A prompt's reason and a post-tool advisory have nowhere to go on a wire that
   answers `{}` at PostToolUse, so they are stashed per conversation and drained
   into the next PreInvocation.

   Every fn catches Throwable: the preamble runs before `open!` exists, and a
   stash that throws must still leave the guard able to refuse."
  (str "(require '[clojure.java.io :as io])\n"
       "\n"
       "(defn advisory-file\n"
       "  \"The advisory stash for one conversation, or nil without an id.\"\n"
       "  [cid]\n"
       "  (when-not (str/blank? (str cid))\n"
       "    (io/file (io/file (or (System/getenv \"XDG_RUNTIME_DIR\")\n"
       "                           (System/getProperty \"java.io.tmpdir\"))\n"
       "                       \"hive-guard-agy-advisories\")\n"
       "             (str (str/replace (str cid) #\"[^A-Za-z0-9_.-]\" \"_\") \".txt\"))))\n"
       "\n"
       "(def advisory-sep \"\\n\\u0001\\n\")\n"
       "\n"
       "(defn stash-advisory! [cid text]\n"
       "  (try\n"
       "    (when-let [f (advisory-file cid)]\n"
       "      (io/make-parents f)\n"
       "      (spit f (str text advisory-sep) :append true)\n"
       "      true)\n"
       "    (catch Throwable _ false)))\n"
       "\n"
       "(defn drain-advisories [cid]\n"
       "  (try\n"
       "    (let [f (advisory-file cid)]\n"
       "      (if (and f (.exists f))\n"
       "        (let [text (slurp f)]\n"
       "          (.delete f)\n"
       "          (not-empty (filterv (complement str/blank?)\n"
       "                              (str/split text (re-pattern (str/trim advisory-sep))))))\n"
       "        nil))\n"
       "    (catch Throwable _ nil)))\n"
       "\n"))

(declare instance)

(defn- fail-body
  "The fail-closed line, per event: an unreadable payload or a seam that cannot
   answer REFUSES the call. `PreToolUse` (and an unreadable event, which at the
   tool boundary can only be the tool boundary) prints the deny this
   projection's own encoder writes for the fail-closed decision
   (`hive-guard.fail-closed/wire-json-for`), rendered once here. Every other
   event has no call to refuse and takes the empty object, its no-op: a
   fail-closed deny at Stop would answer \"continue\" and keep a loop running
   on a guard that cannot judge it."
  []
  (str "  (let [ev (when (map? @seen-payload) (:hookEventName @seen-payload))]\n"
       "    (println (if (or (nil? ev) (= \"PreToolUse\" ev))\n"
       "               " (pr-str (fail-closed/wire-json-for instance [:decision :reason])) "\n"
       "               \"{}\")))\n"))

;; NOTE: the body strings are STATEMENTS; `dispatcher/bb-script` supplies every
;; closer and open!'s `(System/exit 0)`. Running the generated script is the
;; check that they balance (see the fail-open test).
(def ^:private answer-body
  "The answer emitter: stash what the wire has no field for, drain it where it
   can still be read, and print the event's own shape."
  (str "    (let [ev  (:hookEventName payload)\n"
       "          cid (:conversationId payload)]\n"
       "      ;; A force_ask reason is visible only in the prompt the operator\n"
       "      ;; answers; the model never sees it. Carry it to the next invocation.\n"
       "      (when (and (= \"PreToolUse\" ev) (= \"allow\" (:decision dec))\n"
       "                 (not (str/blank? (:reason dec))))\n"
       "        (stash-advisory! cid (:reason dec)))\n"
       "      (when (and (= \"PostToolUse\" ev)\n"
       "                 (not (str/blank? (:antigravity/advisory dec))))\n"
       "        (stash-advisory! cid (:antigravity/advisory dec)))\n"
       "      (let [steps (when (= \"PreInvocation\" ev)\n"
       "                    (into [] (map (fn [t] {:systemMessage {:systemMessage t}}))\n"
       "                          (drain-advisories cid)))\n"
       "            out   (case ev\n"
       "                    \"PreToolUse\"    (let [o (select-keys dec [:decision :reason\n"
       "                                                               :permissionOverrides :overwrite])]\n"
       "                                      (if (:decision o) o (assoc o :decision \"allow\")))\n"
       "                    \"PostToolUse\"   (select-keys dec [:overwriteResult])\n"
       "                    \"SessionStart\"  (select-keys dec [:injectSteps])\n"
       "                    \"PreInvocation\" (cond-> (select-keys dec [:terminationBehavior])\n"
       "                                       (seq steps) (assoc :injectSteps\n"
       "                                                          (into steps (:injectSteps dec))))\n"
       "                    \"Stop\"          (select-keys dec [:decision :reason])\n"
       "                    {})]\n"
       "        (println (json/generate-string out))))\n"))

(defn dispatcher-script
  "The bb dispatcher for antigravity, as text.

   It carries no rules; the seam encodes through THIS projection. Its own work
   is the two edges the wire cannot express: the per-event answer when the
   guard cannot judge (a PreToolUse refusal, `{}` elsewhere; see `fail-body`),
   and the advisory stash.

   FAIL CLOSED: `:fail-body` carries antigravity's own refusal, produced by its
   own encoder at render time, so a guard that cannot answer denies the tool
   call instead of allowing it unjudged."
  [provenance]
  (dispatcher/bb-script
   {:harness     harness
    :generator   "hive-guard.projection.antigravity/render-config"
    :provenance  provenance
    :preamble    preamble
    :fail-body   (fail-body)
    :answer-body answer-body}))

(defn- note
  "The human-facing install notes for a render over `events`."
  [events]
  [(str "Install as a plugin: copy the three :files to " plugin-dir " and enable it with "
        "`agy plugin enable hive-guard`. `agy plugin validate --strict` is clean on it.")
   (str "Hook events registered: " (str/join ", " events)
        " — derived from the phases and verdicts the rule set carries, not from a list kept here.")
   "The script holds no rules. Rule edits land in hive memory and take effect without regenerating it."
   (str "`{}` is a DENY at PreToolUse on agy 1.5.25, so an allow is written out as "
        "{\"decision\": \"allow\"}. A guard that cannot answer REFUSES there ({\"decision\": \"deny\"}); "
        "every other event takes `{}`.")
   (str "A warn answers \"allow\", which delegates to the user's own policy; \"auto_approve\" would "
        "override it. Its reason is stashed per conversation and delivered at the next PreInvocation, "
        "because PostToolUse has no field to carry it.")
   (str "An :ask answers \"force_ask\", which prompts even when \"Always Allow\" is cached, and carries "
        "the reason into the next invocation for the same reason.")
   (str "Stop is judged only on terminationReason NO_TOOL_CALL: with USER_CANCELED, ERROR or "
        "MAX_INVOCATIONS the loop ends whatever the guard says.")])

(defrecord AntigravityProjection []
  gp/IGuardProjection

  (harness-id [_] harness)

  (decode-event [_ raw] (->event raw))

  (encode-decision [_ decision] (->hook-output decision))

  (render-config [_ rule-set]
    (let [events (rule-events rule-set)
          prov   (str "Generated from " (count rule-set) " rule(s) covering "
                      (str/join ", " events) ".")]
      {:files [{:path    plugin-manifest-path
                :content (plugin-manifest)
                :mode    "0644"}
               {:path    hooks-path
                :content (hooks-json rule-set command-path)
                :mode    "0644"}
               {:path    (str plugin-dir "/hooks/hive-guard.bb")
                :content (dispatcher-script prov)
                :mode    "0755"}]
       :config-block (hooks-json rule-set dispatcher-path)
       :notes (note events)})))

(defn make-projection
  "Construct the `AntigravityProjection`."
  []
  (->AntigravityProjection))

(def ^{:doc "The single `AntigravityProjection` this library publishes to the guard.
   `def`, not `defonce`, so a reload replaces it."}
  instance
  (make-projection))
