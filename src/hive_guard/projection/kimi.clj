;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.projection.kimi
  "KimiProjection — the `IGuardProjection` for kimi-code's hook system.

   `harness-id` is :kimi.

   RAW SHAPE. A parsed kimi hook payload, keywordized. Measured against
   kimi-code 2.0.2, whose payload is Claude Code's shape:

     {:hook_event_name \"PreToolUse\"
      :tool_name       string
      :tool_input      map     — `tool_input.command` for a shell call
      :prompt          string
      :session_id      string
      :cwd             string}

   THE VERDICT IS AN EXIT CODE, NOT JSON. This is the one structural difference
   from every other harness here, and it is why `encode-decision` does not
   return a wire map shaped like anyone else's:

     deny  -> exit 2, reason on stderr. kimi feeds that stderr back to the model
              as the correction.
     warn  -> exit 0, advisory on stderr. kimi has no `additionalContext`
              channel, so the advisory degrades to the only channel it has. It
              never degrades to silence: the port forbids a :warn that encodes
              to nothing, because a lost advisory that LOOKS like an allow is
              indistinguishable from the guard not running.
     allow -> exit 0, nothing written.

   `encode-decision` therefore returns `{:kimi/exit int :kimi/message string}`,
   and the generated dispatcher performs it. The decision to block and the act
   of blocking stay in different places, so the projection is still pure and
   still testable without running a shell.

   render-config
     The dispatcher script, plus the `[[hooks]]` TOML block as DATA. The block
     is not written: `~/.kimi-code/config.toml` also holds the user's models and
     provider settings, and a generated file that clobbers those is a worse
     failure than no guard at all."
  (:require [clojure.string :as str]
            [hive-guard.dispatcher :as dispatcher]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-guard.dialect :as dialect]
            [hive-guard.verdict-text :refer [refusal-text advisory-text]]
            [hive-guard.fail-closed :as fail-closed]))

(def harness
  "The `:guard/harness` this projection stamps, and the id it registers under."
  :kimi)

(def event->phase
  "kimi hook event names, mapped onto guard phases.

   An event absent from this map is one the guard does not judge; `decode-event`
   answers nil for it rather than guessing a phase."
  {"PreToolUse"       :pre-tool
   "PostToolUse"      :post-tool
   "SessionStart"     :session-start
   "UserPromptSubmit" :prompt-submit
   "Stop"             :stop})

(def phase->event
  "The inverse of `event->phase`, for rendering the hook registrations."
  (into {} (map (fn [[e p]] [p e])) event->phase))

(def ^:private trigger-keys
  "SessionStart `source` values, as phase triggers."
  {"startup" :startup "resume" :resume "clear" :clear "compact" :compact})

;;; ===========================================================================
;;; Decode — kimi payload -> GuardEvent
;;; ===========================================================================

(defn- optional-entries
  "The common GuardEvent entries `raw` actually carries."
  [{:keys [session_id cwd]}]
  (cond-> {}
    (not (str/blank? session_id)) (assoc :session/id session_id)
    (not (str/blank? cwd))        (assoc :cwd cwd)))

(defn- phase-entries
  "The phase-specific GuardEvent entries for `phase` out of `raw`. File-tool
   input gains `:file_path` beside kimi's `:path`."
  [phase {:keys [tool_name tool_input tool_response prompt source]}]
  (let [tool-in (dialect/path-keyed-input tool_name tool_input)]
    (case phase
      :pre-tool      (cond-> {:tool/name tool_name}
                       (map? tool-in) (assoc :tool/input tool-in))
      :post-tool     (cond-> {:tool/name tool_name}
                       (map? tool-in)        (assoc :tool/input tool-in)
                       (some? tool_response) (assoc :tool/result tool_response))
      :session-start (cond-> {}
                       (trigger-keys source) (assoc :session/trigger (trigger-keys source)))
      :prompt-submit {:prompt (or prompt "")}
      :stop          {})))

(defn ->event
  "Assemble the GuardEvent `raw` describes, or nil when it describes none."
  [raw]
  (when (map? raw)
    (when-let [phase (event->phase (:hook_event_name raw))]
      (when (and (ge/tool-phase? phase) (str/blank? (:tool_name raw)))
        (throw (ex-info "guard: a kimi tool hook carries no tool_name"
                        {:error :guard/undecodable-event :raw raw})))
      (try
        (ge/guard-event (merge {:guard/phase phase :guard/harness harness}
                               (optional-entries raw)
                               (phase-entries phase raw)))
        (catch Exception e
          (throw (ex-info "guard: could not decode a kimi hook payload"
                          {:error :guard/undecodable-event :raw raw} e)))))))

;;; ===========================================================================
;;; Encode — GuardDecision -> exit code + stderr
;;; ===========================================================================

(def block-exit
  "kimi reads this exit code as 'refuse the call, and hand stderr to the model
   as the correction'."
  2)

(defn ->exit
  "kimi's answer for `decision`, as `{:kimi/exit int :kimi/message string}`.

   A `:deny` at a phase kimi cannot refuse — anything but `:pre-tool` — degrades
   to the advisory exit rather than exiting 2 at a moment where 2 means nothing.
   The reason is still written, so the refusal is visible even where it cannot
   be enforced. kimi has no ask prompt, so an `:ask` nothing granted refuses
   the same way.

   Pure; never throws."
  [decision]
  (case (:guard/verdict decision)
    (:deny :ask) (if (or (nil? (:guard/phase decision))
                   (= :pre-tool (:guard/phase decision)))
             {:kimi/exit block-exit :kimi/message (refusal-text decision)}
             {:kimi/exit 0 :kimi/message (refusal-text decision)})
    :warn  {:kimi/exit 0 :kimi/message (advisory-text decision)}
    {:kimi/exit 0 :kimi/message ""}))

;;; ===========================================================================
;;; Render — the dispatcher and the [[hooks]] block
;;; ===========================================================================

(def ^:private dispatcher-path
  "Where the generated hook lives."
  "~/.kimi-code/hooks/hive-guard.bb")

(def ^:private matcher
  "kimi's matcher is a REGEX — the shipped example is the alternation
   `Bash|Shell`. So `.*` is how 'every tool' is spelled, and `*` would be an
   invalid pattern that matches nothing. The failure direction matters: a
   matcher that silently matches nothing is a guard that silently does not run."
  ".*")

(defn- rule-events
  "The kimi hook events `rule-set` actually carries rules for, in a stable
   order."
  [rule-set]
  (->> rule-set
       (mapcat :rule/phases)
       set
       (keep phase->event)
       sort
       vec))

(declare instance)

(defn dispatcher-script
  "The bb dispatcher for kimi, as text.

   Its tail differs from every other harness's: it PERFORMS the verdict rather
   than printing it, because kimi's channel is an exit code.

   FAIL CLOSED: `:fail-body` writes kimi's own refusal to stderr and
   `:fail-exit` is `block-exit` (2), so a guard that cannot answer BLOCKS the
   call instead of exiting 0, which kimi reads as allow."
  [provenance]
  (dispatcher/bb-script
   {:harness     harness
    :generator   "hive-guard.projection.kimi/render-config"
    :provenance  provenance
    :fail-exit   block-exit
    :fail-body   (str "  (binding [*out* *err*] (println "
                      (pr-str (:kimi/message (fail-closed/answer-for instance [:kimi/exit :kimi/message])))
                      "))\n")
    :answer-body (str "    (let [msg (:kimi/message dec)]\n"
                      "      (when-not (str/blank? msg)\n"
                      "        (binding [*out* *err*] (println msg)))\n"
                      "      (System/exit (or (:kimi/exit dec) 0)))\n")}))

(defn hooks-block
  "The `[[hooks]]` TOML text to merge into `~/.kimi-code/config.toml`."
  [rule-set]
  (str/join "\n"
            (for [event (rule-events rule-set)]
              (str "[[hooks]]\n"
                   "event = \"" event "\"\n"
                   "matcher = \"" matcher "\"\n"
                   "command = \"" dispatcher-path "\"\n"
                   "timeout = 10\n"))))

(defrecord KimiProjection []
  gp/IGuardProjection

  (harness-id [_] harness)

  (decode-event [_ raw] (->event raw))

  (encode-decision [_ decision] (->exit decision))

  (render-config [_ rule-set]
    (let [events (rule-events rule-set)
          prov   (str "Generated from " (count rule-set) " rule(s) covering "
                      (str/join ", " events) ".")]
      {:files [{:path    dispatcher-path
                :content (dispatcher-script prov)
                :mode    "0755"}]
       :config-block (hooks-block rule-set)
       :notes [(str "Merge :config-block into ~/.kimi-code/config.toml. It is returned as data "
                    "rather than written because that file also holds the user's models and "
                    "provider settings — a generated file that clobbers those is a worse failure "
                    "than no guard.")
               (str "Hook events registered: " (str/join ", " events)
                    " — derived from the phases the rule set carries, not from a list kept here.")
               "The script holds no rules. Rule edits land in hive memory and take effect without regenerating it."
               (str "Retires the hand-rolled ~/.kimi-code/hooks/carto-guard.sh, which reimplemented "
                    "two carto-first rules in grep. Those rules live in hive memory and are enforced "
                    "by the same engine every other harness uses.")
               (str "Only :pre-tool can be refused: exit " block-exit " means 'block' at PreToolUse. "
                    "A deny at any other phase still writes its reason, so it is visible where it "
                    "cannot be enforced.")]})))

(defn make-projection
  "Construct the `KimiProjection`."
  []
  (->KimiProjection))

(def ^{:doc "The single `KimiProjection` this library publishes to the guard.
   `def`, not `defonce`, so a reload replaces it."}
  instance
  (make-projection))
