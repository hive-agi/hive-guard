;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.runtime
  "The guard's run-time state, with no host: mode, the unjudged-allow counter
   and its bounded diagnostic ring, the shadow counter and the durable ledger.

   Moved from hive-knowledge.guard.addon (plan step-5). A host (the hive.guard
   addon, or the standalone runner) holds ONE runtime value and calls through
   it; it no longer owns the logic.

   A runtime is a VALUE holding atoms, not a namespace of globals, so two can
   coexist (a test beside a live host) and nothing here needs a fixture to be
   isolated.

     make-runtime   config -> runtime. Opens the ledger at the boundary.
     mode / set-mode!
     gap!           count one unjudged allow, keep a bounded record, answer it.
     evaluate       judge a decoded event against a guard; total.
     judge          evaluate, then apply the mode and record.
     status         the counters, as data.
     close!         drain the ledger.

   TOTAL. Neither `evaluate` nor `judge` throws: a harness must not break
   because enforcement is absent or broken. Every allow that nobody judged is
   stamped `:guard/enforcing? false` and counted under `:gaps`."
  (:require [hive-guard.core.ledger :as ledger]
            [hive-guard.core.mode :as mode]
            [hive-spi.guard.ports :as gp]
            [taoensso.timbre :as log]
            [hive-guard.core.advisory :as advisory]
            [hive-guard.fail-closed :as fail-closed]
            [hive-guard.diff-preview :as diff-preview]))

(def default-ledger-path
  "Where a standalone runtime writes when the config names no path. A host
   passes its own (hive keeps ~/.config/hive-mcp/guard-ledger.ednl)."
  (str (System/getProperty "user.home") "/.config/hive-guard/guard-ledger.ednl"))

(defn- system-clock [] (System/currentTimeMillis))

;;; ---------------------------------------------------------------------------
;;; Gap diagnostics (hive-knowledge staging 2b651a7, bounded by 3a81f66)

(def gap-record-limit
  "How many gap records the in-memory ring keeps."
  128)

(def gap-field-limit
  "Longest string a gap record keeps per field."
  1024)

(defn bounded-gap-field
  "Retain at most `gap-field-limit` characters of a diagnostic field."
  [value]
  (if (string? value)
    (subs value 0 (min gap-field-limit (count value)))
    value))

(defn append-gap-record
  "Keep only the latest diagnostic records, oldest first. Pure. Each retained
   string field is capped so one exception cannot fill heap."
  [records record]
  (->> (conj (vec records) (update-vals record bounded-gap-field))
       (take-last gap-record-limit)
       vec))

;;; ---------------------------------------------------------------------------

(defn- ledger-path-of
  "The path of a file ledger, as a string; nil for any other ledger."
  [l]
  (when (instance? hive_guard.core.ledger.FileLedger l)
    (some-> (:file l) str)))

(defn make-runtime
  "A runtime for `config`, legacy- or plain-shaped (see hive-guard.core.mode).

   opts:
     :default-ledger-path  used when the config enables a ledger but names no
                           path; defaults to `default-ledger-path`.
     :ledger               an `IGuardLedger` to use INSTEAD of opening one: the
                           injection seam for a host-backed ledger or a test's
                           recording stub.
     :advisory-store       an `IAdvisoryStore` (hive-guard.core.advisory) that
                           decides whether a repeated advisory is delivered;
                           defaults to a bounded in-memory store.
     :clock                (fn [] epoch-ms) for `:counting-since`, gap
                           records and advisory delivery times.

   Throws only for an unknown mode (fail loud, never permissive)."
  ([config] (make-runtime config {}))
  ([config {:keys [default-ledger-path ledger advisory-store clock]
            :or   {default-ledger-path hive-guard.core.runtime/default-ledger-path
                   clock system-clock}}]
   (let [{m :mode spec :ledger} (mode/normalize-config config)
         l (or ledger (ledger/open-ledger spec default-ledger-path))]
     {:mode*        (atom m)
      :gaps*        (atom {})
      :gap-records* (atom [])
      :shadowed*    (atom {})
      :advisories   (or advisory-store (advisory/make-store))
      :suppressed*  (atom {})
      :ledger*      (atom l)
      :ledger-path* (atom (ledger-path-of l))
      :clock        clock
      :since        (long (clock))})))

(defn mode
  "The runtime's enforcement mode, or nil for a nil runtime."
  [rt]
  (some-> rt :mode* deref))

(defn set-mode!
  "Set the enforcement mode. Returns it. Throws on an unknown mode."
  [rt m]
  (reset! (:mode* rt) (mode/validate-mode m)))

(defn- ex-data-safe [^Throwable e]
  "`ex-data` of `e`, or nil. Never throws, even when reading it does."
  (try (ex-data e) (catch Throwable _ nil)))

(defn- ex-message-safe [^Throwable e]
  "`ex-message` of `e`, or nil. Never throws."
  (try (ex-message e) (catch Throwable _ nil)))

(defn- clock-ms [rt]
  "The runtime's clock, or 0 when reading it throws."
  (try ((or (:clock rt) system-clock)) (catch Throwable _ 0)))

(defn- count-failure!
  "Count ONE failure of the guard's own machinery under `reason` and keep its
   bounded record, then answer nil. TOTAL: every step is wrapped, the logger
   included \u2014 an OutOfMemoryError raised while logging must not turn the
   error path itself into a second throw."
  [rt reason ^Throwable e event]
  (when rt
    (let [exd (ex-data-safe e)
          rec {:kind reason
               :rule-id (when exd (first (keep #(get exd %) [:rule/id :rule-id :guard/rule-id])))
               :ex-message (ex-message-safe e)
               :tool (try (:tool/name event) (catch Throwable _ nil))
               :at (clock-ms rt)}]
      (try
        (swap! (:gaps* rt) update reason (fnil inc 0))
        (swap! (:gap-records* rt) append-gap-record rec)
        (catch Throwable _ nil))
      (try
        (log/error e "guard: the guard failed while judging; the event was NOT judged"
                   {:phase (try (:guard/phase event) (catch Throwable _ nil))
                    :tool (:tool rec)})
        (catch Throwable _ nil))))
  nil)

(defn gap!
  "Count one event allowed WITHOUT being judged, under `reason`, keep a
   bounded record of it (rule id and tool when known), and answer with the
   allow that says so. Diagnostics are best-effort: a failing clock or ring
   never costs the answer. A nil runtime still answers; it just has nowhere
   to count.

   For a state the OPERATOR chose \u2014 no guard mounted, a payload the projection
   cannot decode. A guard that THREW is `hive-guard.fail-closed/decision`
   instead, counted by `count-failure!`."
  ([rt reason detail] (gap! rt reason detail nil nil))
  ([rt reason detail rule-id tool]
   (when rt
     (try
       (swap! (:gaps* rt) update reason (fnil inc 0))
       (swap! (:gap-records* rt) append-gap-record
              {:kind reason :rule-id rule-id :ex-message detail :tool tool
               :at ((or (:clock rt) system-clock))})
       (catch Throwable _ nil)))
   (cond-> {:guard/verdict :allow :guard/enforcing? false :guard/gap reason}
     detail (assoc :guard/gap-detail (bounded-gap-field detail)))))

(defn evaluate
  "Judge a decoded GuardEvent against `guard`. ALWAYS a GuardDecision.

   A guard that THROWS does not fold to an allow: a Throwable while judging \u2014
   an Error included, which used to escape the `catch Exception` here and be
   rethrown by the seam all the way to the harness as no decision at all \u2014
   counts the event under `:gaps` (with the failing rule's id when the engine
   attached one) and answers the fail-closed refusal
   (`hive-guard.fail-closed/decision`). No guard is still the counted
   `:no-guard` gap: an unmounted guard is a state the operator chose, where a
   guard that fell over is not."
  [rt guard event]
  (if guard
    (try
      (assoc (gp/evaluate guard event) :guard/enforcing? true)
      (catch Throwable e
        (count-failure! rt :evaluation-failed e event)
        fail-closed/decision))
    (gap! rt :no-guard nil)))

(defn- apply-mode-once!
  "The mode step, the shadow counter and the ledger write for `decision`, then
   the decision. Wrapped by `apply-mode!`, which answers the fail-closed
   refusal when anything here throws."
  [rt decision event]
  (let [{:keys [decision ledger-entry shadowed]}
        (mode/apply-mode (mode rt) ledger/ledger-entry decision event)]
    (when shadowed
      (swap! (:shadowed* rt) update shadowed (fnil inc 0))
      (try
        (log/warn "guard [shadow]: WOULD have refused or asked about this call"
                  {:rule shadowed :reason (:guard/reason decision)})
        (catch Throwable _ nil)))
    (when ledger-entry
      (try (ledger/record! @(:ledger* rt) ledger-entry)
           (catch Throwable e
             (try (log/warn e "guard: ledger record failed") (catch Throwable _ nil)))))
    decision))

(defn- advise-once!
  "`decision` after the advisory store's dedupe, counting a suppression. A
   throwing store leaves the decision as it was."
  [rt decision event]
  (let [now (try ((or (:clock rt) system-clock)) (catch Throwable _ (system-clock)))
        d   (advisory/dedupe (:advisories rt) decision event now)]
    (when (and (:guard/advisory-suppressed? d) (:suppressed* rt))
      (swap! (:suppressed* rt) update (:guard/rule-id d) (fnil inc 0)))
    d))

(defn apply-mode!
  "Apply the runtime's mode to an already-made `decision`, recording a
   refusal or an ask in the shadow counter and the ledger, then deliver an
   advisory once per context and rule (`hive-guard.core.advisory/dedupe`):
   a repeat becomes an allow carrying `:guard/advisory-suppressed? true`,
   counted under `status`' `:advisories-suppressed`. Refusals and asks are
   never suppressed. Returns the decision the caller should act on.

   THIS IS THE LIVE SEAM'S PATH: `hive-knowledge.guard.addon/decide` calls
   `evaluate` then `apply-mode!`, then `ask/resolve-ask` and the projection's
   `encode-decision`. The diff preview of an edit the operator will read about
   is attached HERE (`hive-guard.diff-preview/attach`), under
   `:guard/diff-preview`, and never changes the verdict: an `:ask` or `:deny`
   on an edit carries the unified diff of the change the call would make.
   `attach` is total \u2014 a Throwable leaves the decision with no preview.

   TOTAL on a Throwable: the mode step, the ledger write, the shadow counter
   and the advisory store are each guarded, and a Throwable from any of them
   answers the fail-closed refusal (`hive-guard.fail-closed/decision`) rather
   than the decision `decision` was when the guard fell over. Nothing here may
   let a broken auxiliary store \u2014 a full disk, a dead advisory store \u2014 turn a
   refusal into an allow, or the other way round. The fail-closed refusal
   carries no diff preview: nothing more runs on its path."
  [rt decision event]
  (let [moded   (try
                  (apply-mode-once! rt decision event)
                  (catch Throwable e
                    (count-failure! rt :apply-mode-failed e event)
                    fail-closed/decision))
        advised (try (advise-once! rt moded event)
                     (catch Throwable e
                       (count-failure! rt :advisory-failed e event)
                       moded))]
    (if (fail-closed/fail-closed-decision? advised)
      advised
      (diff-preview/attach advised event))))

(defn judge
  "`evaluate`, then `apply-mode!`. The whole core path for one decoded event.

   The diff preview rides on the decision `apply-mode!` answers (see there):
   an `:ask` or `:deny` on an edit carries `:guard/diff-preview`, and the
   verdict is never changed."
  [rt guard event]
  (apply-mode! rt (evaluate rt guard event) event))

(defn status
  "{:mode kw :gaps {reason n} :gap-records [..] :shadowed {rule-id n}
    :advisories-suppressed {rule-id n} :advisory-keys n|nil
    :counting-since ms :ledger tallies|nil :ledger-path string|nil}.
   `:gaps`/`:gap-records`/`:shadowed` count THIS runtime since
   `:counting-since`; `:ledger` is durable and carries its own `:since`.
   `:ledger-path` is the file being appended to, nil once closed."
  [rt]
  {:mode           (mode rt)
   :gaps           (some-> rt :gaps* deref)
   :gap-records    (some-> rt :gap-records* deref)
   :shadowed       (some-> rt :shadowed* deref)
   :advisories-suppressed (some-> rt :suppressed* deref)
   :advisory-keys  (advisory/size (:advisories rt))
   :counting-since (:since rt)
   :ledger-path    (some-> rt :ledger-path* deref)
   :ledger         (try (some-> rt :ledger* deref ledger/tallies)
                        (catch Exception _ nil))})

(defn close!
  "Drain the ledger and leave a noop in its place, so a late `judge` racing a
   shutdown records nothing instead of throwing. Returns nil."
  [rt]
  (when rt
    (try (ledger/close! @(:ledger* rt)) (catch Exception _ nil))
    (reset! (:ledger* rt) (ledger/noop-ledger))
    (some-> (:ledger-path* rt) (reset! nil)))
  nil)
