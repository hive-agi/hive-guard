;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.engine
  "DefaultGuard — the `IGuard` concretion.

   Evaluation is a filter, a match and a fold:

     candidates  rules enabled at this event's phase and harness
     matched     candidates whose :rule/match holds (hive-guard.core.match)
     decision    their verdicts folded with decision/strongest

   The fold is a join, so evaluation ORDER cannot change the outcome and a rule
   set needs no priority field. An event matching nothing folds to `:allow`.

   `refresh!` is where a misconfiguration surfaces: a rule naming an
   unregistered `:match/pred` is DROPPED and counted rather than admitted, and
   a source that throws leaves the previous rule set standing — an unreadable
   source is not an empty one, and must not silently disarm every rule it
   holds."
  (:require [hive-spi.guard.decision :as gd]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]
            [hive-guard.core.match :as gm]
            [taoensso.timbre :as log]
            [clojure.string :as str]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.rule-index :as rule-index]))

(defn rule->decision
  "Project a matched `rule` into the decision it asserts, carrying its id and
   citations so the verdict can be traced back to the axiom it came from.

   A rule may name `:rule/detail`, an event key. When `event` carries a
   non-blank string there, it is appended to the reason: the rule states the
   policy once, the event supplies the specifics (which branch, which repo) an
   enricher found, so the verdict says exactly what to fix. An enricher may
   alternatively supply `:guard/details` keyed by rule id, allowing existing
   memory-backed rules to report specifics without replacing their rule block.

   A rule whose predicate is `:pred/shell-reads-path` that refuses an rsync
   command also carries `gm/read-hint`: the one key-transport shape the read
   reading accepts, and the rule's `:match/ssh-pull-hosts` it depends on."
  ([rule] (rule->decision rule nil))
  ([rule event]
   (let [detail (or (when-let [k (:rule/detail rule)] (get event k))
                    (get (:guard/details event) (:rule/id rule)))
         hint   (when (and (= :pred/shell-reads-path (get-in rule [:rule/match :match/pred]))
                           (not= :allow (:rule/verdict rule)))
                  (gm/read-hint (gm/command-of event)
                                (get-in rule [:rule/match :match/ssh-pull-hosts])))
         reason (cond-> (:rule/reason rule)
                  (and (string? detail) (not (str/blank? detail)))
                  (str "\n\n" detail)
                  hint
                  (str "\n\n" hint))]
     {:guard/verdict   (:rule/verdict rule)
      :guard/reason    reason
      :guard/rule-id   (:rule/id rule)
      :guard/citations (vec (:rule/citations rule))})))

(def fault-preamble
  "First line of a decision a rule reached only because a stage of it THREW."
  "GUARD ERROR: the guard itself failed while judging this call; this is not a judgment of the call.")

(def fault-rule-reason-note
  "Placed before the rule's own reason on a faulted decision: that reason was
   never established, the rule only matched because it could not judge."
  "The rule's own reason follows. It was NOT established for this call (the rule matched only because it failed closed); report the fault as guard friction:")

(defn- with-faults
  "`decision` for a rule that matched because a stage of it THREW: the reason
   leads with `fault-preamble` and which rule could not judge and what it
   threw, then marks the rule's own reason as not established (a predicate
   that throws must not read as, say, \"low RAM\"). The faults ride along
   under `:guard/faults` as the decision's trace (no payloads)."
  [decision faults]
  (if (seq faults)
    (-> decision
        (update :guard/reason
                (fn [r] (str fault-preamble "\n"
                             (str/join "\n" (map gm/fault-reason faults))
                             (when-not (str/blank? r)
                               (str "\n\n" fault-rule-reason-note "\n\n" r)))))
        (assoc :guard/faults (vec faults)))
    decision))

(defn evaluate-all
  "Fold EVERY rule of `rules`, in order, against `event`: the unindexed
   evaluation. `decide` is this over the rules the tool index selects, and
   must answer the same; this is the reference it is tested against.

   The whole fold runs inside one `gm/with-parse-cache`, so every rule (and
   every predicate that reads through `gm/memo-parse`) shares one parse of the
   event's command; the cache is dropped when the decision is made.

   A rule whose predicate throws FAILS CLOSED (see `gm/matches?`): it matches,
   and its decision names the rule and the exception and carries the fault
   under `:guard/faults`. A fault in a rule that did not decide the fold is
   still reported, on the folded decision's `:guard/faults`."
  [rules event]
  (gm/with-parse-cache
    (binding [gm/*faults* (java.util.ArrayList.)]
      (let [^java.util.List sink gm/*faults*
            decisions
            (into []
                  (comp
                   (filter #(gr/candidate? % event))
                   (keep (fn [rule]
                           (let [before (.size sink)
                                 hit?   (try
                                          (gm/matches? rule event)
                                          (catch Exception e
                                            (throw (ex-info (or (ex-message e) "guard rule evaluation failed")
                                                            (assoc (ex-data e) :rule/id (:rule/id rule)) e))))
                                 faults (vec (.subList sink before (.size sink)))]
                             (when hit?
                               (with-faults (rule->decision rule event) faults))))))
                  rules)
            folded (gd/strongest decisions)
            all    (vec sink)]
        (cond-> folded
          (and (seq all) (not (:guard/faults folded))) (assoc :guard/faults all))))))

(defn decide
  "Pure evaluation: fold `rules` against `event` into one GuardDecision.

   Exposed apart from the record so the decision is testable without
   constructing a guard, and reusable by a projection that already holds a
   rule set.

   Two pre-filters (`hive-guard.core.rule-index`), both preserving rule order:
   only the rules whose `:match/tool` can hold for the event's tool, and of
   those only the rules whose head requirement (`gm/head-requirement`) names a
   segment head the command runs, plus every head-agnostic rule. A skipped
   rule is one `gm/matches?` would answer false for without a fault, so the
   decision and its faults are `evaluate-all`'s over the full rule set.
   The heads are read inside the same parse cache the fold then uses."
  [rules event]
  (gm/with-parse-cache
    (let [idx (rule-index/index-of rules)]
      (evaluate-all (rule-index/select-by-heads idx (rule-index/select idx event) event)
                    event))))

(defn- drop-reason
  "Why `rule` cannot be admitted, or nil when it can.

   A rule whose examples fail ONLY because a stage of it throws (a fault,
   failing the rule closed) is ADMITTED and logged, never dropped: dropping it
   would disarm a :deny rule by the very misconfiguration it now refuses on."
  [rule]
  (let [failures (when (gm/evaluable? rule) (gx/check-examples rule))]
    (cond
      (not (gm/evaluable? rule))
      {:rule/id (:rule/id rule) :reason :unregistered-pred :pred (get-in rule [:rule/match :match/pred])}

      (and (seq failures) (every? :fault? failures))
      (do (log/warn "guard: rule throws on its own examples; admitted, failing closed"
                    {:rule/id (:rule/id rule) :detail (:detail (first failures))})
          nil)

      (seq failures)
      {:rule/id (:rule/id rule) :reason :failing-examples
       :failures (mapv #(dissoc % :rule/id) failures)})))

(defn- load-source
  "Load one source, partitioning its rules into admitted and dropped.
   A rule is dropped when it names an unregistered `:match/pred` or fails its
   own `:rule/examples`. Every answer carries `:elapsed-ms`, the wall time of
   the read. A throwing source answers `{:failed? true :source-id :elapsed-ms
   :reason}`, which the caller reads as 'keep what we have': a slow store that
   gives up is then a NAMED failure with its time, not an empty load."
  [source]
  (let [t0  (System/nanoTime)
        ms  #(quot (- (System/nanoTime) t0) 1000000)
        sid #(try (gp/source-id source) (catch Exception _ :unknown))]
    (try
      (let [loaded (gp/load-rules source)
            {admit true drop* false} (group-by #(nil? (drop-reason %)) loaded)]
        {:source-id  (gp/source-id source)
         :admitted   (vec admit)
         :dropped    (vec drop*)
         :elapsed-ms (ms)})
      (catch Exception e
        (let [failure {:failed?    true
                       :source-id  (sid)
                       :elapsed-ms (ms)
                       :reason     (or (:error (ex-data e)) (ex-message e)
                                       (.getName (class e)))}]
          (log/warn e "guard: rule source failed to load; keeping previous rule set"
                    (dissoc failure :failed?))
          failure)))))

(defn refusal-reason
  "Why a refresh must NOT replace the current rule set, or nil when it may.
   Pure.

     current   the rule count the guard holds now
     failed    source-ids whose load threw
     admitted  the rule count the new load would install

   A source that threw is unreadable, not empty: installing the others alone
   would silently drop every rule it holds. An empty load over a non-empty set
   is a read that saw nothing (a store timeout answering empty, a query that
   matched no entry), never evidence that every rule was retracted. A guard
   that holds nothing has nothing to protect, so either load is admitted."
  [{:keys [current failed admitted]}]
  (when (pos? (long current))
    (cond
      (seq failed)            :source-failed
      (zero? (long admitted)) :empty-load)))

(defrecord DefaultGuard [sources rules-atom]
  gp/IGuard

  (evaluate [_ event]
    (ge/guard-event event)
    (decide @rules-atom event))

  (rules [_] @rules-atom)

  (refresh! [_]
    (let [attempts (mapv load-source sources)
          results  (vec (remove :failed? attempts))
          failures (mapv #(dissoc % :failed?) (filter :failed? attempts))
          failed   (mapv :source-id failures)
          elapsed  (into {} (map (juxt :source-id :elapsed-ms)) attempts)
          admitted (vec (mapcat :admitted results))
          dropped  (vec (mapcat :dropped results))
          current  (count @rules-atom)]
      (when (seq dropped)
        (log/warn "guard: dropped rules that cannot be admitted"
                  {:dropped    (mapv drop-reason dropped)
                   :registered (gm/registered-preds)}))
      (if-let [reason (or (refusal-reason {:current  current
                                           :failed   failed
                                           :admitted (count admitted)})
                          ;; Every source threw: nothing was read at all, so
                          ;; even an empty guard keeps what it has.
                          (when (and (seq sources) (empty? results)) :source-failed))]
        (let [report {:loaded          current
                      :sources         (mapv :source-id results)
                      :failed-sources  failed
                      :source-failures failures
                      :elapsed-ms      elapsed
                      :dropped         (count dropped)
                      :kept-previous?  true
                      :refused?        true
                      :refused-reason  reason
                      :previous        current
                      :candidate       (count admitted)}]
          (log/warn "guard: refresh refused; keeping the current rule set" report)
          report)
        (do
          (reset! rules-atom admitted)
          {:loaded         (count admitted)
           :sources        (mapv :source-id results)
           :failed-sources failed
           :elapsed-ms     elapsed
           :dropped        (count dropped)
           :unexampled     (count (remove gx/examples-of admitted))})))))

(defn make-guard
  "Construct a `DefaultGuard` over `sources` and load them once.

   Returns the guard. A source that fails at construction leaves the guard with
   an empty rule set and logs — construction does not throw, because a guard
   that refuses to exist enforces nothing at all."
  [sources]
  (let [g (->DefaultGuard (vec sources) (atom []))]
    (gp/refresh! g)
    g))

(defn- stale-default-guard?
  "True when `g` is a `DefaultGuard` record that is not an instance of the
   CURRENT class: one built before this namespace was reloaded, or one built
   by the namespace the engine used to live in (hive-knowledge.guard.engine).
   Judged by record NAME and FIELDS, not the fully qualified class name: a
   moved engine leaves a class of the same shape in another package."
  [g]
  (let [c (class g)]
    (and (record? g)
         (not (instance? DefaultGuard g))
         (= (.getSimpleName DefaultGuard) (.getSimpleName c))
         (= (DefaultGuard/getBasis)
            (try (clojure.lang.Reflector/invokeStaticMethod c "getBasis" (object-array 0))
                 (catch Exception _ ::no-basis))))))

(defn reseat
  "Return `g` re-seated on the CURRENT `DefaultGuard` class.

   A `DefaultGuard` built before this namespace was reloaded, or built by the
   engine's previous namespace, is an instance of another class, so protocol
   calls on it run that class's compiled methods, which reach the OLD matcher
   and the OLD predicate table. Such an instance comes back as a fresh
   `DefaultGuard` over the same `:sources` and the same `:rules-atom`. Any
   other value (nil, a current instance, a stub guard) is returned unchanged.

   The rules in `:rules-atom` were admitted by the old engine; the next
   `refresh!` re-admits them against the current predicate table."
  [g]
  (if (and (some? g) (stale-default-guard? g))
    (->DefaultGuard (:sources g) (:rules-atom g))
    g))
