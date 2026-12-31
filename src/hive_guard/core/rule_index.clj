;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.rule-index
  "A rule set indexed by normalized tool name.

   Most rules name the tools they judge (`:match/tool`). Such a rule can only
   match an event whose normalized tool name is in its set; against any other
   tool `matches?` answers false at its first stage. The index answers, for
   one normalized name, exactly the rules that stage can let through, IN THE
   ORDER the rule set lists them:

     rules with no :match/tool       every name
     rules naming tool n             name n

   Order is preserved because the engine's fold keeps the FIRST decision at a
   rank, and faults are reported in rule order. A skipped rule is one whose
   tool stage is false, and that stage runs before any stage that can throw or
   record a fault, so skipping it changes neither the decision nor its faults.

   Whatever cannot be normalized falls back to the unindexed path: a rule
   whose `:match/tool` will not read lands in every bucket, and an event whose
   tool name will not read gets the whole rule set, so `matches?` still sees
   (and throws on) exactly what it would have seen unindexed.

   `build` and `select` are pure; `index-of` memoizes the last build by rule
   set identity."
  (:require [hive-guard.core.match :as gm]))

(defn- tool-names
  "The normalized names `rule` is restricted to, nil when it names none, or
   ::any when its `:match/tool` cannot be read (it must reach every event)."
  [rule]
  (when-let [t (get-in rule [:rule/match :match/tool])]
    (try (into #{} (keep gm/normalize-tool-name) (if (coll? t) t [t]))
         (catch Exception _ ::any))))

(defn build
  "Index `rules` (a seqable of GuardRules) by normalized tool name, and record
   each rule's head requirement (`gm/head-requirement`).

   Returns {:rules     the rules, as given
            :untooled  the rules every name reaches, in order
            :by-tool   normalized name -> the rules that name reaches, in order
            :head-req  IdentityHashMap rule -> set of heads, for the rules
                       that declare one (head-agnostic rules are absent)}"
  [rules]
  (let [rules  (vec rules)
        tagged (mapv (fn [r] [r (tool-names r)]) rules)
        open?  (fn [ns] (or (nil? ns) (= ::any ns)))
        names  (into #{} (comp (map second) (remove open?) cat) tagged)
        reach  (fn [pred] (into [] (comp (filter (fn [[_ ns]] (pred ns))) (map first)) tagged))
        heads  (java.util.IdentityHashMap.)]
    (doseq [r rules]
      (when-let [h (gm/head-requirement r)]
        (.put heads r h)))
    {:rules    rules
     :untooled (reach open?)
     :by-tool  (into {}
                     (map (fn [n] [n (reach #(or (open? %) (contains? % n)))]))
                     names)
     :head-req heads}))

(defn select
  "The rules of `index` whose tool stage can hold for `event`, in rule order.
   A name no rule names, and a missing name, reach only the untooled rules; a
   name that will not normalize reaches every rule."
  [index event]
  (let [n (try (gm/normalize-tool-name (:tool/name event))
               (catch Exception _ ::unreadable))]
    (cond
      (= ::unreadable n) (:rules index)
      (nil? n)           (:untooled index)
      :else              (get (:by-tool index) n (:untooled index)))))

(defn select-by-heads
  "`rules` (a selection from `index`, in rule order) without the rules whose
   head requirement names no head of `event`'s command. A rule with no
   requirement is always kept, and so is every rule when the registry no
   longer holds the builtin argv predicates (`gm/head-preds-intact?`).

   A dropped rule is one `gm/matches?` answers false for with no fault: its
   argv predicate compares the required head with each segment head of the
   same `command-segments` reading before compiling any pattern, and its
   textual stages compile (see `gm/head-requirement`). So the decision and
   its faults are unchanged.

   Call inside the evaluation's `gm/with-parse-cache`, so the heads come from
   the parse the argv predicates then reuse."
  [index rules event]
  (let [^java.util.IdentityHashMap req (:head-req index)]
    (if (or (nil? req) (.isEmpty req)
            (not-any? #(.containsKey req %) rules)
            (not (gm/head-preds-intact?)))
      rules
      (let [heads (gm/command-heads event)]
        (filterv (fn [r]
                   (let [h (.get req r)]
                     (or (nil? h) (boolean (some heads h)))))
                 rules)))))

(defonce ^:private last-index
  ;; One slot, [rules index]. A guard decides many events against ONE rule
  ;; vector between refreshes, so the index is built once per rule set.
  (atom nil))

(defn index-of
  "The index for `rules`, reused while the identical rule collection is passed
   again, rebuilt when another one is."
  [rules]
  (let [[rs idx] @last-index]
    (if (identical? rs rules)
      idx
      (let [idx (build rules)]
        (reset! last-index [rules idx])
        idx))))
