;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.parity
  "Native/hive tool parity, as data and as an audit.

   A guard rule names TOOLS, so a deny written against `mcp__hive__bash` is
   bypassed by switching to Claude Code's `Bash`, which does the same thing
   (an earlier design decision). `tool-pairs`
   declares which tools are twins and how a call to one is restated as a call
   to the other; `audit` asserts that every :deny rule's hive-tool :fires
   example still fires once restated for its native twin.

   The matcher is a PORT: `audit` takes `fires?`, (fn [rule example] -> bool).
   The live engine (`hive-knowledge.guard.examples/fires?` over an example
   completed by `example->event`) satisfies it in the host; a test supplies a
   reference matcher. This namespace requires no engine."
  (:require [clojure.string :as str]))

(defn- rename-key [m from to]
  (if (contains? m from)
    (-> m (dissoc from) (assoc to (get m from)))
    m))

(defn hive-bash->native-bash
  "Restate a hive shell call as Claude Code's `Bash` doing the same thing.

   `timeout_ms` becomes `timeout`. A trailing shell `&` is the hive tools' only
   way to background a child; on the native side the same effect is spelled
   `run_in_background: true`, and BOTH spellings are produced, because an agent
   may use either."
  [input]
  (let [in  (rename-key input :timeout_ms :timeout)
        cmd (:command in)
        bg? (and (string? cmd) (re-find #"[^&]&\s*$" cmd))]
    (if bg?
      [in (assoc in
                 :command (str/trim (str/replace cmd #"&\s*$" ""))
                 :run_in_background true)]
      [in])))

(def tool-pairs
  "Declared twins: hive (or other MCP) tool -> {:native tool :restate fn}.
   `:restate` turns the hive tool's input into a SEQ of native inputs that
   perform the same effect; the audit requires every one to fire.

   Extend this table, not the audit, when a new twin appears."
  {"mcp__hive__bash"        {:native "Bash" :restate hive-bash->native-bash}
   "mcp__emacs__bash"       {:native "Bash" :restate hive-bash->native-bash}
   "mcp__clojure-mcp__bash" {:native "Bash" :restate hive-bash->native-bash}})

(defn twin-examples
  "The native-twin examples of one `example`, or nil when its tool has no
   declared twin."
  [example]
  (when-let [{:keys [native restate]} (get tool-pairs (:tool/name example))]
    (mapv (fn [in] (assoc example :tool/name native :tool/input in))
          (restate (or (:tool/input example) {})))))

(defn audit-rule
  "Parity failures of one rule: for a :deny or :ask rule, every :fires example
   naming a paired tool whose native twin does NOT fire. [] when the rule holds."
  [fires? rule]
  (if-not (contains? #{:deny :ask} (:rule/verdict rule))
    []
    (vec (for [ex   (get-in rule [:rule/examples :fires])
               twin (twin-examples ex)
               :when (not (fires? rule twin))]
           {:rule/id (:rule/id rule) :hive ex :native twin}))))

(defn names-paired-tool?
  "True when `rule` is a :deny or :ask whose match names, or whose :fires
   examples use, a tool with a declared twin."
  [rule]
  (let [t (get-in rule [:rule/match :match/tool])]
    (and (contains? #{:deny :ask} (:rule/verdict rule))
         (boolean
          (or (some (set (keys tool-pairs)) (if (coll? t) t (keep identity [t])))
              (some #(contains? tool-pairs (:tool/name %))
                    (get-in rule [:rule/examples :fires])))))))

(defn audit
  "{:checked [rule-id] :unexampled [rule-id] :failures [..]} over `rules`.

   `:unexampled` lists :deny rules that name a paired tool but carry no :fires
   example on it, which is a parity claim nobody can check: it is reported, so a
   test can refuse it."
  [fires? rules]
  (let [paired (filter names-paired-tool? rules)
        exampled? (fn [r] (some #(contains? tool-pairs (:tool/name %))
                                (get-in r [:rule/examples :fires])))]
    {:checked    (mapv :rule/id paired)
     :unexampled (into [] (comp (remove exampled?) (map :rule/id)) paired)
     :failures   (into [] (mapcat #(audit-rule fires? %)) paired)}))
