;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.rule-index-test
  "The tool index must not change a decision.

   `engine/decide` evaluates only the rules the index selects for the event's
   tool; `engine/evaluate-all` evaluates every rule. Over the shipped rules,
   the test rule corpus and rules built to fault (an unparseable pattern, a
   tool name `name` refuses), in any order and for any event the generator
   builds, the two must answer the same decision, faults included."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.match :as gm]
            [hive-guard.core.rule-corpus :as corpus]
            [hive-guard.core.rule-index :as rule-index]
            [hive-guard.preds :as preds]))

(use-fixtures :once (fn [f]
                      (gm/register-builtin-preds!)
                      (preds/register-all! gm/register-pred!)
                      (f)))

(def ^:private faulty-rules
  "Rules whose stages throw and fail closed, so the fault path is part of the
   corpus."
  [{:rule/id :test/bad-input-pattern :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Bash"] :match/input-pattern "(unclosed"}
    :rule/verdict :deny :rule/reason "bad pattern" :rule/citations []}
   {:rule/id :test/bad-tool-pattern :rule/phases #{:pre-tool}
    :rule/match {:match/tool-pattern "[oops"}
    :rule/verdict :warn :rule/reason "bad tool pattern" :rule/citations []}
   {:rule/id :test/allow-eval :rule/phases #{:pre-tool}
    :rule/match {:match/tool "mcp__emacs__clojure_eval" :match/input-pattern "\\(\\+"}
    :rule/verdict :allow :rule/reason "sums are fine" :rule/citations []}
   {:rule/id :test/any-tool-mentions-secret :rule/phases #{:pre-tool :post-tool}
    :rule/match {:match/input-pattern "(?i)password"}
    :rule/verdict :ask :rule/reason "mentions a password" :rule/citations []}])

(defn- outcome
  "What deciding answers: the decision, or the thrown error's message and the
   rule it names."
  [f]
  (try (f)
       (catch clojure.lang.ExceptionInfo e
         [:threw (ex-message e) (:rule/id (ex-data e))])))

(defn- all-rules []
  (into (vec (edn/read-string (slurp (io/resource "hive_guard/rules/shell_effects.edn"))))
        (concat corpus/rules faulty-rules)))

(def ^:private tool-names
  (concat corpus/git-tools corpus/repl-tools
          ["bash" "BASH" "mcp__other__bash" "Read" "Edit" "Write" "Grep"
           "mcp__hive__memory" "clojure_eval" "" "  " nil :Bash 'git]))

(def ^:private commands
  ["git add -A" "git add src/a.clj" "echo 'git add -A'" "git commit -am wip"
   "git commit --no-verify -m x" "pass show vps/root" "git push git@github.com:akretion/x.git main"
   "echo x > src/a.clj" "cat src/a.clj | wc -l" "echo {} > ~/.claude/settings.json"
   "grep -rn foo src" "ls" "sh -c \"git add -A\"" "sleep 300" "(clojure.test/run-tests)"
   "(+ 1 2)" "my password is x" "rm -rf /" "kill -9 1234" "find . -name '*.clj'"])

(def ^:private gen-input
  (gen/one-of
   [(gen/fmap (fn [c] {:command c}) (gen/elements commands))
    (gen/fmap (fn [[c p]] {:code c :port p})
              (gen/tuple (gen/elements commands) (gen/elements [7910 7920 nil])))
    (gen/fmap (fn [p] {:file_path p}) (gen/elements ["src/a.clj" "README.md" "/tmp/x"]))
    (gen/fmap (fn [[c d]] {:command c :working_directory d})
              (gen/tuple (gen/elements commands) (gen/elements ["/tmp" "/home/u/p" ""])))
    (gen/return nil)]))

(def ^:private gen-event
  (gen/let [tool    (gen/elements tool-names)
            phase   (gen/elements [:pre-tool :post-tool :session-start :subagent-start])
            harness (gen/elements [nil :claude-code :mcp :dirge])
            input   gen-input]
    (cond-> {:guard/phase phase :tool/name tool :tool/input input}
      harness (assoc :guard/harness harness))))

(defspec decide-equals-unindexed-evaluation 300
  (let [rules (all-rules)]
    (prop/for-all [event gen-event
                   order (gen/shuffle rules)]
      (= (outcome #(engine/evaluate-all order event))
         (outcome #(engine/decide order event))))))

(deftest a-rule-whose-tool-will-not-read-still-throws-indexed
  (let [bad   {:rule/id :test/unnameable-tool :rule/phases #{:pre-tool}
               :rule/match {:match/tool [42]}
               :rule/verdict :deny :rule/reason "tool 42" :rule/citations []}
        rules (conj (all-rules) bad)]
    (doseq [tool ["Bash" "Read" nil]
            :let [event {:guard/phase :pre-tool :tool/name tool :tool/input {:command "ls"}}
                  want  (outcome #(engine/evaluate-all rules event))]]
      (is (= [:threw :test/unnameable-tool] [(first want) (last want)]))
      (is (= want (outcome #(engine/decide rules event))) (pr-str tool)))))

(deftest every-rule-example-decides-the-same-indexed
  (let [rules (all-rules)]
    (doseq [r rules
            ex (concat (get-in r [:rule/examples :fires]) (get-in r [:rule/examples :passes]))
            :let [event (merge {:guard/phase :pre-tool} ex)]]
      (is (= (engine/evaluate-all rules event) (engine/decide rules event))
          (str (:rule/id r) " " (pr-str ex))))))

(deftest index-buckets-preserve-rule-order
  (let [a {:rule/id :a :rule/match {:match/tool ["Bash"]}}
        b {:rule/id :b :rule/match {}}
        c {:rule/id :c :rule/match {:match/tool "mcp__hive__bash"}}
        d {:rule/id :d :rule/match {:match/tool ["mcp__hive__git"]}}
        e {:rule/id :e :rule/match {:match/tool [42]}}
        idx (rule-index/build [a b c d e])
        ids (fn [tool] (mapv :rule/id (rule-index/select idx {:tool/name tool})))]
    (testing "spellings of one tool share a bucket, untooled and unreadable rules ride along"
      (is (= [:a :b :c :e] (ids "Bash") (ids "mcp__emacs__bash"))))
    (testing "a tool no rule names reaches only the untooled rules"
      (is (= [:b :e] (ids "Read") (ids nil))))
    (testing "a tool name that will not normalize reaches every rule"
      (is (= [:a :b :c :d :e] (ids 42))))))

(deftest index-is-rebuilt-for-a-new-rule-set
  (let [r1 [{:rule/id :x :rule/match {:match/tool ["Bash"]}}]
        r2 [{:rule/id :y :rule/match {:match/tool ["Bash"]}}]]
    (is (identical? (rule-index/index-of r1) (rule-index/index-of r1)))
    (is (= [:y] (mapv :rule/id (rule-index/select (rule-index/index-of r2) {:tool/name "Bash"}))))))

;;; ---------------------------------------------------------------------------
;;; Head-token pre-filter (GUARD-HEAD-TOKEN-PREFILTER)
;;; ---------------------------------------------------------------------------

(def ^:private head-rules
  "Rules with head requirements, built to stress the pre-filter: a bad
   argv pattern behind a head (must still fault when the head occurs), a
   bad input pattern on a head rule (must lose its requirement), and heads
   reached only through nesting, env prefixes, absolute paths and expanders."
  [{:rule/id :test/rm-bad-pattern :rule/phases #{:pre-tool}
    :rule/match {:match/tool corpus/shell-tools :match/pred :pred/argv-match
                 :match/argv ["rm" "(unclosed"]}
    :rule/verdict :deny :rule/reason "rm" :rule/citations []}
   {:rule/id :test/kill-bad-input :rule/phases #{:pre-tool}
    :rule/match {:match/input-pattern "(oops" :match/pred :pred/argv-head
                 :match/argv-head "kill"}
    :rule/verdict :warn :rule/reason "kill" :rule/citations []}
   {:rule/id :test/find-head :rule/phases #{:pre-tool :post-tool}
    :rule/match {:match/pred :pred/argv-head :match/argv-head "find"}
    :rule/verdict :ask :rule/reason "find" :rule/citations []}
   {:rule/id :test/allow-ls :rule/phases #{:pre-tool}
    :rule/match {:match/tool "Bash" :match/pred :pred/argv-match :match/argv ["ls"]}
    :rule/verdict :allow :rule/reason "ls ok" :rule/citations []}])

(def ^:private head-commands
  (into commands
        ["/bin/rm -rf x" "FOO=1 rm x" "sh -c 'rm -rf /'" "rsync -e 'sh -c \"kill 1\"' a b"
         "bash run.sh" "ls; find . -delete" "echo rm" "'rm' x" "cd /tmp && /usr/bin/git add -A"
         "sh -c \"bash -c 'git push git@github.com:akretion/x.git'\"" "" "   "]))

(defn- run-expander [_ segs]
  (mapcat (fn [[h f]] (when (and (= "bash" h) (= "run.sh" f)) [["git" "add" "-A"] ["kill" "1"]])) segs))

(defspec decide-with-head-filter-equals-unindexed-evaluation 400
  (let [rules (into (all-rules) head-rules)]
    (prop/for-all [cmd   (gen/elements head-commands)
                   tool  (gen/elements (concat corpus/shell-tools ["Read" nil "mcp__hive__git"]))
                   phase (gen/elements [:pre-tool :post-tool])
                   key   (gen/elements [:command "command" :code :file_path])
                   exp?  gen/boolean
                   order (gen/shuffle rules)]
      (let [event {:guard/phase phase :tool/name tool :tool/input {key cmd}}]
        (when exp? (gm/register-segment-expander! :test/run run-expander))
        (try
          (= (outcome #(engine/evaluate-all order event))
             (outcome #(engine/decide order event)))
          (finally (gm/unregister-segment-expander! :test/run)))))))

(deftest head-requirements-are-declared-only-where-safe
  (let [req (into {} (map (juxt :rule/id gm/head-requirement)) (into (all-rules) head-rules))]
    (is (= #{"git"} (req :guard/no-git-add-all)))
    (is (nil? (req :guard/carto-first-shell-search)) "a :pred/and composite is head-agnostic")
    (is (= #{"rm"} (req :test/rm-bad-pattern)) "argv patterns compile only after the head matches")
    (is (nil? (req :test/kill-bad-input)) "a throwing textual stage keeps the rule evaluated")
    (is (nil? (req :guard/no-ai-attribution)) "textual rules are head-agnostic")
    (is (nil? (req :guard/orphan-background-no-timeout)) "host predicates are head-agnostic")))

(deftest head-filter-is-off-when-a-builtin-is-replaced
  (let [rules (into (all-rules) head-rules)
        only  (filterv #(= :test/find-head (:rule/id %)) head-rules)
        event {:guard/phase :pre-tool :tool/name "Bash" :tool/input {:command "ls"}}]
    (gm/register-pred! :pred/argv-head (fn [_ _] true))
    (try
      (is (not (gm/head-preds-intact?)))
      (is (= (engine/evaluate-all rules event) (engine/decide rules event)))
      (is (= :ask (:guard/verdict (engine/decide only event)))
          "a replaced argv-head may hold without its head, so the rule is evaluated")
      (finally (gm/register-builtin-preds!)))
    (is (gm/head-preds-intact?))
    (is (= :allow (:guard/verdict (engine/decide only event))))))

(deftest head-filter-keeps-faults-of-rules-whose-head-occurs
  ;; No faulty-rules here: the folded decision carries only the faults of the
  ;; rule that decided it, and :test/bad-input-pattern would outrank rm's.
  (let [rules (into (vec corpus/rules) head-rules)
        fault-ids (fn [cmd]
                    (let [event {:guard/phase :pre-tool :tool/name "Bash" :tool/input {:command cmd}}
                          d     (engine/decide rules event)]
                      (is (= d (engine/evaluate-all rules event)) cmd)
                      (set (map :rule/id (:guard/faults d)))))]
    (is (contains? (fault-ids "sh -c 'rm x'") :test/rm-bad-pattern)
        "a nested head still reaches the faulting rule")
    (is (not (contains? (fault-ids "ls") :test/rm-bad-pattern))
        "no rm head: the rule is a plain non-match, skipped or not")))
