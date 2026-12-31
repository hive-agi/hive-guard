;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.engine-test
  "Contract tests for the guard engine — tokenization, match, fold, refresh,
   and a parity table over the fixture corpus in `hive-knowledge.guard.rule-corpus`.
   The corpus is a test fixture, never a rule source: the guard's only source
   is the memory axiom.

   The regression that motivates the two-stage match has its own test:
   a shell command that MENTIONS `git add -A` inside a quoted argument must
   not be denied, while the command itself must be."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-spi.guard.ports :as gp]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.rule-corpus :as corpus]
            [hive-guard.core.match :as gm]
            [hive-guard.core.source :as source]))

(defn- bash-event
  ([command] (bash-event "Bash" command))
  ([tool command]
   {:guard/phase :pre-tool
    :guard/harness :claude-code
    :tool/name tool
    :tool/input {:command command}}))

(defn- verdict-of
  [guard event]
  (:guard/verdict (gp/evaluate guard event)))

(deftest failed-predicate-identifies-the-rule
  (let [rule {:rule/id :test/missing-predicate :rule/phases #{:pre-tool}
              :rule/match {:match/tool ["Bash"] :match/pred :pred/not-registered}}
        event (bash-event "echo hello")]
    (try
      (engine/decide [rule] event)
      (is false "unknown predicate should throw")
      (catch clojure.lang.ExceptionInfo e
        (is (= :test/missing-predicate (:rule/id (ex-data e))))
        (is (= :guard/unknown-predicate (:error (ex-data e))))))))

;;; ===========================================================================
;;; Tokenization
;;; ===========================================================================

(deftest tokenize-respects-quoting
  (testing "a quoted span never splits"
    (is (= [["clojure" "-M" "-e" "(git add -A)"]]
           (gm/tokenize "clojure -M -e \"(git add -A)\""))))
  (testing "segments split on unquoted separators only"
    (is (= [["a"] ["b"] ["c"]] (gm/tokenize "a; b | c")))
    (is (= [["echo" "a; b | c"]] (gm/tokenize "echo 'a; b | c'"))))
  (testing "blank input yields no segments"
    (is (= [] (gm/tokenize "")))
    (is (= [] (gm/tokenize "   ")))))

(deftest argv-match-is-head-positional
  (testing "the command itself matches"
    (is (gm/argv-match? "git add -A" ["git" "add" "(-A|--all|\\.)"]))
    (is (gm/argv-match? "git add ." ["git" "add" "(-A|--all|\\.)"]))
    (is (gm/argv-match? "/usr/bin/git -c k=v add --all" ["git" "add" "(-A|--all|\\.)"]))
    (is (gm/argv-match? "cd /tmp && git add -A" ["git" "add" "(-A|--all|\\.)"])))
  (testing "a MENTION of the command does not"
    (is (not (gm/argv-match? "echo \"git add -A\"" ["git" "add" "(-A|--all|\\.)"])))
    (is (not (gm/argv-match? "clojure -M -e \"(def x \\\"git add -A\\\")\""
                             ["git" "add" "(-A|--all|\\.)"])))
    (is (not (gm/argv-match? "grep 'git add -A' history.log"
                             ["git" "add" "(-A|--all|\\.)"]))))
  (testing "a different subcommand does not"
    (is (not (gm/argv-match? "git add src/foo.clj" ["git" "add" "(-A|--all|\\.)"])))
    (is (not (gm/argv-match? "git status" ["git" "add" "(-A|--all|\\.)"])))
    (is (not (gm/argv-match? "git stash push" ["git" "push"])))
    (is (not (gm/argv-match? "git -c alias.x=push stash push" ["git" "push"]))))
  (testing "git global options precede the subcommand"
    (is (gm/argv-match? "git -C /tmp -c k=v push origin staging" ["git" "push"]))
    (is (gm/argv-match? "git --git-dir=/tmp/repo/.git push origin" ["git" "push"]))
    (is (gm/argv-match? "git stash push" ["git" "stash" "push"])))
  (testing "wrapping in a shell does not evade it"
    (is (gm/argv-match? "bash -c \"git add -A\"" ["git" "add" "(-A|--all|\\.)"]))
    (is (gm/argv-match? "sh -c 'cd /tmp; git add .'" ["git" "add" "(-A|--all|\\.)"]))))

(deftest rule-specific-enriched-detail
  (let [rule {:rule/id :guard/orphan-background-no-timeout
              :rule/verdict :deny :rule/reason "background child has no timeout"}
        event {:guard/details {:guard/orphan-background-no-timeout
                               "Unwrapped background segment 1 of 2: `free -g`."}}]
    (is (= "background child has no timeout\n\nUnwrapped background segment 1 of 2: `free -g`."
           (:guard/reason (engine/rule->decision rule event))))
    (is (= "background child has no timeout"
           (:guard/reason (engine/rule->decision rule
                                                  {:guard/details {:guard/other "irrelevant"}}))))))

;;; ===========================================================================
;;; Predicate registry — the OCP seam
;;; ===========================================================================

(deftest builtin-predicates-are-registered
  (is (every? gm/known-pred? [:pred/argv-match :pred/argv-head :pred/input-kv]))
  (is (gm/known-pred? nil))
  (is (not (gm/known-pred? :pred/nope))))

(deftest a-new-predicate-is-a-registration-not-an-edit
  (let [k :pred/test-only-always]
    (try
      (gm/register-pred! k (fn [_ _] true))
      (let [rule (first (gp/load-rules
                         (source/make-inline-source
                          [{:rule/id :t/x :rule/phases #{:pre-tool}
                            :rule/match {:match/pred k}
                            :rule/verdict :deny :rule/reason "r"}])))]
        (is (gm/evaluable? rule))
        (is (gm/matches? rule (bash-event "anything"))))
      (finally (gm/unregister-pred! k)))))

(deftest an-unregistered-predicate-is-not-a-silent-non-match
  (let [rule {:rule/id :t/x :rule/phases #{:pre-tool}
              :rule/match {:match/pred :pred/never-registered}
              :rule/verdict :deny :rule/reason "r"}]
    (is (not (gm/evaluable? rule)))
    (let [ex (try (gm/matches? rule (bash-event "ls")) (catch Exception ex ex))]
      (is (instance? clojure.lang.ExceptionInfo ex))
      (is (= :guard/unknown-predicate (:error (ex-data ex)))))))

;;; ===========================================================================
;;; decide — the fold
;;; ===========================================================================

(def ^:private toy-rules
  (gp/load-rules
   (source/make-inline-source
    [{:rule/id :t/warn-ls :rule/phases #{:pre-tool}
      :rule/match {:match/tool "Bash" :match/input-pattern "ls"}
      :rule/verdict :warn :rule/reason "warned"}
     {:rule/id :t/deny-rm :rule/phases #{:pre-tool}
      :rule/match {:match/tool "Bash" :match/input-pattern "rm -rf"}
      :rule/verdict :deny :rule/reason "denied"}
     {:rule/id :t/eca-only :rule/phases #{:pre-tool} :rule/harnesses #{:eca}
      :rule/match {} :rule/verdict :deny :rule/reason "eca only"}])))

(deftest decide-folds-to-the-most-severe-match
  (testing "no match folds to allow"
    (is (= :allow (:guard/verdict (engine/decide toy-rules (bash-event "pwd"))))))
  (testing "one match carries its own reason, rule-id and citations"
    (let [d (engine/decide toy-rules (bash-event "ls -la"))]
      (is (= :warn (:guard/verdict d)))
      (is (= "warned" (:guard/reason d)))
      (is (= :t/warn-ls (:guard/rule-id d)))
      (is (= [] (:guard/citations d)))))
  (testing "deny wins over warn regardless of rule order"
    (let [ev (bash-event "ls && rm -rf /tmp/x")]
      (is (= :deny (:guard/verdict (engine/decide toy-rules ev))))
      (is (= :deny (:guard/verdict (engine/decide (reverse toy-rules) ev))))
      (is (= :t/deny-rm (:guard/rule-id (engine/decide (reverse toy-rules) ev))))))
  (testing "a harness-narrowed rule does not fire on another harness"
    (is (= :allow (:guard/verdict (engine/decide toy-rules (bash-event "pwd")))))
    (is (= :deny (:guard/verdict
                  (engine/decide toy-rules
                                 (assoc (bash-event "pwd") :guard/harness :eca)))))))

(deftest evaluate-rejects-an-event-it-could-not-parse
  (let [g (engine/make-guard [(source/make-inline-source [])])
        ex (try (gp/evaluate g {:guard/phase :pre-tool :guard/harness :claude-code})
                (catch Exception ex ex))]
    (is (instance? clojure.lang.ExceptionInfo ex))
    (is (= :guard/invalid-event (:error (ex-data ex))))))

;;; ===========================================================================
;;; refresh! — where a misconfiguration surfaces
;;; ===========================================================================

(defrecord ThrowingSource []
  gp/IGuardRuleSource
  (source-id [_] :source/throwing)
  (load-rules [_] (throw (ex-info "boom" {:error :guard/source-unavailable}))))

(deftest refresh-drops-unevaluable-rules-and-counts-them
  (let [src (reify gp/IGuardRuleSource
              (source-id [_] :source/mixed)
              (load-rules [_]
                [{:rule/id :t/ok :rule/phases #{:pre-tool} :rule/match {}
                  :rule/verdict :warn :rule/reason "r"}
                 {:rule/id :t/bad :rule/phases #{:pre-tool}
                  :rule/match {:match/pred :pred/never-registered}
                  :rule/verdict :deny :rule/reason "r"}]))
        g   (engine/make-guard [src])
        res (gp/refresh! g)]
    (is (= 1 (:loaded res)))
    (is (= 1 (:dropped res)))
    (is (= [:source/mixed] (:sources res)))
    (is (= [:t/ok] (mapv :rule/id (gp/rules g))))))

(deftest an-unreadable-source-keeps-the-previous-rule-set
  (let [g (engine/make-guard [(source/make-inline-source
                               [{:rule/id :t/keep :rule/phases #{:pre-tool}
                                 :rule/match {} :rule/verdict :warn
                                 :rule/reason "r"}])])]
    (is (= [:t/keep] (mapv :rule/id (gp/rules g))))
    (let [g2  (engine/->DefaultGuard [(->ThrowingSource)] (atom (gp/rules g)))
          res (gp/refresh! g2)]
      (is (true? (:kept-previous? res)))
      (is (= [:t/keep] (mapv :rule/id (gp/rules g2))))
      (is (= 1 (:loaded res))))))

(deftest a-malformed-rule-fails-at-authoring-time
  (let [ex (try (source/make-inline-source [{:rule/id :t/x}])
                (catch Exception ex ex))]
    (is (instance? clojure.lang.ExceptionInfo ex))
    (is (= :guard/invalid-rule (:error (ex-data ex))))))

;;; ===========================================================================
;;; House rules — parity with what the hand-written hooks enforce
;;; ===========================================================================

(def ^:private guard (delay (engine/make-guard [(corpus/corpus-source)])))

(deftest the-corpus-loads-whole
  (is (= (count corpus/rules) (count (gp/rules @guard))))
  (is (every? gm/evaluable? (gp/rules @guard))))

(defn- assert-denied
  [g cases]
  (doseq [[command expected-rule] cases]
    (let [d (gp/evaluate g (bash-event command))]
      (is (= :deny (:guard/verdict d)) command)
      (is (= expected-rule (:guard/rule-id d)) command))))

(deftest the-engine-denies-what-the-hooks-deny
  (assert-denied
   @guard
   [["git add -A"                  :guard/no-git-add-all]
    ["git add ."                   :guard/no-git-add-all]
    ["cd /tmp && git add --all"    :guard/no-git-add-all]
    ["git commit -am 'x'"          :guard/no-git-commit-all]
    ["git commit --no-verify -m x" :guard/no-verify-bypass]
    ["pass show hive/gitea"        :guard/no-secret-value]
    ["git push akretion main"      :guard/no-third-party-push]
    ;; GUARD-19: the destination is assembled, not spelled. Before the join
    ;; layer this evaluated to :allow, because write-targets returned nothing.
    ["python3 -c \"open(os.path.join(HOME, '.claude', 'settings.json'), 'w')\""
     :guard/no-shell-write-to-agent-config]
    ["node -e \"fs.writeFileSync('/home/u/.claude/settings.json', s)\""
     :guard/no-shell-write-to-agent-config]]))

(deftest the-engine-allows-what-the-hooks-should-have-allowed
  (testing "REGRESSION: a MENTION of a denied command is not the command"
    (doseq [command ["clojure -M -e \"(def m {:match/argv [\\\"git\\\" \\\"add\\\" \\\"-A\\\"]})\""
                     "echo 'git add -A'"]]
      (is (= :allow (verdict-of @guard (bash-event command))) command))
    (testing "and inspecting the rule itself is advisory at worst, never denied"
      ;; This one legitimately earns the carto-first :warn for reaching for
      ;; shell grep — what matters is that quoting the command does not deny.
      (is (= :warn (verdict-of @guard
                               (bash-event "grep -n 'git commit -a' hooks/guard.sh"))))))
  (testing "the safe form of each denied command is allowed"
    (doseq [command ["git add src/foo.clj"
                     "git commit -m 'msg'"
                     "git push origin main"
                     "pass ls"]]
      (is (= :allow (verdict-of @guard (bash-event command))) command)))
  (testing "READING the agent config is not writing it"
    (doseq [command ["cat ~/.claude/settings.json"
                     "python3 -c \"open(os.path.join(HOME, '.claude', 'settings.json'))\""]]
      (is (= :allow (verdict-of @guard (bash-event command))) command))))

(deftest a-decision-carries-the-rule-citations
  (let [d (gp/evaluate @guard (bash-event "git commit -m 'Co-Authored-By: Claude'"))]
    (is (= :deny (:guard/verdict d)))
    (is (= :guard/no-ai-attribution (:guard/rule-id d)))
    (is (= ["20260704183422-5333b2fb"] (:guard/citations d)))))

(deftest live-nrepl-rule-reads-the-port-argument
  (let [ev (fn [port code]
             {:guard/phase :pre-tool :guard/harness :claude-code
              :tool/name "mcp__hive__clojure_eval"
              :tool/input (cond-> {:code code} port (assoc :port port))})]
    (testing "an explicit 7910, and the DEFAULT (absent port), both deny"
      (is (= :deny (verdict-of @guard (ev 7910 "(run-tests 'foo-test)"))))
      (is (= :deny (verdict-of @guard (ev nil "(require 'foo :reload-all)")))))
    (testing "another port is fine"
      (is (= :allow (verdict-of @guard (ev 7888 "(run-tests 'foo-test)")))))
    (testing "and ordinary evaluation on 7910 is fine"
      (is (= :allow (verdict-of @guard (ev 7910 "(+ 1 2)")))))))

(deftest advisory-rules-warn-rather-than-deny
  (is (= :warn (verdict-of @guard (bash-event "grep -rn foo src/"))))
  (testing "phase-wide session rules fire with an empty match spec"
    (is (= :warn (verdict-of @guard {:guard/phase :session-start
                                     :guard/harness :opencode})))
    (is (= :warn (verdict-of @guard {:guard/phase :subagent-start
                                     :guard/harness :hive-agent})))))

(deftest the-corpus-shell-search-warn-is-the-live-rule
  ;; an earlier design decision states :guard/carto-first-shell-search as a
  ;; conjunction of :pred/shell-code-search and (not :pred/carto-unavailable)
  ;; over the grep family. The corpus once held the older argv-head "grep"
  ;; form, so engine tests proved a rule nobody loads.
  (let [r (first (filter #(= :guard/carto-first-shell-search (:rule/id %)) corpus/rules))]
    (is (= :pred/and (get-in r [:rule/match :match/pred])))
    (is (= [{:match/pred :pred/shell-code-search}
            {:match/pred :pred/not :match/not {:match/pred :pred/carto-unavailable}}]
           (get-in r [:rule/match :match/and])))
    (is (= "\\b(grep|egrep|fgrep)\\b" (get-in r [:rule/match :match/input-pattern])))
    (is (= :warn (verdict-of @guard (bash-event "egrep -rn foo src")))
        "egrep is a grep: the old argv-head \"grep\" form missed it")
    (is (= :allow (verdict-of @guard (bash-event "rg -n foo src")))
        "rg is the deny rule's business (:guard/carto-first-no-shell-source-search), not this warning's")))

(deftest the-rule-set-names-no-harness
  (testing "vendor-independence is a property of the data, not the engine"
    (is (every? #(nil? (:rule/harnesses %)) corpus/rules)))
  (testing "so the same rule denies under every harness"
    (doseq [h [:claude-code :eca :opencode :hive-agent :mcp]]
      (is (= :deny (verdict-of @guard (assoc (bash-event "git add -A")
                                             :guard/harness h)))
          (str h)))))

;;; ===========================================================================
;;; The carto-first write rule — GUARD-11's proposed shape
;;; ---------------------------------------------------------------------------
;;; Stated here as a literal, NOT added to the corpus: the axiom's fenced
;;; guard-rule block is this rule's single source, and the deployed block still
;;; names :pred/argv-match. This pins what the rule DOES once it is switched to
;;; :pred/shell-writes-path, so the switch is a one-line edit against a table
;;; that is already asserted.
;;; ===========================================================================

(def ^:private carto-first-write-rule
  {:rule/id      :guard/carto-first-no-shell-write-to-source
   :rule/phases  #{:pre-tool}
   :rule/match   {:match/tool corpus/shell-tools
                  :match/input-pattern "\\.(clj[csx]?|cljel)\\b"
                  :match/pred :pred/shell-writes-path
                  :match/writes-path "\\.(clj[csx]?|cljel)$"}
   :rule/verdict :deny
   :rule/reason  (str "a shell rewrite of an indexed Clojure source leaves the carto "
                      "index describing code that no longer exists. Structural edits "
                      "go through carto write-form / refactor-tx.")
   :rule/citations ["20260529133309-1805d6d4"]})

(def ^:private write-guard
  (delay (engine/make-guard
          [(source/make-inline-source :source/probe [carto-first-write-rule])])))

(deftest the-write-rule-denies-every-way-of-writing-a-clojure-source
  (testing "not just the one verb the argv form could name"
    (doseq [command ["sed -i 's/a/b/' src/foo.clj"
                     "perl -pi -e 's/a/b/' src/foo.clj"
                     "cat > src/foo.clj <<'EOF'\n(ns foo)\nEOF"
                     "printf '(ns foo)' >> src/foo.clj"
                     "tee src/foo.clj <<'EOF'\n(ns foo)\nEOF"
                     "cp /tmp/x.clj src/foo.clj"
                     "mv /tmp/x.clj src/foo.clj"
                     "dd if=/dev/null of=src/foo.clj"
                     "python3 - <<PY\nopen('src/foo.clj','w').write(x)\nPY"
                     "clojure -e '(spit \"src/foo.clj\" x)'"
                     ;; GUARD-19: node's writers, a `$( … )` destination, and a
                     ;; join-assembled one. All three returned no target before.
                     "node -e \"fs.writeFileSync('src/foo.clj', s)\""
                     "node -e \"require('fs').appendFileSync('src/foo.clj', s)\""
                     "echo '(ns foo)' > $(dirname src/a/foo.clj)/b.clj"
                     "python3 - <<PY\nopen(os.path.join(d, 'src', 'foo.clj'), 'w').write(x)\nPY"
                     "node -e \"fs.writeFileSync(path.join(d, 'src', 'foo.clj'), s)\""]]
      (let [d (gp/evaluate @write-guard (bash-event command))]
        (is (= :deny (:guard/verdict d)) command)
        (is (= :guard/carto-first-no-shell-write-to-source (:guard/rule-id d)) command))))
  (testing "REGRESSION: a path bound to a NAME, then written through the name"
    ;; Measured live 2026-08-31: the bare-string binding went straight through
    ;; while the Path() spelling was caught. Only `p.write_text(` was read as a
    ;; write through a name; handing the name to `open(p,'w')` was not.
    (doseq [command ["python3 - <<'PY'\np='src/foo.clj'\nopen(p,'w').write('x')\nPY"
                     "python3 - <<'PY'\np = \"src/foo.clj\"\nio.open(p, 'wb').write(b'x')\nPY"
                     "python3 - <<'PY'\nimport pathlib\np = pathlib.Path('src/foo.clj')\np.write_text('x')\nPY"
                     "clojure -e '(let [p \"src/foo.clj\"] (spit p x))'"]]
      (is (= :deny (verdict-of @write-guard (bash-event command))) command)))
  (testing "under every harness, since the rule names none"
    (doseq [h [:claude-code :eca :opencode :hive-agent :mcp]]
      (is (= :deny (verdict-of @write-guard
                               (assoc (bash-event "cat > src/foo.clj") :guard/harness h)))
          (str h))))
  (testing "and it cites the axiom that states it"
    (is (= ["20260529133309-1805d6d4"]
           (:guard/citations (gp/evaluate @write-guard
                                          (bash-event "cat > src/foo.clj")))))))

(deftest the-write-rule-leaves-alone-what-is-not-a-write-to-a-clojure-source
  (testing "READING a Clojure source is not writing one"
    (doseq [command ["cat src/foo.clj"
                     "sed -n '1,5p' src/foo.clj"
                     "clojure -M:test -n foo.core-test"
                     "python3 - <<PY\nopen('src/foo.clj','r').read()\nPY"]]
      (is (= :allow (verdict-of @write-guard (bash-event command))) command)))
  (testing "writing a file that is NOT a Clojure source is nobody's business"
    (doseq [command ["sed -i 's/a/b/' local.deps.edn"
                     "cat > README.md"
                     "python3 - <<PY\nopen('local.deps.edn','w').write(x)\nPY"]]
      (is (= :allow (verdict-of @write-guard (bash-event command))) command)))
  (testing "a name BOUND to a Clojure path but never written through is not a write"
    ;; The bare-string binding leg is broad on its own; what makes it precise is
    ;; that the same name must later receive bytes.
    (doseq [command ["python3 - <<'PY'\np='src/foo.clj'\nprint(open(p).read())\nPY"
                     "python3 - <<'PY'\nmode='w'\nprint(mode)\nPY"]]
      (is (= :allow (verdict-of @write-guard (bash-event command))) command)))
  (testing "REGRESSION: a MENTION of a write is not a write"
    (doseq [command ["echo \"cat > src/foo.clj\""
                     "git commit -m 'guard: deny cat > src/foo.clj'"]]
      (is (= :allow (verdict-of @write-guard (bash-event command))) command)))
  (testing "GUARD-19: what the new layers must NOT turn into a deny"
    (doseq [command ["node -e \"console.log('src/foo.clj')\""
                     "node -e \"fs.readFileSync('src/foo.clj')\""
                     "node -e \"res.write(readFileSync('src/foo.clj'))\""
                     "python3 -c \"print(os.path.join(d, 'src', 'foo.clj'))\""
                     "ls $(dirname src/a/foo.clj)"]]
      (is (= :allow (verdict-of @write-guard (bash-event command))) command))))
