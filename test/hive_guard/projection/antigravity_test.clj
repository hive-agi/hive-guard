(ns hive-guard.projection.antigravity-test
  "AntigravityProjection, asserted against the wire contract measured on agy
   1.5.25 and https://antigravity.google/docs/hooks.md.

   The three edges that matter and are easy to get wrong silently:

     * `{}` at PreToolUse is a DENY on agy, so an allow must be written out;
     * `allow` delegates to the user's policy, `auto_approve` overrides it;
     * `force_ask` prompts even when \"Always Allow\" is cached.

   Plus the discharge of every claim the projection makes about its own
   rendering: the manifest passes `agy plugin validate --strict`, and the
   generated script fails closed to the RIGHT answer per event."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.projection.antigravity :as agy]
            [hive-guard.projection.antigravity.tools :as tools]
            [hive-spi.guard.decision :as gd]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]))

(defn- pre-tool
  [tool args]
  {:hookEventName  "PreToolUse"
   :toolCall       {:id "toolu_01" :name tool :args args}
   :conversationId "ec33ebf9-0cba-4100-8142-c61503f6c587"
   :cwd            "/workspace/project"})

(defn- decide [phase verdict]
  (assoc (case verdict
           :deny  (gd/deny "refused")
           :ask   (gd/ask "asks")
           :warn  (gd/warn "advisory")
           :allow (gd/allow))
         :guard/phase phase))

;;; ===========================================================================
;;; Wire vocabulary
;;; ===========================================================================

(deftest event-and-phase-tables-are-inverses
  (is (= :pre-tool (agy/event->phase "PreToolUse")))
  (is (= :post-tool (agy/event->phase "PostToolUse")))
  (is (= :session-start (agy/event->phase "SessionStart")))
  (is (= :prompt-submit (agy/event->phase "PreInvocation")))
  (is (= :stop (agy/event->phase "Stop")))
  (is (nil? (agy/event->phase "PostInvocation"))
      "PostInvocation is not judged: it fires after the model already spoke")
  (doseq [[e p] agy/event->phase]
    (is (= e (agy/phase->event p)))))

;;; ===========================================================================
;;; Decode
;;; ===========================================================================

(deftest a-tool-call-decodes-to-a-conformant-event
  (let [ev (agy/->event (pre-tool "run_command" {:CommandLine "npm test"}))]
    (is (ge/valid? ev))
    (is (= :pre-tool (:guard/phase ev)))
    (is (= :antigravity (:guard/harness ev)))
    (is (= "Bash" (:tool/name ev)))
    (is (= "npm test" (get-in ev [:tool/input :command]))
        "the predicate layer reads the command from :command — losing it disarms every shell rule")
    (is (= "toolu_01" (:tool/use-id ev)))
    (is (= "/workspace/project" (:cwd ev)))
    (is (= "ec33ebf9-0cba-4100-8142-c61503f6c587" (:session/id ev)))))

(deftest the-flat-snake-case-twin-decodes-too
  ;; Also what the shared contract suite sends. An unobserved spelling that
  ;; decodes to nil reads as allow, so both are read.
  (let [ev (agy/->event {:hook_event_name "PreToolUse"
                         :tool_name      "read_file"
                         :tool_input     {:Path "/a.clj"}
                         :session_id     "s-1"})]
    (is (= "Read" (:tool/name ev)))
    (is (= "/a.clj" (get-in ev [:tool/input :file_path])))
    (is (= "s-1" (:session/id ev)))))

(deftest a-tool-hook-with-no-tool-name-fails-loud
  (is (thrown? clojure.lang.ExceptionInfo
               (agy/->event {:hookEventName "PreToolUse" :toolCall {:args {}}}))))

(deftest the-cwd-falls-back-to-the-first-workspace-path
  (is (= "/w1" (:cwd (agy/->event (assoc (pre-tool "read_file" {}) :cwd "" :workspacePaths ["/w1" "/w2"]))))))

(deftest an-unjudged-moment-decodes-to-nil
  (is (nil? (agy/->event {:hookEventName "PostInvocation"})))
  (is (nil? (agy/->event {})))
  (is (nil? (agy/->event "nope"))))

(deftest a-post-tool-carries-what-the-tool-answered
  (let [ev (agy/->event {:hookEventName "PostToolUse"
                         :toolCall      {:name "run_command" :args {:CommandLine "x"}}
                         :error         "exit status 1"})]
    (is (ge/valid? ev))
    (is (= {:error "exit status 1"} (:tool/result ev))
        "an empty error means success; a non-empty one must not be dropped")))

(deftest pre-invocation-is-judged-on-invocation-zero-only
  (is (= {:guard/phase :prompt-submit :prompt "fix it"}
         (select-keys (agy/->event {:hookEventName "PreInvocation"
                                    :invocationNum 0 :lastUserInput "fix it"})
                      [:guard/phase :prompt])))
  (is (nil? (agy/->event {:hookEventName "PreInvocation" :invocationNum 3 :lastUserInput "fix it"}))
      "later invocations re-report the same lastUserInput; injected steps persist"))

(deftest stop-is-judged-only-on-a-model-chosen-stop
  (is (= :stop (:guard/phase (agy/->event {:hookEventName "Stop" :terminationReason "NO_TOOL_CALL"}))))
  (is (= :stop (:guard/phase (agy/->event {:hookEventName "Stop"}))))
  (doseq [reason ["USER_CANCELED" "ERROR" "MAX_INVOCATIONS"
                  "MAX_FORCED_INVOCATIONS" "MAX_TOKEN_BUDGET_EXCEEDED" "TERMINAL_CUSTOM_HOOK"]]
    (is (nil? (agy/->event {:hookEventName "Stop" :terminationReason reason}))
        (str reason " ends the loop whatever the guard answers"))))

(deftest session-start-maps-a-known-trigger
  (is (= :resume (:session/trigger (agy/->event {:hookEventName "SessionStart" :source "resume"}))))
  (is (nil? (:session/trigger (agy/->event {:hookEventName "SessionStart"})))))

;;; ===========================================================================
;;; Dialect
;;; ===========================================================================

(deftest commands-become-bash
  ;; The restatement only ADDS keys: the vendor's own spelling stays beside the
  ;; dialect one, so a rule written either way fires.
  (let [[tool in] (tools/restate-tool "run_command" {:CommandLine "ls" :WaitMsBeforeAsync 5000})]
    (is (= "Bash" tool))
    (is (= "ls" (:command in)))
    (is (= 5000 (:timeout in)))
    (is (= "ls" (:CommandLine in)) "the vendor key survives"))
  (is (true? (get-in (tools/restate-tool "run_command" {:CommandLine "srv" :IsDaemon true})
                     [1 :run_in_background]))
      "a daemon command IS a background command")
  (is (not (contains? (second (tools/restate-tool "run_command" {:CommandLine "s" :IsDaemon false}))
                      :run_in_background))))

(deftest file-tools-become-claude-file-tools
  (let [[tool in] (tools/restate-tool "read_file" {:Path "/a" :StartLine 5 :EndLine 9})]
    (is (= "Read" tool))
    (is (= "/a" (:file_path in)))
    (is (= 5 (:offset in)))
    (is (= 9 (:limit in))))
  (let [[tool in] (tools/restate-tool "write_file" {:Path "/a" :Content "x"})]
    (is (= "Write" tool))
    (is (= "/a" (:file_path in)))
    (is (= "x" (:content in))))
  (let [[tool in] (tools/restate-tool "edit_file" {:Path "/a" :Target "o" :Replacement "n"})]
    (is (= "Edit" tool))
    (is (= "/a" (:file_path in)))
    (is (= "o" (:old_string in)))
    (is (= "n" (:new_string in))))
  (testing "retired names still decode"
    (is (= "Read" (first (tools/restate-tool "view_file" {:Path "/a"}))))
    (is (= "Write" (first (tools/restate-tool "write_to_file" {:Path "/a"}))))))

(deftest a-chunk-list-becomes-a-multiedit-with-joined-hunks
  ;; A rule keyed on MultiEdit + :new_string must fire on a multi-hunk edit.
  (let [[tool in] (tools/restate-tool "multi_replace_file_content"
                                      {:TargetFile "/a"
                                       :ReplacementChunks [{:Target "o1" :Replacement "n1"}
                                                           {:TargetContent "o2" :ReplacementContent "n2"}]})]
    (is (= "MultiEdit" tool))
    (is (= "/a" (:file_path in)))
    (is (= [{:old_string "o1" :new_string "n1"} {:old_string "o2" :new_string "n2"}] (:edits in)))
    (is (= "o1\no2" (:old_string in)))
    (is (= "n1\nn2" (:new_string in)))))

(deftest mcp-calls-become-the-namespaced-tool
  (is (= ["mcp__hive__code" {:x 1}]
         (tools/restate-tool "call_mcp_tool" {:ServerName "hive" :ToolName "code" :Arguments {:x 1}}))
      "the arguments pass through unchanged so the engine's MCP floor matches bit-for-bit")
  (is (= ["call_mcp_tool" {}] (tools/restate-tool "call_mcp_tool" {}))
      "without a server and tool it is still the call it was")
  (is (= ["mcp__hive__code" {:q 1}] (tools/restate-tool "mcp_hive_code" {:q 1}))
      "an eager MCP tool name is the MCP call it spells"))

(deftest unknown-tools-keep-their-name-and-never-throw
  (is (= ["browser_click" {:Path "/x"}] (tools/restate-tool "browser_click" {:Path "/x"})))
  (is (= ["whatever" {}] (tools/restate-tool "whatever" nil))))

;;; ===========================================================================
;;; Encode
;;; ===========================================================================

(deftest pre-tool-never-answers-an-empty-object
  ;; MEASURED: agy 1.5.25 DENIES PreToolUse on `{}`.
  (doseq [v [:allow :warn :ask :deny]]
    (is (contains? (agy/->hook-output (decide :pre-tool v)) :decision)
        (str v " at :pre-tool must name a decision"))))

(deftest a-warn-delegates-and-a-deny-hard-blocks
  (is (= "allow" (:decision (agy/->hook-output (decide :pre-tool :warn))))
      "auto_approve would override the user's own policy; allow delegates to it")
  (is (= "deny" (:decision (agy/->hook-output (decide :pre-tool :deny)))))
  (is (= "force_ask" (:decision (agy/->hook-output (decide :pre-tool :ask))))
      "ask must prompt even when Always Allow is cached")
  (is (= {} (agy/->hook-output (gd/allow))) "an allow with no phase is silence")
  (is (= {:decision "allow"} (agy/->hook-output (decide :pre-tool :allow)))
      "an allow AT the tool boundary must speak, because {} denies there"))

(deftest the-phase-is-the-decisions-own-except-for-a-deny-or-ask
  (is (= "deny" (:decision (agy/->hook-output (gd/deny "no"))))
      "a deny with no phase is a pre-tool deny")
  (is (= "force_ask" (:decision (agy/->hook-output (gd/ask "no")))))
  (is (= {:antigravity/advisory "GUARD — adv"} (agy/->hook-output (gd/warn "adv")))
      "a warn with no phase still speaks, through the side channel"))

(deftest post-tool-answers-the-empty-object-plus-a-stashable-note
  (is (= {} (agy/->hook-output (decide :post-tool :allow))))
  (is (= {:antigravity/advisory "GUARD — advisory"}
         (agy/->hook-output (decide :post-tool :warn))))
  (is (str/includes? (:antigravity/advisory (agy/->hook-output (decide :post-tool :deny))) "refused")))

(deftest session-start-injects-a-system-message
  (is (= {} (agy/->hook-output (decide :session-start :allow))))
  (is (= [{:systemMessage {:systemMessage "GUARD — advisory"}}]
         (:injectSteps (agy/->hook-output (decide :session-start :warn))))))

(deftest prompt-submit-injects-on-warn-and-terminates-on-deny
  (is (= {} (agy/->hook-output (decide :prompt-submit :allow))))
  (is (nil? (:terminationBehavior (agy/->hook-output (decide :prompt-submit :warn)))))
  (let [out (agy/->hook-output (decide :prompt-submit :deny))]
    (is (= "terminate" (:terminationBehavior out)))
    (is (str/includes? (get-in out [:injectSteps 0 :errorMessage :userMessage]) "refused"))))

(deftest stop-continues-on-a-deny-and-delegates-on-a-warn
  ;; "continue" is the ONLY value that keeps the loop alive.
  (is (= "continue" (:decision (agy/->hook-output (decide :stop :deny)))))
  (is (str/includes? (:reason (agy/->hook-output (decide :stop :deny))) "NOT DONE"))
  (is (= "allow" (:decision (agy/->hook-output (decide :stop :warn)))))
  (is (= {} (agy/->hook-output (decide :stop :allow)))))

;;; ===========================================================================
;;; Render
;;; ===========================================================================

(def a-deny (gr/guard-rule {:rule/id :t/no-shell
                            :rule/phases #{:pre-tool}
                            :rule/match {:match/tool "Bash"}
                            :rule/verdict :deny
                            :rule/reason "no shell"}))

(def an-ask (gr/guard-rule {:rule/id :t/ask-write
                            :rule/phases #{:pre-tool}
                            :rule/match {:match/tool "Write"}
                            :rule/verdict :ask
                            :rule/reason "asks"}))

(def a-warn (gr/guard-rule {:rule/id :t/warn-search
                            :rule/phases #{:post-tool}
                            :rule/match {:match/tool "Grep"}
                            :rule/verdict :warn
                            :rule/reason "prefer carto"}))

(deftest registered-events-derive-from-the-rule-set
  (is (= ["PreToolUse"] (agy/rule-events [a-deny])))
  (is (= ["PostToolUse" "PreToolUse"] (agy/rule-events [an-ask]))
      "an ask needs the post hook to close the call it prompted on")
  (is (= ["PostToolUse" "PreInvocation"] (agy/rule-events [a-warn]))
      "a warn needs an invocation to deliver into")
  (is (= [] (agy/rule-events []))))

(deftest hooks-json-groups-tool-events-and-leaves-the-rest-flat
  (let [hooks (json/parse-string (agy/hooks-json [a-deny a-warn]) true)
        group (get hooks :hive-guard)]
    (is (= [:PostToolUse :PreInvocation :PreToolUse] (sort (keys group))))
    (is (= "*" (get-in group [:PreToolUse 0 :matcher])))
    (is (= 10 (get-in group [:PreToolUse 0 :hooks 0 :timeout])))
    (is (= "./hooks/hive-guard.bb" (get-in group [:PreToolUse 0 :hooks 0 :command])))
    (is (nil? (get-in group [:PreInvocation 0 :matcher]))
        "PreInvocation takes a flat handler array and ignores a matcher")))

(deftest the-manifest-carries-only-schema-keys
  (let [m (json/parse-string (agy/plugin-manifest) true)]
    (is (= "hive-guard" (:name m)))
    (is (= "0.1.0" (:version m)))
    (is (= "https://antigravity.google/schemas/v1/plugin.json" (:$schema m)))
    (is (= #{:$schema :name :displayName :description :version} (set (keys m))))))

(deftest render-config-writes-nothing-and-emits-the-plugin
  (let [{:keys [files notes]} (gp/render-config agy/instance [a-deny])]
    (is (= ["plugin.json" "hooks.json" "hive-guard.bb"] (mapv #(last (str/split (:path %) #"/")) files)))
    (is (every? (comp :content) files))
    (is (every? :path files))
    (is (seq notes))
    (testing "the hook command is relative: a plugin hook runs with the plugin root as cwd"
      (is (= "./hooks/hive-guard.bb"
             (get-in (get (json/parse-string (:content (nth files 1)) true) :hive-guard)
                     [:PreToolUse 0 :hooks 0 :command]))))))

(deftest a-generated-hook-carries-no-rules
  (doseq [{:keys [content]} (:files (gp/render-config agy/instance [a-deny]))]
    (is (not (str/includes? content "no shell")))))

;;; ===========================================================================
;;; The generated script, executed
;;; ===========================================================================

(defn- bb-bin
  "The bb executable on PATH, or nil. A runner without bb skips the tests that
   execute the generated script, the way the bash-oracle tests skip without
   bash; the pr-ci action installs bb because the repository carries a bb.edn."
  []
  (some #(let [f (io/file ^String % "bb")] (when (.canExecute f) (.getPath f)))
        (str/split (or (System/getenv "PATH") "") #":")))

(defn- run-unreachable
  "Run the generated script under `bb` with no seam reachable: port 1, so every
   path here is the fail-closed path."
  [bb payload]
  (let [f (io/file (str (System/getProperty "java.io.tmpdir") "/hg-agy-u-" (System/nanoTime) ".bb"))]
    (spit f (agy/dispatcher-script "provenance"))
    (.setExecutable f true)
    (let [pb (ProcessBuilder. ^java.util.List [bb (.getAbsolutePath f)])]
      (.putAll (.environment pb) {"HIVE_GUARD_NREPL_PORT" "1" "BB_MCP_HIVE_NREPL_PORT" "1"})
      (let [p (.start pb)]
        (with-open [w (io/writer (.getOutputStream p))] (.write w payload))
        (let [b (.readAllBytes (.getInputStream p))
              e (.readAllBytes (.getErrorStream p))
              exit (.waitFor p)]
          (.delete f)
          {:out (str/trim (String. b)) :err (String. e) :exit exit})))))

(defn- decision-of
  "The `decision` field of the JSON `out`, or nil when it is not a JSON object."
  [out]
  (try (get (json/parse-string out) "decision") (catch Exception _not-json nil)))

(deftest the-fail-closed-answer-differs-by-event
  ;; A guard that cannot answer REFUSES the tool call (fail closed) — at
  ;; PreToolUse that is agy's own deny. Every other event has no call to
  ;; refuse and takes the empty object.
  (if-let [bb (bb-bin)]
    (let [{:keys [out err exit]} (run-unreachable bb "{\"hookEventName\":\"PreToolUse\"}")]
      (is (= "deny" (decision-of out)) out)
      (is (= 0 exit))
      (is (str/includes? err "REFUSED") "a refusal-because-unreachable must never be silent")
      (doseq [ev ["Stop" "PostToolUse" "SessionStart" "PreInvocation"]]
        (is (= "{}" (:out (run-unreachable bb (str "{\"hookEventName\":\"" ev "\"}"))))
            (str ev " takes the empty object"))))
    (is (nil? (bb-bin)) "SKIPPED: bb is not on PATH, so the generated script cannot run")))

(deftest an-unreadable-payload-fails-closed-as-a-deny
  (if-let [bb (bb-bin)]
    (let [{:keys [out err exit]} (run-unreachable bb "not json at all")]
      (is (= "deny" (decision-of out))
          "the event is unknown here, and an unknown event at the tool boundary can only be the tool boundary")
      (is (= 0 exit))
      (is (str/includes? err "unreadable payload")))
    (is (nil? (bb-bin)) "SKIPPED: bb is not on PATH, so the generated script cannot run")))

(deftest the-generated-script-is-loadable
  (if-let [bb (bb-bin)]
    (let [{:keys [out err exit]} (run-unreachable bb "{}")]
      (is (= 0 exit) (str "the script must parse and run: " err))
      (is (= "deny" (decision-of out)) out))
    (is (nil? (bb-bin)) "SKIPPED: bb is not on PATH, so the generated script cannot run")))

(deftest the-script-carries-the-stash-helpers
  (let [src (agy/dispatcher-script "p")]
    (is (str/includes? src "stash-advisory!"))
    (is (str/includes? src "drain-advisories"))
    (is (str/includes? src "hive-guard-agy-advisories"))
    (is (str/includes? src "(def seen-payload (atom nil))"))))

;;; ===========================================================================
;;; The real validator
;;; ===========================================================================

(defn- agy-bin
  "The agy executable, or nil when it is not installed."
  []
  (some #(let [f (io/file %)] (when (.canExecute f) (.getAbsolutePath f)))
        [(str (System/getProperty "user.home") "/.local/bin/agy") "/usr/local/bin/agy"]))

(defn- write-files!
  "Write the rendered plugin under `root`, mirroring the relative layout the
   projection names."
  [root rule-set]
  (doseq [{:keys [path content]} (:files (gp/render-config agy/instance rule-set))]
    (let [f (io/file root (last (str/split path #"hive-guard/")))]
      (io/make-parents f)
      (spit f content)
      (when (str/ends-with? (.getName f) ".bb") (.setExecutable f true)))))

(defn- capture
  "Run `cmd`, returning stdout, stderr and the exit code."
  [cmd]
  (let [p (.start (ProcessBuilder. ^java.util.List cmd))
        b (.readAllBytes (.getInputStream p))
        e (.readAllBytes (.getErrorStream p))]
    {:out (String. b) :err (String. e) :exit (.waitFor p)}))

(deftest the-rendered-plugin-passes-agy-validate-strict
  ;; The claim \"agy plugin validate --strict is clean on it\" is discharged
  ;; against the real binary, not asserted.
  (if-let [bin (agy-bin)]
    (let [root (io/file (str (System/getProperty "java.io.tmpdir") "/hg-agy-plugin-" (System/nanoTime)))]
      (try
            (write-files! root [a-deny a-warn])
        (let [{:keys [out err exit]} (capture [bin "plugin" "validate" "--strict" "--json"
                                              (.getAbsolutePath root)])]
          (is (= 0 exit) (str "validate --strict failed:\n" out err))
          (is (str/includes? out "\"name\": \"hive-guard\"") "the report is about this plugin")
          (is (not (str/includes? out "\"severity\": \"error\"")))
          (is (not (str/includes? out "\"severity\": \"warning\"")) "clean, not merely warning-free"))
        (finally
          (doseq [f (reverse (file-seq root))] (.delete f)))))
    (is (nil? (agy-bin)) "SKIPPED: agy is not installed on this host, so validate --strict cannot run")))
