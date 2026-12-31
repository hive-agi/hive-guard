(ns hive-guard.projection.contract-test
  "The contract every vendor projection in this library owes, asserted through
   the PORT rather than against any concretion.

   `projections` is the table; each test runs over all of it. A new harness is a
   row, never a new copy of these assertions — which is the whole reason the
   vendor axis is a port."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.addon :as addon]
            [hive-guard.projection.codex :as codex]
            [hive-guard.projection.kimi :as kimi]
            [hive-guard.projection.opencode :as opencode]
            [hive-spi.guard.decision :as gd]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]
            [clojure.edn]
            [clojure.java.io]
            [hive-addon.protocol]
            [cheshire.core]
            [hive-guard.projection.dirge :as dirge]
            [hive-guard.projection.antigravity :as antigravity]))

(def projections
  "Every projection this library publishes, by harness-id."
  {:antigravity antigravity/instance
   :codex       codex/instance
   :dirge       dirge/instance
   :kimi        kimi/instance
   :opencode    opencode/instance})

(def pre-tool-payload
  "The shape all three harnesses send at a tool call. Claude Code's vocabulary,
   which codex copies, kimi copies, and the generated opencode plugin speaks on
   purpose so one transport serves every harness."
  {:hook_event_name "PreToolUse"
   :tool_name       "bash"
   :tool_input      {:command "sed -i 's/a/b/' src/core.clj"}
   :session_id      "s-1"
   :cwd             "/tmp/x"})

(def a-rule
  (gr/guard-rule
   {:rule/id      :test/no-shell-write
    :rule/phases  #{:pre-tool}
    :rule/match   {:match/tool "bash"}
    :rule/verdict :deny
    :rule/reason  "shell write to an indexed source"}))

;;; ===========================================================================
;;; The port itself
;;; ===========================================================================

(deftest every-projection-satisfies-the-port
  (doseq [[id p] projections]
    (testing id
      (is (satisfies? gp/IGuardProjection p))
      (is (= id (gp/harness-id p))
          "harness-id must equal the key it is published under, or the guard's sweep files it wrong"))))

(deftest addon-publishes-every-projection-under-its-own-ext-key
  (let [hooks (addon/published-hooks)]
    (doseq [[id p] projections]
      (testing id
        (let [k (gp/projection-ext-key id)]
          (is (contains? hooks k))
          (is (= p @(get hooks k))
              "the published var must deref to the same instance the table names"))))
    (is (every? gp/projection-ext-key? (keys hooks))
        "with no host port, only projection keys are published")
    (testing "with the host's admission port, the admit fn is published under the key it names"
      (let [host-key :host/admission-key-from-the-port
            hooks (addon/published-hooks host-key)]
        (is (= #'hive-guard.spawn-model/admit (get hooks host-key)))
        (is (every? gp/projection-ext-key? (keys (dissoc hooks host-key)))
            "a key outside the guard-projection namespace would never be swept")))))

(deftest the-manifest-constructor-mounts-the-way-the-host-calls-it
  ;; The first live inject failed with "Wrong number of args (1)": the host's
  ;; mount composer hands :addon/init-fn the config map, and the unit suite had
  ;; only ever called the zero-arity constructor. So resolve the constructor
  ;; FROM THE MANIFEST and call it with a config, exactly as the host does.
  (let [manifest (-> "META-INF/hive-addons/hive-guard.edn"
                     clojure.java.io/resource
                     slurp
                     clojure.edn/read-string)
        ctor     (requiring-resolve (symbol (:addon/init-ns manifest)
                                            (:addon/init-fn manifest)))
        addon    (ctor {:mount/dependencies #{}})]
    (is (= addon/addon-id (:addon/id manifest))
        "the manifest id and the addon's own id must agree, or the registry files it twice")
    (is (satisfies? hive-addon.protocol/IAddon addon))
    (is (= addon/addon-id (hive-addon.protocol/addon-id addon)))
    (is (#{:beta :dormant :experimental :stable} (:addon/maturity manifest))
        "the host rejects any other maturity at discovery, before the constructor is even tried")))

(deftest the-lifecycle-returns-what-the-host-reads
  ;; The second live inject failed with "initializer reported failure":
  ;; initialize! returned {:status :ok}, and the host reads :success?. The
  ;; IAddon contract is {:success? bool :errors [string] :metadata map} for
  ;; initialize!, and nil for shutdown!.
  (let [a    (addon/addon-ctor {})
        init (hive-addon.protocol/initialize! a {:addon/id addon/addon-id :addon/config {}})]
    (is (true? (:success? init)) "the host reads :success?, not :status")
    (is (= [] (:errors init)))
    (is (map? (:metadata init)))
    (is (= init (hive-addon.protocol/initialize! a {:addon/id addon/addon-id :addon/config {}}))
        "initialize! must be idempotent")
    (is (nil? (hive-addon.protocol/shutdown! a)))
    (is (nil? (hive-addon.protocol/shutdown! a)) "shutdown! must be idempotent")))

;;; ===========================================================================
;;; Decode
;;; ===========================================================================

(deftest decodes-a-tool-call-into-a-conformant-event
  (doseq [[id p] projections]
    (testing id
      (let [ev (gp/decode-event p pre-tool-payload)]
        (is (ge/valid? ev))
        (is (= :pre-tool (:guard/phase ev)))
        (is (= id (:guard/harness ev))
            "the stamped harness is what routes the decision back to this projection")
        (is (= "bash" (:tool/name ev)))
        (is (= "sed -i 's/a/b/' src/core.clj" (get-in ev [:tool/input :command]))
            "the predicate layer reads the command out of the input — losing it disarms every shell rule")))))

(deftest an-unmapped-moment-decodes-to-nil-not-to-a-guess
  (doseq [[id p] projections]
    (testing id
      (is (nil? (gp/decode-event p (assoc pre-tool-payload :hook_event_name "SomethingElse"))))
      (is (nil? (gp/decode-event p {}))))))

(deftest a-tool-hook-with-no-tool-name-fails-loud
  (doseq [[id p] projections]
    (testing id
      (is (thrown? clojure.lang.ExceptionInfo
                   (gp/decode-event p (dissoc pre-tool-payload :tool_name)))
          "decoding half an event and judging on the rest is the silent failure this forbids"))))

(deftest codex-accepts-both-spellings
  ;; The output wire was measured camelCase; the input spelling was not observed.
  ;; Reading both is what keeps an unobserved spelling from decoding to nil —
  ;; which reads as :allow.
  (let [camel {:hookEventName "PreToolUse"
               :toolName      "bash"
               :toolInput     {:command "ls"}
               :sessionId     "s-1"}
        ev    (gp/decode-event codex/instance camel)]
    (is (ge/valid? ev))
    (is (= "bash" (:tool/name ev)))
    (is (= "s-1" (:session/id ev)))))

(deftest dirge-decodes-the-claude-dialect-it-sends
  ;; dirge restates its calls in Claude's vocabulary before the hook runs, so a
  ;; rule keyed on Read + file_path must see exactly that. This is the payload
  ;; dirge's policy::payload builds for a `read` call.
  (let [raw {:hook_event_name "PreToolUse"
             :tool_name       "Read"
             :tool_input      {:path "src/a.clj" :file_path "/w/src/a.clj"}
             :session_id      ""
             :transcript_path nil
             :cwd             "/w"
             :harness         "dirge"}
        ev  (gp/decode-event dirge/instance raw)]
    (is (ge/valid? ev))
    (is (= :dirge (:guard/harness ev))
        "the whole point: dirge's calls are ledgered as dirge's, not as Claude Code's")
    (is (= "/w/src/a.clj" (get-in ev [:tool/input :file_path])))
    (is (not (contains? ev :session/id))
        "dirge sends an empty session_id when it has none; blank must read as absent")))

(deftest dirge-leaves-subagent-stop-unjudged
  (is (nil? (gp/decode-event dirge/instance {:hook_event_name "SubagentStop" :cwd "/w"}))
      "a moment the phase vocabulary does not name is allowed, never judged on a guessed phase"))

(deftest dirge-hooks-block-is-data-in-the-shape-dirge-reads
  (let [{:keys [files config-block fallback-config-block]} (gp/render-config dirge/instance [a-rule])
        group    (fn [block] (-> block
                                 (cheshire.core/parse-string true)
                                 (get-in [:hooks :PreToolUse 0])))
        addon    (group config-block)
        fallback (group fallback-config-block)]
    (is (= ["~/.config/dirge/hooks/hive-guard.bb"] (mapv :path files))
        "config.json also holds the user's models; the projection returns the block, never writes it")
    (testing "the default block answers through the hive.dirge addon, no process per call"
      (is (= "*" (:matcher addon)))
      (is (= {:type "addon" :addon "hive.dirge" :handler "guard" :timeout 10}
             (first (:hooks addon)))
          "dirge reads timeout in seconds and defaults to 60"))
    (testing "the fallback block runs the dispatcher, for a dirge without the addon host"
      (is (= "*" (:matcher fallback)))
      (is (= {:type "command" :command "~/.config/dirge/hooks/hive-guard.bb" :timeout 10}
             (first (:hooks fallback)))))
    (testing "both blocks register the same events, so either one covers the rule set"
      (is (= (keys (:hooks (cheshire.core/parse-string config-block true)))
             (keys (:hooks (cheshire.core/parse-string fallback-config-block true))))))))

;;; ===========================================================================
;;; Encode — the no-silent-allow contract
;;; ===========================================================================

(defn- encoded-mentions?
  "True when `encoded` carries `needle` anywhere in its printed form."
  [encoded needle]
  (str/includes? (pr-str encoded) needle))

(deftest a-deny-is-always-visible-in-the-encoding
  (let [d (assoc (gd/deny "no shell writes to indexed sources"
                          {:guard/rule-id :guard/carto-first})
                 :guard/phase :pre-tool)]
    (doseq [[id p] projections]
      (testing id
        (let [enc (gp/encode-decision p d)]
          (is (seq enc) "a deny that encodes to nothing is a deny nobody sees")
          (is (encoded-mentions? enc "no shell writes to indexed sources")))))))

(deftest a-warn-never-degrades-to-silence
  (let [w (assoc (gd/warn "prefer carto search over shell grep"
                          {:guard/rule-id :guard/carto-first-shell-search})
                 :guard/phase :pre-tool)]
    (doseq [[id p] projections]
      (testing id
        (let [enc (gp/encode-decision p w)]
          (is (encoded-mentions? enc "prefer carto search over shell grep")
              "a warn the harness cannot show is indistinguishable from the guard not running"))))))

(deftest a-warn-never-spends-the-permission-channel
  (doseq [p [codex/instance dirge/instance]]
    (testing (gp/harness-id p)
      (let [enc (gp/encode-decision p (assoc (gd/warn "advisory") :guard/phase :pre-tool))]
        (is (nil? (get-in enc [:hookSpecificOutput :permissionDecision]))
            "writing \"allow\" would GRANT permission the user's own policy was going to be asked about"))))
  (testing "kimi"
    (is (zero? (:kimi/exit (gp/encode-decision kimi/instance (gd/warn "advisory"))))))
  (testing "opencode"
    (is (= "allow" (:status (gp/encode-decision opencode/instance (gd/warn "advisory"))))))
  (testing "antigravity"
    ;; There IS a permission channel here and its other value, auto_approve,
    ;; GRANTS permission the user's own policy was going to be asked about. So a
    ;; warn spends the decision field to say "allow", the delegating value.
    (let [enc (gp/encode-decision antigravity/instance
                                  (assoc (gd/warn "advisory") :guard/phase :pre-tool))]
      (is (= "allow" (:decision enc)))
      (is (not= "auto_approve" (:decision enc))))))

(deftest an-allow-encodes-to-silence
  (doseq [[id p] projections]
    (testing id
      (let [enc (gp/encode-decision p (gd/allow))]
        (is (not (encoded-mentions? enc "deny"))
            "nothing the guard says on an allow may widen a permission")))))

(deftest kimi-blocks-by-exit-code
  (let [d (assoc (gd/deny "refused") :guard/phase :pre-tool)]
    (is (= kimi/block-exit (:kimi/exit (gp/encode-decision kimi/instance d))))
    (is (str/includes? (:kimi/message (gp/encode-decision kimi/instance d)) "refused"))))

(deftest a-deny-outside-pre-tool-degrades-but-still-speaks
  ;; :pre-tool is the only deniable phase. Exiting 2 at :stop means nothing to
  ;; kimi, and throwing at tool.execute.after would report a failure for work
  ;; that already succeeded — but dropping the reason would hide the refusal.
  (let [late (assoc (gd/deny "too late to refuse") :guard/phase :stop)]
    (is (zero? (:kimi/exit (gp/encode-decision kimi/instance late))))
    (is (str/includes? (:kimi/message (gp/encode-decision kimi/instance late)) "too late to refuse"))
    (is (= "allow" (:status (gp/encode-decision opencode/instance late))))
    (is (str/includes? (:notice (gp/encode-decision opencode/instance late)) "too late to refuse"))))

(deftest an-ask-nothing-granted-refuses-in-every-projection
  ;; None of these harnesses can prompt the operator, so the guard addon answers
  ;; an ask before encoding. One that still arrives here must fail closed.
  (let [asked {:guard/verdict :ask :guard/reason "needs the operator" :guard/phase :pre-tool}]
    (doseq [[id p] projections
            :let [out (gp/encode-decision p asked)]]
      (testing id
        ;; antigravity DOES have a native asker: force_ask prompts even when
        ;; "Always Allow" is cached, so an ungranted ask is answered by the
        ;; operator rather than by "allow", which would run the call.
        (is (or (= "deny" (get-in out [:hookSpecificOutput :permissionDecision]))
                (= kimi/block-exit (:kimi/exit out))
                (= "deny" (:status out))
                (= "force_ask" (:decision out)))
            (str id " let an ungranted :ask through: " (pr-str out)))))))

(defspec every-verdict-is-encodable-without-throwing 200
  (prop/for-all [verdict (gen/elements gd/verdict-order)
                 reason  (gen/such-that (complement str/blank?) gen/string-alphanumeric 100)
                 phase   (gen/elements (vec ge/phase-keys))]
    (let [d (cond-> {:guard/verdict verdict :guard/phase phase}
              (not= :allow verdict) (assoc :guard/reason reason))]
      (every? (fn [[_ p]] (some? (gp/encode-decision p d))) projections))))

;;; ===========================================================================
;;; Render — pure, and derived from the rule set
;;; ===========================================================================

(defn- file-state
  "What is on disk at `path` right now: nil when absent, else its content and
   mtime. Compared before and after, so the assertion is about render-config and
   holds whether or not the hooks happen to be installed on this machine."
  [path]
  (let [f (java.io.File. ^String (str/replace path #"^~" (System/getProperty "user.home")))]
    (when (.exists f) {:content (slurp f) :mtime (.lastModified f)})))

(deftest render-config-writes-nothing-and-derives-its-events
  (doseq [[id p] projections]
    (testing id
      (let [paths  (mapv :path (:files (gp/render-config p [a-rule])))
            before (mapv file-state paths)
            {:keys [files notes]} (gp/render-config p [a-rule])
            after  (mapv file-state paths)]
        (is (seq files))
        (is (seq notes))
        (doseq [{:keys [path content]} files]
          (is (string? path))
          (is (string? content)))
        (is (= before after)
            "render-config must COMPUTE content, never write it: a generated hook is reviewable before it can deny")))))

(deftest a-generated-hook-carries-no-rules
  (doseq [[id p] projections]
    (testing id
      (let [{:keys [files]} (gp/render-config p [a-rule])]
        (doseq [{:keys [content]} files]
          (is (not (str/includes? content "shell write to an indexed source"))
              "inlining a rule into the transport creates the copy nobody regenerates"))))))

(deftest registered-events-follow-the-rule-set
  (testing "a rule set with only :pre-tool rules registers only the pre-tool event"
    (let [json (codex/hooks-json [a-rule])]
      (is (str/includes? json "PreToolUse"))
      (is (not (str/includes? json "Stop")))))
  (testing "an empty rule set registers nothing"
    (is (str/blank? (kimi/hooks-block [])))))

(deftest codex-hooks-json-uses-the-timeout-key-codex-reads
  ;; Measured on codex-cli 0.155.1 via app-server hooks/list: with `timeout_sec`
  ;; the hook loaded with timeoutSec 600 (the default, key ignored); with
  ;; `timeout` it loaded with 10.
  (let [hooks (-> (codex/hooks-json [a-rule])
                  (cheshire.core/parse-string true)
                  (get-in [:hooks :PreToolUse 0 :hooks 0]))]
    (is (= 10 (:timeout hooks)))
    (is (not (contains? hooks :timeout_sec)))))

(deftest dispatcher-provenance-fails-loud-on-a-newline
  ;; A newline ends the ;; comment and leaves the rest as code the generated
  ;; script would evaluate.
  (doseq [f [antigravity/dispatcher-script codex/dispatcher-script dirge/dispatcher-script
             kimi/dispatcher-script opencode/dispatcher-script]]
    (is (thrown? clojure.lang.ExceptionInfo (f "line one\nline two")))
    (is (thrown? clojure.lang.ExceptionInfo (f nil)))))
