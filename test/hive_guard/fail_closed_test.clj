;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.fail-closed-test
  "L1216-GUARD-SEAM-FAIL-CLOSED. A Throwable or a timeout on the decision path
   must answer the harness's EXPLICIT deny, never `{}` and never an allow.

   Every hop of the path is injected here \u2014 Error and Exception both, because
   the defect was an `OutOfMemoryError`/`StackOverflowError` escaping a `catch
   Exception` \u2014 and the generated dispatchers run FOR REAL, as babashka
   processes, against a seam that is not there and one that never answers."
  (:require [cheshire.core :as json]
            [clojure.java.shell :as shell]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.mode :as mode]
            [hive-guard.core.runtime :as rt]
            [hive-guard.fail-closed :as fc]
            [hive-guard.projection.codex :as codex]
            [hive-guard.projection.dirge :as dirge]
            [hive-guard.projection.kimi :as kimi]
            [hive-guard.projection.opencode :as opencode]
            [hive-spi.guard.ports :as gp])
  (:import [java.io BufferedReader InputStreamReader]
           [java.net InetAddress ServerSocket Socket]
           [java.util.concurrent CountDownLatch TimeUnit]))

(defn- ev []
  {:guard/phase :pre-tool :guard/harness :mcp :tool/name "Bash"
   :tool/input {:command "rm -rf /"}})

(defn- recording-ledger []
  (let [entries (atom [])]
    [entries
     (reify hive-guard.core.ledger/IGuardLedger
       (record! [_ e] (swap! entries conj e) nil)
       (tallies [_] hive-guard.core.ledger/empty-tallies)
       (close! [_] nil))]))

(defn- throwing-guard
  "A guard whose `evaluate` throws `t`."
  [t]
  (reify gp/IGuard
    (evaluate [_ _] (throw t))
    (rules [_] [])
    (refresh! [_] {})))

(defn- runtime []
  (rt/make-runtime {:mode :enforce} {:ledger-path false}))

;;; ===========================================================================
;;; Hop 1 \u2014 rt/evaluate: a guard that throws
;;; ===========================================================================

(deftest an-error-while-judging-fails-closed
  (doseq [[label t] [["OutOfMemoryError" (OutOfMemoryError. "Java heap space")]
                     ["StackOverflowError" (StackOverflowError.)]
                     ["Exception" (ex-info "boom" {:rule/id :t/broken})]]]
    (testing label
      (let [r (runtime)
            d (rt/evaluate r (throwing-guard t) (ev))]
        (is (= :deny (:guard/verdict d)) "a Throwable while judging must REFUSE the call")
        (is (= fc/decision d) "it answers the one constant, not something a rule or projection built")
        (is (true? (:guard/fail-closed? d)))
        (is (= 1 (get-in (rt/status r) [:gaps :evaluation-failed]))
            "and it is still COUNTED as an evaluation failure")))))

(deftest a-guard-that-throws-is-not-shadowned-into-an-allow
  (let [r (rt/make-runtime {:mode :shadow} {:ledger-path false})
        d (rt/judge r (throwing-guard (OutOfMemoryError. "heap")) (ev))]
    (is (= :deny (:guard/verdict d))
        "shadow measures a RULE verdict; a guard holding no judgement is refused in both modes")
    (is (nil? (:guard/shadowed? d)))
    (is (= {} (:shadowed (rt/status r))))))

(deftest an-absent-guard-is-still-the-counted-gap
  (let [d (rt/evaluate (runtime) nil (ev))]
    (is (= {:guard/verdict :allow :guard/enforcing? false :guard/gap :no-guard} d)
        "no guard mounted is the operator's state, not the guard falling over")))

;;; ===========================================================================
;;; Hop 2 \u2014 rt/apply-mode!: a broken auxiliary store
;;; ===========================================================================

(deftest a-throwing-advisory-store-does-not-turn-a-refusal-into-an-allow
  (let [r (assoc (runtime) :advisories nil)   ; nil store -> dedupe throws
        d (rt/apply-mode! r {:guard/verdict :deny :guard/rule-id :t/x :guard/reason "no"} (ev))]
    (is (= :deny (:guard/verdict d)))))

(deftest a-throwing-ledger-still-refuses
  (let [l (reify hive-guard.core.ledger/IGuardLedger
            (record! [_ _] (throw (OutOfMemoryError. "ledger")))
            (tallies [_] hive-guard.core.ledger/empty-tallies)
            (close! [_] nil))
        r (rt/make-runtime {:mode :enforce} {:ledger l})
        d (rt/apply-mode! r {:guard/verdict :deny :guard/rule-id :t/x :guard/reason "no"} (ev))]
    (is (= :deny (:guard/verdict d))
        "a ledger write that cannot happen must not swallow the refusal")))

(deftest a-failing-mode-step-fails-closed
  (let [r (assoc (runtime) :mode* (reify clojure.lang.IDeref (deref [_] (throw (RuntimeException. "boom")))))
        d (apply rt/apply-mode! r [{:guard/verdict :allow :guard/phase :pre-tool} (ev)])]
    (is (= :deny (:guard/verdict d)))
    (is (true? (:guard/fail-closed? d)))))

;;; ===========================================================================
;;; Hop 3 \u2014 every harness projection encodes the refusal as a denial
;;; ===========================================================================

(def projections
  "Every projection this library publishes, by harness-id."
  {:codex    codex/instance
   :dirge    dirge/instance
   :kimi     kimi/instance
   :opencode opencode/instance})

(defn refuses?
  "True when `encoded` (a projection's answer for the fail-closed decision) tells
   the harness to REFUSE. Each harness has its own channel."
  [p encoded]
  (case (gp/harness-id p)
    (:codex :dirge) (= "deny" (get-in encoded [:hookSpecificOutput :permissionDecision]))
    :kimi           (= kimi/block-exit (:kimi/exit encoded))
    :opencode       (= "deny" (:status encoded))
    false))

(deftest every-projection-refuses-the-fail-closed-decision
  (doseq [[id p] projections]
    (testing id
      (let [enc (gp/encode-decision p fc/decision)]
        (is (refuses? p enc) (str id " encoded the fail-closed refusal as not-a-deny: " (pr-str enc)))
        (is (str/includes? (pr-str enc) fc/reason))))))

(deftest the-fail-closed-decision-is-a-valid-decision
  (is (map? fc/decision))
  (is (= :deny (:guard/verdict fc/decision)))
  (is (= :pre-tool (:guard/phase fc/decision)))
  (is (string? (:guard/reason fc/decision)))
  (is (str/includes? (:guard/reason fc/decision) fc/reason)))

;;; ===========================================================================
;;; Hop 4 \u2014 the generated dispatcher, FOR REAL, through babashka
;;; ===========================================================================

(defn- script [f]
  (let [d (java.io.File/createTempFile "hive-guard-dispatch-" ".bb")]
    (.deleteOnExit d)
    (spit d (f "Generated from a fail-closed test."))
    (.setExecutable d true true)
    (str d)))

(defn- run-dispatcher
  "Run `script` as babashka, feeding `payload` on stdin, with `env` overlaid.
   Stdout and stderr are captured SEPARATELY; returns {:out :err :exit}."
  [script payload env]
  (let [bb (or (System/getenv "BB_BIN") "bb")
        pb (doto (ProcessBuilder. [bb script]))]
    (doseq [[k v] env] (.put (.environment pb) k v))
    (let [proc (.start pb)
          out-f (future (slurp (.getInputStream proc)))
          err-f (future (slurp (.getErrorStream proc)))]
      (with-open [w (java.io.OutputStreamWriter. (.getOutputStream proc))]
        (.write w (json/generate-string payload))
        (.flush w))
      (let [done (.waitFor proc 90 (TimeUnit/SECONDS))]
        {:out  (deref out-f 5000 "")
         :err  (deref err-f 5000 "")
         :exit (if done (.exitValue proc) ::timeout)}))))

(defn- bb-available?
  "True when babashka is on PATH (or BB_BIN). The CI composite action installs it
   only when a bb.edn exists; .gitea/workflows/pr.yml passes install-babashka:
   'true' for that reason. Where it is absent the bb-driving tests SKIP LOUDLY
   instead of erroring, so a runner without babashka is visible but not red."
  []
  (try
    (zero? (:exit (shell/sh (or (System/getenv "BB_BIN") "bb") "--version")))
    (catch Throwable _ false)))

(def ^:private bb? (bb-available?))

(defmacro deftest-bb
  "A deftest whose body needs babashka on PATH.

   Where bb is ABSENT the body does not run and the test asserts `true` with the
   reason in the message: kaocha counts a test with NO assertion as a failure, and
   a runner without babashka must be visible (the message) but not red. The real
   assertions run wherever bb exists — locally, and in CI once the pinned pr-ci
   action carries the install-babashka input (hive-build 376c0f9; the pin here is
   older, so .gitea/workflows/pr.yml's input is a forward-compatible no-op today)."
  [nm & body]
  `(deftest ~nm
     (if bb?
       (do ~@body)
       (is true (str "SKIPPED " '~nm
                     ": no bb on PATH; .gitea/workflows/pr.yml sets"
                     " install-babashka: 'true'")))))

(defn- free-port
  "A port nothing listens on: bind one, take its number, close it."
  []
  (with-open [s (ServerSocket. 0 (int 1) (InetAddress/getLoopbackAddress))]
    (.getLocalPort s)))

(def payload
  {:hook_event_name "PreToolUse" :tool_name "Bash"
   :tool_input {:command "ls"} :session_id "s-1" :cwd "/tmp"})

(deftest-bb the-real-dispatcher-refuses-an-unreadable-payload
  ;; A JSON value that is not a hook payload map: `parse-stream` gives a string.
  (let [sc (script dirge/dispatcher-script)
        {:keys [out err exit]} (run-dispatcher sc "not a hook payload map" {})
        m (json/parse-string (str/trim out) true)]
    (is (= "deny" (get-in m [:hookSpecificOutput :permissionDecision]))
        (str "an unreadable payload used to open unjudged; out=" out))
    (is (str/includes? err "unreadable payload"))
    (is (= 0 exit) "codex/dirge read the JSON, so the exit code carries nothing")))

(deftest-bb the-real-dispatcher-refuses-when-no-seam-answers
  (doseq [[id f] [["codex" codex/dispatcher-script]
                  ["dirge" dirge/dispatcher-script]
                  ["kimi" kimi/dispatcher-script]
                  ["opencode" opencode/dispatcher-script]]]
    (testing id
      (let [sc (script f)
            {:keys [out err exit]} (run-dispatcher sc payload
                                                   {"HIVE_GUARD_NREPL_PORT" (str (free-port))})]
        (testing "never the silent `{}`: a seam that does not answer is a REFUSAL"
          (is (not= "{}" (str/trim out)) (str id " allowed the call unjudged: out=" out)))
        (testing "and the reason is on stderr"
          (is (str/includes? err "REFUSED") (str "err=" err))
          (is (str/includes? err "unreachable") (str "err=" err)))
        (case id
          ;; kimi's channel IS the exit code: refuse = exit 2, nothing on stdout.
          "kimi"     (do (is (= kimi/block-exit exit))
                         (is (str/blank? (str/trim out))))
          ;; opencode reads `:status`.
          "opencode" (let [m (json/parse-string (str/trim out) true)]
                       (is (= "deny" (:status m)) (pr-str m))
                       (is (str/includes? (:notice m) fc/reason)))
          ;; codex and dirge read Claude Code's hookSpecificOutput. Exit 0 is
          ;; CORRECT here: the harness reads the JSON, and the JSON says deny.
          (let [m (json/parse-string (str/trim out) true)]
            (is (= 0 exit))
            (is (= "deny" (get-in m [:hookSpecificOutput :permissionDecision])) (pr-str m))
            (is (str/includes? (get-in m [:hookSpecificOutput :permissionDecisionReason])
                               fc/reason))))))))

(deftest-bb the-real-dispatcher-refuses-on-a-timeout
  ;; A TCP listener that accepts and NEVER answers: the seam's own timeout must
  ;; end in the refusal, not in an allow.
  (let [srv (ServerSocket. 0 (int 8) (InetAddress/getLoopbackAddress))
        port (.getLocalPort srv)
        _acceptor (future
                    (try
                      (loop []
                        (let [s (.accept srv)]
                          (future (try (Thread/sleep 120000) (finally (.close s))))
                          (recur)))
                      (catch Exception _ nil)))]
    (try
      (let [sc (script dirge/dispatcher-script)
            t0 (System/nanoTime)
            {:keys [out err exit]} (run-dispatcher sc payload {"HIVE_GUARD_NREPL_PORT" (str port)})
            secs (/ (- (System/nanoTime) t0) 1e9)
            m (json/parse-string (str/trim out) true)]
        (is (= "deny" (get-in m [:hookSpecificOutput :permissionDecision]))
            (str "a timeout must REFUSE; out=" out " err=" err " exit=" exit))
        (is (str/includes? (get-in m [:hookSpecificOutput :permissionDecisionReason]) fc/reason))
        (is (< secs 60) "and it must end within the script's own timeout"))
      (finally (.close srv)))))

;;; ===========================================================================
;;; Named mutations: each new assertion kills one
;;; ===========================================================================

(deftest-bb mutations-are-killed
  (testing "mutation: the script prints {} on fail (the defect)"
    (let [broken (fn [prov]
                   (hive-guard.dispatcher/bb-script
                    {:harness :dirge :generator "m" :provenance prov
                     :fail-body "  (println \"{}\")\n"
                     :answer-body "    (println (json/generate-string (select-keys dec [:hookSpecificOutput])))\n"}))
          sc (script broken)
          {:keys [out exit]} (run-dispatcher sc {:not "a hook payload"} {})]
      (is (= 0 exit))
      (is (= "{}" (str/trim out))
          "the assertion in the-real-dispatcher-refuses-an-unreadable-payload FAILS on this mutant")))
  (testing "mutation: evaluate catches Exception only, as before"
    (let [old (fn [g ev] (try (assoc (gp/evaluate g ev) :guard/enforcing? true)
                              (catch Exception _ {:guard/verdict :allow})))]
      (is (= :allow (:guard/verdict (old (throwing-guard (ex-info "boom" {})) (ev))))
          "an Exception used to fold to an ALLOW")
      (is (thrown? OutOfMemoryError (old (throwing-guard (OutOfMemoryError. "heap")) (ev)))
          "and an Error escaped the old catch with NO decision at all; an-error-while-judging-fails-closed kills it")))
  (testing "mutation: shadow downgrades the fail-closed refusal"
    (let [{:keys [decision]} (mode/apply-mode :shadow (fn [_ _ _] nil)
                                              (assoc fc/decision :guard/fail-closed? false) {})]
      (is (= :allow (:guard/verdict decision))
          "without the :guard/fail-closed? check a broken guard is downgraded to an allow in :shadow"))))
