(ns hive-guard.diff-preview-test
  "The diff preview the operator reads on an edit approval question.

   THE LIVE PATH IS DRIVEN, NOT JUST THE HELPER: `seam-answer` runs the exact
   sequence `hive-knowledge.guard.addon/decide` runs — `rt/evaluate`,
   `rt/apply-mode!`, then the projection's `encode-decision` — so deleting the
   attach call from `apply-mode!` fails the tests in this namespace.

   A trifecta over `preview-with-fixture` (golden: one Claude Code Edit payload
   and one apply_patch payload; property: a preview is always a diff or a named
   reason; mutation: two broken previews), the non-vacuous round-trip property,
   the credential refusals (~/.aws/credentials, .env), the bounds and binary
   filters, the Error injection, and the hunk-context resolution of apply_patch."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]
            [hive-guard.diff-preview :as dp]
            [hive-guard.projection.codex :as codex]
            [hive-guard.verdict-text :as vt]
            [hive-spi.guard.ports :as gp]
            [hive-test.trifecta :refer [deftrifecta]]))

(def ^:private path "/w/src/a.clj")

(def ^:private before
  (str "(ns a)\n"
       "(defn f [x]\n"
       "  (let [y (inc x)]\n"
       "    (+ y 1)))\n"
       "(defn g [x] x)"))

(def ^:private on-disk
  {path before})

(defn- with-fixture
  "Run `f` with the file reader bound to `on-disk`."
  [f]
  (binding [dp/*read-file* (fn [p] (get on-disk p))]
    (f)))

(def fixture-events
  "The payloads a projection hands the guard: a Claude Code Edit call and a
   codex apply_patch call, already decoded. Both hunks locate uniquely by
   their context lines in `before`."
  {:claude-edit
   {:guard/phase :pre-tool :guard/harness :claude-code
    :cwd "/w"
    :tool/name "Edit"
    :tool/input {:file_path path
                 :old_string "  (let [y (inc x)]"
                 :new_string "  (let [y (dec x)]"}}
   :apply-patch
   {:guard/phase :pre-tool :guard/harness :codex
    :cwd "/w"
    :tool/name "apply_patch"
    :tool/input {:command (str "*** Begin Patch\n"
                               "*** Update File: src/a.clj\n"
                               "@@\n"
                               " (defn f [x]\n"
                               "-  (let [y (inc x)]\n"
                               "+  (let [y (inc x) z y]\n"
                               "*** End Patch")}}})

(defn preview-with-fixture
  "Preview of the event fixture `label`, with the file reader bound to the
   fixture disk. Subject of the trifecta, so it is a def'd var."
  [label]
  (with-fixture #(dp/preview (get fixture-events label))))

(deftrifecta preview-is-a-unified-diff-or-a-named-reason
  hive-guard.diff-preview-test/preview-with-fixture
  {:golden-path "test/golden/guard/diff-preview.edn"
   :cases       {:claude-edit   :claude-edit
                 :apply-patch   :apply-patch}
   :xf          (fn [p] (select-keys p [:diff :truncated? :files :unavailable]))
   :gen         (gen/elements [:claude-edit :apply-patch])
   :pred        (fn [p] (or (and (string? (:diff p))
                                 (str/includes? (:diff p) "@@ ")
                                 (false? (:truncated? p)))
                            (string? (:unavailable p))))
   :num-tests   40
   :mutations   [["always-unavailable" (fn [l] (dp/preview {:tool/name "Kill" :tool/input (get fixture-events l)}))]
                 ["empty-diff" (fn [_] {:diff "" :truncated? false :files []})]]})

;;; ===========================================================================
;;; Round trip: the diff applied to the old content yields the new content
;;; ===========================================================================

(defn- apply-hunks
  "`before` with the unified-diff hunks of `diff` applied. Throws when a
   context or removed line does not match the old content, so a wrong line
   number or a corrupted hunk fails loudly."
  [before diff]
  (let [old (str/split-lines before)
        body (drop 2 (str/split-lines diff))
        out (loop [lines body idx 0 acc []]
              (if-let [l (first lines)]
                (let [c (subs l 0 1)
                      rest-s (subs l 1)]
                  (case c
                    (" " "-") (do
                                (when-not (= (nth old idx nil) rest-s)
                                  (throw (ex-info "hunk line does not match the old content"
                                                  {:idx idx :want rest-s :got (nth old idx nil)})))
                                (recur (rest lines) (inc idx)
                                       (if (= c " ") (conj acc rest-s) acc)))
                    ("+" "@") (recur (rest lines) idx (if (= c "+") (conj acc rest-s) acc))
                    (recur (rest lines) idx acc)))
                (into acc (drop idx old))))]
    (str/join "\n" out)))

(defn roundtrip-applies
  "True when previewing the Edit of `spec` and applying the diff to its old
   content reproduces the new content. AVAILABILITY IS ASSERTED, not
   short-circuited: an `:unavailable` preview is a FAILURE here, so this
   property cannot pass vacuously when preview breaks."
  [{:keys [before old new]}]
  (binding [dp/*read-file* (fn [p] (when (= p "/w/rt.clj") before))]
    (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                         :tool/name "Edit"
                         :tool/input {:file_path "/w/rt.clj"
                                      :old_string old :new_string new}})]
      (and (string? (:diff p))
           (= (str/replace-first before old new)
              (apply-hunks before (:diff p)))))))

(def gen-lines
  (gen/vector (gen/such-that (complement str/blank?) gen/string-alphanumeric 50) 1 12))

(defspec diff-applied-to-old-content-yields-new-content 80
  (prop/for-all [lines (gen/such-that seq gen-lines)]
    (let [before (str/join "\n" lines)
          old    (first lines)
          new    (str old "!")]
      ;; every generated case has old in the file, so the preview is available
      (roundtrip-applies {:before before :old old :new new}))))

;;; ===========================================================================
;;; The LIVE seam path: evaluate -> apply-mode! -> encode-decision
;;; ===========================================================================

(defrecord RecordingLedger [entries*]
  gl/IGuardLedger
  (record! [_ e] (swap! entries* conj e) nil)
  (tallies [_] (reduce gl/tally gl/empty-tallies @entries*))
  (close! [_] nil))

(def seam-rules
  [{:rule/id :t/ask-edit
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Edit"]}
    :rule/verdict :ask
    :rule/reason "edit needs a yes"}
   {:rule/id :t/deny-edit
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Edit"] :match/input-pattern "secret"}
    :rule/verdict :deny
    :rule/reason "no secret edits"}])

(defn- seam-answer
  "What the live `:guard/decide` seam answers for `event`: the exact sequence
   `hive-knowledge.guard.addon/decide` runs inside hive-guard, then the codex
   projection's `encode-decision` (the harness shape every hook reads)."
  [event]
  (let [g (engine/make-guard [(source/make-inline-source :source/t seam-rules)])
        r (rt/make-runtime {:mode :enforce} {:ledger (->RecordingLedger (atom []))})
        ev (gp/decode-event codex/instance (:raw event))
        decision (rt/apply-mode! r (rt/evaluate r g ev) ev)]
    {:decision decision
     :encoded (gp/encode-decision codex/instance (assoc decision :guard/phase (:guard/phase ev)))}))

(defn- codex-edit-raw [old new]
  {:hook_event_name "PreToolUse" :tool_name "Edit"
   :tool_input {:file_path path :old_string old :new_string new}
   :session_id "s-1" :cwd "/w"})

(deftest the-live-seam-renders-the-diff-without-hive-knowledge-changing
  (with-fixture
    (fn []
      (let [{:keys [decision encoded]}
            (seam-answer {:raw (codex-edit-raw "  (let [y (inc x)]" "  (let [y (dec x)]")})
            reason (get-in encoded [:hookSpecificOutput :permissionDecisionReason])]
        (is (= :ask (:guard/verdict decision)) "the verdict is unchanged")
        (is (string? (get-in decision [:guard/diff-preview :diff]))
            "attach ran on apply-mode!, the path the seam calls")
        (is (= "deny" (get-in encoded [:hookSpecificOutput :permissionDecision]))
            "an ungranted :ask still encodes as a deny in codex")
        (is (str/includes? reason "Diff of the change this call would make:")
            "the encoded operator text carries the diff")
        (is (str/includes? reason "-  (let [y (inc x)]"))
        (is (str/includes? reason "+  (let [y (dec x)]"))))))

(deftest the-live-seam-never-turns-a-refusal-into-an-allow
  (testing "a deny on an edit keeps its verdict and carries the diff"
    (with-fixture
      (fn []
        (let [{:keys [decision]} (seam-answer
                                  {:raw (codex-edit-raw "  (let [y (inc x)]" "  (let [y (dec secret x)]")})]
          (is (= :deny (:guard/verdict decision)))
          (is (string? (get-in decision [:guard/diff-preview :diff]))))))))

;;; ===========================================================================
;;; Secrets: a credential file is never previewed; values are scrubbed
;;; ===========================================================================

(def ^:private aws-credentials
  (str "[default]\n"
       "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
       "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"))

(def ^:private dot-env
  (str "DATABASE_URL=postgres://app:hunter2@db.internal/app\n"
       "API_KEY=sk-live-0123456789abcdef\n"))

(deftest a-credential-file-is-never-previewed
  (binding [dp/*read-file* (fn [p] (cond
                                     (str/includes? p ".aws/credentials") aws-credentials
                                     (str/includes? p ".env") dot-env
                                     :else nil))]
    (testing "~/.aws/credentials"
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/home/u"
                           :tool/name "Edit"
                           :tool/input {:file_path "/home/u/.aws/credentials"
                                        :old_string "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"
                                        :new_string "aws_access_key_id = AKIAIOSFODNN7EXAMPLF"}})]
        (is (string? (:unavailable p)) "the credential file is refused")
        (is (not (str/includes? (pr-str p) "wJalrXUtnFEMI")) "and its content never appears")))
    (testing ".env"
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/srv/app"
                           :tool/name "Edit"
                           :tool/input {:file_path "/srv/app/.env"
                                        :old_string "API_KEY=sk-live-0123456789abcdef"
                                        :new_string "API_KEY=sk-live-ffffffffffffffff"}})]
        (is (string? (:unavailable p)))
        (is (not (str/includes? (pr-str p) "hunter2")))))
    (testing "a credential path is refused through the guard's own predicate"
      (doseq [p ["/home/u/.ssh/id_rsa" "/home/u/.aws/credentials" "/srv/app/.env"
                 "/home/u/.m2/settings.xml" "/etc/ssl/private/site.pem"]]
        (is (dp/credential-file? nil p) p)))
    (testing "an ordinary source path is not a credential"
      (is (not (dp/credential-file? nil "/w/src/a.clj")))
      (is (not (dp/credential-file? nil "/home/u/.ssh/id_rsa.pub"))))))

(deftest credential-values-are-scrubbed-from-any-preview
  (testing "a credential-shaped value in an ordinary file is redacted"
    (binding [dp/*read-file* (fn [p] (when (= p "/w/conf.clj") "x"))]
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                           :tool/name "Write"
                           :tool/input {:file_path "/w/conf.clj"
                                        :content (str "(def cfg {:password \"hunter2\"\n"
                                                      "                 :token \"sk-live-0123456789abcdef\"})\n")}})]
        (is (string? (:diff p)))
        (is (not (str/includes? (:diff p) "hunter2")))
        (is (not (str/includes? (:diff p) "sk-live-0123456789abcdef")))
        (is (str/includes? (:diff p) "REDACTED")))))
  (testing "a private key block is redacted"
    (binding [dp/*read-file* (fn [_] nil)]
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                           :tool/name "Write"
                           :tool/input {:file_path "/w/k.txt"
                                        :content "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\n"}})]
        (is (nil? (:diff p)) "a key block is never previewed at all (F-E)")
        (is (str/includes? (str (:unavailable p)) "private key"))
        (is (not (str/includes? (pr-str p) "MIIabc")))))
    (is (str/includes? (dp/scrub "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----")
                       "PRIVATE KEY REDACTED")
        "scrub still redacts the block, as defence in depth"))
  (testing "a URL with userinfo is redacted"
    (binding [dp/*read-file* (fn [_] nil)]
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                           :tool/name "Write"
                           :tool/input {:file_path "/w/u.txt"
                                        :content "https://feed:hv_live_secret@store.example/x\n"}})]
        (is (str/includes? (:diff p) "REDACTED@"))
        (is (not (str/includes? (:diff p) "hv_live_secret")))))))

;;; ===========================================================================
;;; Bounds, binary, and the Error path
;;; ===========================================================================

(deftest a-file-over-the-read-cap-is-not-previewed
  (binding [dp/*read-file* (fn [_] :too-large)]
    (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                         :tool/name "Edit"
                         :tool/input {:file_path "/w/big.clj"
                                      :old_string "a" :new_string "b"}})]
      (is (string? (:unavailable p)))
      (is (str/includes? (:unavailable p) "larger than")))))

(deftest a-binary-file-is-not-previewed
  (binding [dp/*read-file* (fn [_] :binary)]
    (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                         :tool/name "Edit"
                         :tool/input {:file_path "/w/blob.bin"
                                      :old_string "a" :new_string "b"}})]
      (is (= :binary (some-> (:unavailable p) (str/includes? "binary") (and :binary)))
          "a binary file answers unavailable for that reason"))))

(deftest an-Error-never-turns-a-refusal-or-an-ask-into-an-allow
  (testing "preview catches an Error"
    (let [p (binding [dp/*read-file* (fn [_] (throw (java.lang.OutOfMemoryError. "simulated")))]
              (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/w"
                           :tool/name "Edit"
                           :tool/input {:file_path "/w/a.clj"
                                        :old_string "a" :new_string "b"}}))]
      (is (string? (:unavailable p)) "an Error is caught, not thrown")))
  (testing "attach catches an Error and answers the decision unchanged"
    (binding [dp/*preview* (fn [& _] (throw (java.lang.OutOfMemoryError. "simulated")))]
      (let [d {:guard/verdict :deny :guard/reason "no" :guard/rule-id :t/no}]
        (is (= d (dp/attach d {:tool/name "Edit" :tool/input {:file_path path}}))))))
  (testing "the seam's decision stays a deny and its text still refuses"
    (binding [dp/*preview* (fn [& _] (throw (java.lang.OutOfMemoryError. "simulated")))]
      (let [{:keys [decision encoded]}
            (seam-answer {:raw (codex-edit-raw "x" "secret y")})]
        (is (= :deny (:guard/verdict decision)))
        (is (= "deny" (get-in encoded [:hookSpecificOutput :permissionDecision])))))))

(deftest a-long-diff-is-capped-with-an-explicit-marker
  (binding [dp/*read-file* (fn [_] "")]
    (let [content (str/join "\n" (map #(str "line-" %) (range 500)))
          p (dp/preview {:tool/name "Write" :cwd "/w"
                         :tool/input {:file_path "/w/big.clj" :content content}}
                       200)]
      (is (true? (:truncated? p)))
      (is (str/includes? (:diff p) "diff truncated"))
      (is (re-find #"\d+ more char\(s\) not shown" (:diff p))))))

(deftest the-cap-never-splits-a-surrogate-pair
  (let [s (str (apply str (repeat 20 "a")) "😀" (apply str (repeat 100 "b")))]
    (doseq [cap (range 19 24)]
      (let [cut (#'hive-guard.diff-preview/safe-cut s cap)]
        (is (<= (count cut) cap))
        (is (not (and (pos? (count cut))
                      (Character/isHighSurrogate (.charAt ^String cut (dec (count cut))))))
            (str "cap " cap " left a lone high surrogate"))
        (is (= cut (String. (.getBytes ^String cut java.nio.charset.StandardCharsets/UTF_8)
                            java.nio.charset.StandardCharsets/UTF_8))
            (str "cap " cap " does not round-trip UTF-8"))))))

;;; ===========================================================================
;;; apply_patch resolves a hunk by its context lines, never the first hit
;;; ===========================================================================

(def ^:private dup-file "(a)\nX=1\n(b)\nX=1\n")

(deftest an-apply_patch-hunk-is-located-by-its-context
  (binding [dp/*read-file* (fn [p] (when (= p "/w/dup.txt") dup-file))
            dp/*context-lines* 3]
    (let [p (dp/preview {:cwd "/w" :tool/name "apply_patch"
                         :tool/input {:command (str "*** Begin Patch\n"
                                                    "*** Update File: dup.txt\n"
                                                    "@@\n"
                                                    " (b)\n"
                                                    "-X=1\n"
                                                    "+X=2\n"
                                                    "*** End Patch")}})]
      (is (string? (:diff p)))
      (is (str/includes? (:diff p) " (b)\n-X=1\n+X=2")
          "the hunk lands after (b), where its context is")
      (is (not (str/includes? (:diff p) " (a)\n-X=1\n+X=2"))
          "never at the first X=1 after (a)"))))

(deftest an-ambiguous-or-missing-hunk-is-unavailable
  (testing "ambiguous: the removed block occurs twice with no context to tell them apart"
    (binding [dp/*read-file* (fn [p] (when (= p "/w/dup.txt") dup-file))]
      (let [p (dp/preview {:cwd "/w" :tool/name "apply_patch"
                           :tool/input {:command (str "*** Begin Patch\n"
                                                      "*** Update File: dup.txt\n"
                                                      "@@\n"
                                                      "-X=1\n"
                                                      "+X=2\n"
                                                      "*** End Patch")}})]
        (is (string? (:unavailable p)))
        (is (str/includes? (:unavailable p) "matches 2 places")))))
  (testing "missing: the hunk does not match the file"
    (binding [dp/*read-file* (fn [p] (when (= p "/w/dup.txt") dup-file))]
      (let [p (dp/preview {:cwd "/w" :tool/name "apply_patch"
                           :tool/input {:command (str "*** Begin Patch\n"
                                                      "*** Update File: dup.txt\n"
                                                      "@@\n"
                                                      " (zzz)\n"
                                                      "-X=1\n"
                                                      "+X=2\n"
                                                      "*** End Patch")}})]
        (is (string? (:unavailable p)))
        (is (str/includes? (:unavailable p) "does not match"))))))

;;; ===========================================================================
;;; Totality, never the verdict, the question text
;;; ===========================================================================

(def edit-event (:claude-edit fixture-events))

(deftest attach-never-changes-the-verdict
  (with-fixture
    (fn []
      (let [ask {:guard/verdict :ask :guard/reason "ask first" :guard/rule-id :t/ask
                 :guard/citations ["20260101000000-aaaaaaaa"]}
            out (dp/attach ask edit-event)]
        (is (= (dissoc ask :guard/reason)
               (select-keys out [:guard/verdict :guard/rule-id :guard/citations])))
        (is (str/starts-with? (:guard/reason out) "ask first\n\nDiff of the change")
            "the rule's reason stays the prefix; the diff is appended to it")
        (is (string? (get-in out [:guard/diff-preview :diff])))
        (doseq [v [:allow :warn]]
          (let [d {:guard/verdict v :guard/reason "r"}]
            (is (= d (dp/attach d edit-event))
                "an allow or a warn carries no preview")))
        (is (= ask (dp/attach ask {:guard/phase :pre-tool :guard/harness :mcp
                                   :tool/name "Bash" :tool/input {:command "ls"}}))
            "a non-edit call is returned unchanged")))))

(deftest edit-tool-tolerates-any-tool-name
  (is (dp/edit-tool? "Edit"))
  (is (dp/edit-tool? :edit))
  (is (dp/edit-tool? 'apply_patch))
  (doseq [bad [nil 42 {} [] "Bash" (Object.)]]
    (is (not (dp/edit-tool? bad)) (pr-str bad)))
  (is (= {:guard/verdict :deny :guard/reason "r"}
         (dp/attach {:guard/verdict :deny :guard/reason "r"} {:tool/name 42}))))

(deftest a-preview-that-cannot-be-built-fails-open-with-a-reason
  (testing "old_string absent from the file"
    (with-fixture
      (fn []
        (let [p (dp/preview (assoc-in edit-event [:tool/input :old_string] "not there"))]
          (is (string? (:unavailable p)))
          (is (str/includes? (:unavailable p) "old_string"))))))
  (testing "an unreadable file"
    (binding [dp/*read-file* (fn [_] nil)]
      (is (string? (:unavailable (dp/preview edit-event))))))
  (testing "a write over a file the reader cannot see is still a diff from /dev/null"
    (binding [dp/*read-file* (fn [_] nil)]
      (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code
                           :tool/name "Write" :cwd "/w"
                           :tool/input {:file_path "/w/new.clj" :content "a\nb"}})]
        (is (str/includes? (:diff p) "--- /dev/null"))
        (is (str/includes? (:diff p) "+++ b/w/new.clj")))))
  (testing "a tool with no diff"
    (is (str/includes? (:unavailable (dp/preview {:tool/name "Bash" :tool/input {:command "ls"}}))
                       "Bash"))))

(deftest the-diff-text-rides-on-the-question-and-nowhere-else
  (with-fixture
    (fn []
      (let [ask (dp/attach {:guard/verdict :ask :guard/reason "ask first"
                            :guard/rule-id :t/ask}
                           edit-event)]
        (is (str/starts-with? (vt/refusal-text ask) "REFUSED by the hive guard."))
        (is (str/includes? (vt/refusal-text ask) "Diff of the change"))
        (is (str/includes? (vt/refusal-text ask) "-  (let [y (inc x)]"))
        (is (str/includes? (vt/refusal-text ask) "+  (let [y (dec x)]")))
      (is (= "GUARD — r [:t/w]" (vt/advisory-text {:guard/reason "r" :guard/rule-id :t/w}))))))

(deftest a-failed-preview-still-says-why-in-one-line
  (with-fixture
    (fn []
      (let [t (vt/refusal-text (dp/attach {:guard/verdict :deny :guard/reason "no"
                                           :guard/rule-id :t/no}
                                          (assoc-in edit-event [:tool/input :old_string] "nope")))]
        (is (str/starts-with? t "REFUSED by the hive guard."))
        (is (= 1 (count (re-seq #"Diff preview unavailable:" t))))
        (is (str/includes? t "old_string not found"))))))
