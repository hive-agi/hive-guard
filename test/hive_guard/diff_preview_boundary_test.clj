(ns hive-guard.diff-preview-boundary-test
  "The diff preview through the REAL hook boundary, on a REAL disk.

   Every test here starts from the hook payload as JSON TEXT, parsed the way
   the generated dispatcher parses stdin (`json/parse-stream *in* true`, so
   keys are keywordized snake_case), and runs the exact sequence the live
   `:guard/decide` seam runs (`hive-knowledge.guard.addon/decide`):
   `decode-event` -> `rt/evaluate` -> `rt/apply-mode!` (the production caller
   of `diff-preview/attach`) -> `encode-decision`. For codex the entry is
   `codex/decide-each`, the fan-out the codex dispatcher resolves. No reader
   is rebound: the files are written to a temp dir and read through the
   bounded production reader.

   Fixtures are shaped like live tool inputs: a Claude Code Edit carries
   `file_path`/`old_string`/`new_string`; a codex apply_patch carries its
   `*** Begin Patch` text under `tool_input.command`."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]
            [hive-guard.diff-preview :as dp]
            [hive-guard.projection.codex :as codex]
            [hive-guard.projection.dirge :as dirge]
            [hive-spi.guard.ports :as gp]))

(defrecord NullLedger []
  gl/IGuardLedger
  (record! [_ _] nil)
  (tallies [_] gl/empty-tallies)
  (close! [_] nil))

(def rules
  "Ask before any file edit: the verdict the operator reads a diff for."
  [{:rule/id :t/ask-edit
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Edit" "Write" "MultiEdit"]}
    :rule/verdict :ask
    :rule/reason "edits need a yes"}])

(defn- decide
  "What the live seam answers for the JSON hook payload `json-text` through
   projection `p`: {:decision :encoded}."
  [p json-text]
  (let [raw (json/parse-string json-text true)
        g   (engine/make-guard [(source/make-inline-source :source/t rules)])
        r   (rt/make-runtime {:mode :enforce} {:ledger (->NullLedger)})
        ev  (gp/decode-event p raw)
        d   (rt/apply-mode! r (rt/evaluate r g ev) ev)]
    {:decision d
     :encoded  (gp/encode-decision p (assoc d :guard/phase (:guard/phase ev)))}))

(defn- codex-decide
  "The codex answer for JSON `json-text` through `codex/decide-each`, the
   fan-out the codex dispatcher resolves on the host."
  [json-text]
  (codex/decide-each (fn [raw] (:encoded (decide codex/instance (json/generate-string raw))))
                     (json/parse-string json-text true)))

(defn- reason-of [encoded]
  (get-in encoded [:hookSpecificOutput :permissionDecisionReason]))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-diff" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- spit! [dir rel content]
  (let [f (io/file dir rel)]
    (io/make-parents f)
    (spit f content)
    (str f)))

(defn- claude-edit-json
  "A Claude Code PreToolUse hook payload for an Edit, as the hook receives it."
  [cwd file old new]
  (json/generate-string
   {:session_id "3f1c2a" :transcript_path "/tmp/t.jsonl" :cwd cwd
    :permission_mode "default" :hook_event_name "PreToolUse" :tool_name "Edit"
    :tool_use_id "toolu_01" :tool_input {:file_path file :old_string old :new_string new}}))

(defn- codex-patch-json
  "A codex PreToolUse hook payload for apply_patch, as the hook receives it."
  [cwd patch]
  (json/generate-string
   {:session_id "c-1" :cwd cwd :hook_event_name "PreToolUse" :tool_name "apply_patch"
    :tool_input {:command patch}}))

;;; ===========================================================================
;;; Claude Code's hook contract (dirge speaks it verbatim)
;;; ===========================================================================

(deftest a-claude-code-edit-payload-asks-with-the-diff-in-the-operator-text
  (let [dir  (tmp-dir)
        file (spit! dir "src/a.clj" "(ns a)\n(defn f [x]\n  (inc x))\n")
        {:keys [decision encoded]}
        (decide dirge/instance (claude-edit-json dir file "  (inc x))" "  (dec x))"))
        reason (reason-of encoded)]
    (is (= :ask (:guard/verdict decision)) "the verdict is the rule's")
    (is (str/starts-with? (:guard/reason decision) "edits need a yes")
        "the rule's reason stays the prefix")
    (is (str/includes? (:guard/reason decision) "Diff of the change this call would make:")
        "the diff rides on :guard/reason, which hive-claude's ask-text and the consent request render")
    (is (str/includes? reason "-  (inc x))"))
    (is (str/includes? reason "+  (dec x))"))
    (is (= 1 (count (re-seq #"Diff of the change" reason)))
        "the diff is rendered once, not once per encoder layer")))

;;; ===========================================================================
;;; codex apply_patch: previewed from the patch's own hunks
;;; ===========================================================================

(def ^:private dup-file "(a)\nX=1\n(b)\nX=1\n")

(deftest a-codex-apply_patch-is-placed-by-its-context-lines
  (binding [dp/*context-lines* 3]
    (let [dir  (tmp-dir)
          _    (spit! dir "dup.txt" dup-file)
          out  (codex-decide (codex-patch-json dir (str "*** Begin Patch\n"
                                                        "*** Update File: dup.txt\n"
                                                        "@@\n"
                                                        " (b)\n"
                                                        "-X=1\n"
                                                        "+X=2\n"
                                                        "*** End Patch")))
          reason (reason-of out)]
      (is (= "deny" (get-in out [:hookSpecificOutput :permissionDecision])))
      (is (str/includes? reason " (b)\n-X=1\n+X=2") "the change lands after (b)")
      (is (not (str/includes? reason " (a)\n-X=1\n+X=2")) "never at the first X=1"))))

(deftest a-codex-insertion-only-hunk-shows-only-the-inserted-line
  (let [dir (tmp-dir)
        _   (spit! dir "a.clj" "(ns a)\n(def x 1)\n")
        run #(reason-of (codex-decide (codex-patch-json dir (str "*** Begin Patch\n"
                                                                 "*** Update File: a.clj\n"
                                                                 "@@\n"
                                                                 " (def x 1)\n"
                                                                 "+(def x2 10)\n"
                                                                 "*** End Patch"))))]
    (testing "with context opted in, it lands after its context line"
      (let [reason (binding [dp/*context-lines* 3] (run))]
        (is (str/includes? reason " (def x 1)\n+(def x2 10)"))
        (is (not (str/includes? reason "-(ns a)")) "no untouched line is shown as removed")))
    (testing "by default only the inserted line is shown"
      (let [reason (run)]
        (is (str/includes? reason "+(def x2 10)"))
        (is (not (str/includes? reason " (def x 1)")))
        (is (not (str/includes? reason "-(ns a)")))))))

(deftest a-codex-hunk-with-no-context-into-a-non-empty-file-is-never-guessed
  (let [dir (tmp-dir)
        _   (spit! dir "a.clj" "(ns a)\n(def x 1)\n")
        reason (reason-of (codex-decide (codex-patch-json dir (str "*** Begin Patch\n"
                                                                   "*** Update File: a.clj\n"
                                                                   "@@\n"
                                                                   "+(def x2 10)\n"
                                                                   "*** End Patch"))))]
    (is (str/includes? reason "Diff preview unavailable: the patch hunk has no context lines"))
    (is (not (str/includes? reason "+(def x2 10)\n (ns a)"))
        "the insertion is not shown at the top of the file")))

(deftest a-codex-delete-file-shows-the-removed-content
  (let [dir (tmp-dir)
        _   (spit! dir "gone.clj" "(ns gone)\n(def y 2)\n")
        reason (reason-of (codex-decide (codex-patch-json dir (str "*** Begin Patch\n"
                                                                   "*** Delete File: gone.clj\n"
                                                                   "*** End Patch"))))]
    (is (str/includes? reason "+++ /dev/null"))
    (is (str/includes? reason "-(def y 2)"))
    (is (not (str/includes? reason "changes nothing")))))

(deftest a-multi-file-codex-patch-previews-each-piece-from-its-own-file
  (let [dir (tmp-dir)
        _   (spit! dir "one.clj" "(ns one)\n(def a 1)\n")
        _   (spit! dir "two.clj" "(ns two)\n(def b 1)\n")
        payload (codex-patch-json dir (str "*** Begin Patch\n"
                                           "*** Update File: one.clj\n"
                                           "@@\n"
                                           " (ns one)\n"
                                           "-(def a 1)\n"
                                           "+(def a 2)\n"
                                           "*** Update File: two.clj\n"
                                           "@@\n"
                                           " (ns two)\n"
                                           "-(def b 1)\n"
                                           "+(def b 3)\n"
                                           "*** End Patch"))
        pieces  (codex/split-payload (json/parse-string payload true))
        reasons (mapv #(reason-of (:encoded (decide codex/instance (json/generate-string %)))) pieces)]
    (is (= 2 (count pieces)))
    (is (str/includes? (first reasons) "+(def a 2)"))
    (is (not (str/includes? (first reasons) "(def b 3)")) "piece one shows only its file")
    (is (str/includes? (second reasons) "+(def b 3)"))))

;;; ===========================================================================
;;; Secrets never reach the operator text
;;; ===========================================================================

(deftest no-file-secret-reaches-the-operator-text
  (testing "a key-shaped value in an ordinary source file"
    (let [dir  (tmp-dir)
          file (spit! dir "src/pay.clj" (str "(ns pay)\n"
                                             "(def stripe \"sk_live_51Habcdefghijklmnop\")\n"
                                             "(def gh \"ghp_abcdefghijklmnopqrstuvwxyz0123\")\n"
                                             "(def db \"postgres://app:hunter2@db.internal/app\")\n"
                                             "(def n 1)\n"))
          reason (reason-of (:encoded (decide dirge/instance
                                              (claude-edit-json dir file "(def n 1)" "(def n 2)"))))]
      (is (str/includes? reason "+(def n 2)") "the preview is still built")
      (doseq [s ["sk_live_51Habcdefghijklmnop" "ghp_abcdefghijklmnopqrstuvwxyz0123" "hunter2"]]
        (is (not (str/includes? reason s)) s))))
  (testing "a relative .env Write with no cwd is never read"
    (let [raw  {:hook_event_name "PreToolUse" :tool_name "Write"
                :tool_input {:file_path ".env" :content "SENDGRID_KEY=SG.new\n"}}
          ev   (gp/decode-event dirge/instance (json/parse-string (json/generate-string raw) true))
          p    (dp/preview ev)]
      (is (nil? (:cwd ev)) "the payload carries no cwd")
      (is (str/includes? (str (:unavailable p)) "credentials"))))
  (testing "an UPPER_SNAKE secret assignment written into a source file"
    (let [dir  (tmp-dir)
          file (spit! dir "conf.sh" "export A=1\n")
          reason (reason-of (:encoded (decide dirge/instance
                                              (claude-edit-json dir file "export A=1"
                                                                "export SENDGRID_KEY=SG.abcdefghijklmnopqr.stuvwxyz0123456789"))))]
      (is (not (str/includes? reason "SG.abcdefghijklmnopqr")))
      (is (str/includes? reason "SENDGRID_KEY=REDACTED")))))

;;; ===========================================================================
;;; Bounds and the fail-closed Throwable path
;;; ===========================================================================

(deftest a-nul-past-the-first-page-is-still-binary
  (let [dir  (tmp-dir)
        file (str (io/file dir "blob.dat"))
        _    (with-open [o (io/output-stream file)]
               (.write o (.getBytes (apply str (repeat 9000 "a")) "UTF-8"))
               (.write o (byte-array [0 1 2]))
               (.write o (.getBytes "\ntail\n" "UTF-8")))
        reason (reason-of (:encoded (decide dirge/instance (claude-edit-json dir file "tail" "TAIL"))))]
    (is (str/includes? reason "Diff preview unavailable: the file looks binary"))))

(deftest a-Throwable-in-the-preview-fails-closed
  (let [dir  (tmp-dir)
        file (spit! dir "a.clj" "(ns a)\n")]
    (binding [dp/*preview* (fn [_] (throw (OutOfMemoryError. "simulated")))]
      (let [{:keys [decision encoded]}
            (decide dirge/instance (claude-edit-json dir file "(ns a)" "(ns b)"))]
        (is (= :ask (:guard/verdict decision)) "the ask still asks")
        (is (= "edits need a yes" (:guard/reason decision)) "no preview, the reason unchanged")
        (is (nil? (:guard/diff-preview decision)))
        (is (= "deny" (get-in encoded [:hookSpecificOutput :permissionDecision]))
            "never an allow")))))
