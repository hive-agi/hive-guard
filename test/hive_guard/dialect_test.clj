(ns hive-guard.dialect-test
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.dialect :as dialect]
            [hive-guard.projection.codex :as codex]
            [hive-guard.projection.kimi :as kimi]
            [hive-guard.projection.opencode :as opencode]
            [hive-spi.guard.ports :as gp]))

(def src "/w/src/a.clj")

(def patch
  (str "*** Begin Patch\n"
       "*** Add File: src/new.clj\n"
       "+(ns new)\n"
       "*** Update File: " src "\n"
       "@@ (defn f\n"
       "-  :old\n"
       "+  :new\n"
       "   :ctx\n"
       "*** Delete File: README.md\n"
       "*** End Patch"))

(defn- codex-raw [tool input]
  {:hook_event_name "PreToolUse" :tool_name tool :tool_input input
   :session_id "s" :cwd "/w" :turn_id "t" :tool_use_id "u"
   :model "m" :permission_mode "default" :transcript_path nil})

(deftest patch-ops-reads-every-header-kind
  (is (= [{:op :add :path "src/new.clj" :added "(ns new)" :removed ""}
          {:op :update :path src :added "  :new" :removed "  :old"}
          {:op :delete :path "README.md" :added "" :removed ""}]
         (dialect/patch-ops patch)))
  (is (= [] (dialect/patch-ops nil)))
  (is (= [] (dialect/patch-ops "no headers here"))))

(deftest a-rename-is-an-edit-plus-a-write-of-the-destination
  (is (= [{:tool_name "Edit" :tool_input {:file_path "/w/a.clj" :old_string "x" :new_string "y"}}
          {:tool_name "Write" :tool_input {:file_path "/w/b.clj" :content "y"}}]
         (dialect/patch->calls "/w" "*** Update File: a.clj\n*** Move to: b.clj\n-x\n+y"))))

(deftest relative-patch-paths-resolve-against-cwd
  (is (= ["/w/src/new.clj" src "/w/README.md"]
         (map (comp :file_path :tool_input) (dialect/patch->calls "/w" patch)))))

(deftest aliasing-only-adds
  (is (= {:path "p" :file_path "p"} (dialect/path-keyed-input "Edit" {:path "p"})))
  (is (= {:path "p" :file_path "keep"} (dialect/path-keyed-input "Edit" {:path "p" :file_path "keep"})))
  (is (= {:path "d"} (dialect/path-keyed-input "Grep" {:path "d"})))
  (is (= {:filePath "f" :file_path "f" :command "c"}
         (dialect/snake-keys {:filePath "f" :command "c"}))))

(deftest kimi-file-input-reaches-the-file-path-rules
  ;; kimi-code 2.0 serializes Edit/Write/Read with :path, as its session
  ;; transcripts show.
  (let [ev (gp/decode-event kimi/instance
                            {:hook_event_name "PreToolUse" :tool_name "Edit"
                             :tool_input {:path src :old_string "a" :new_string "b"}
                             :session_id "s"})]
    (is (= src (get-in ev [:tool/input :file_path])))
    (is (= src (get-in ev [:tool/input :path])))))

(deftest opencode-camel-input-reaches-the-snake-rules
  (let [ev (gp/decode-event opencode/instance
                            {:hook_event_name "PreToolUse" :tool_name "edit"
                             :tool_input {:filePath src :oldString "a" :newString "b"}
                             :session_id "s"})]
    (is (= src (get-in ev [:tool/input :file_path])))
    (is (= "b" (get-in ev [:tool/input :new_string])))))

(deftest codex-reads-its-measured-snake-case-input
  ;; The key set of codex-cli 0.155.1's pre-tool-use.command.input schema.
  (let [ev (gp/decode-event codex/instance (codex-raw "Bash" {:command "ls"}))]
    (is (= "Bash" (:tool/name ev)))
    (is (= {:command "ls"} (:tool/input ev)))
    (is (= "s" (:session/id ev)))
    (is (= "/w" (:cwd ev)))))

(deftest a-single-file-patch-decodes-as-the-call-it-amounts-to
  (let [ev (gp/decode-event codex/instance
                            (codex-raw "apply_patch" {:command (str "*** Update File: " src "\n-a\n+b")}))]
    (is (= "Edit" (:tool/name ev)))
    (is (= {:file_path src :old_string "a" :new_string "b"} (:tool/input ev)))))

(deftest a-multi-file-patch-refuses-to-decode-as-one-call
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"split-payload"
        (gp/decode-event codex/instance (codex-raw "apply_patch" {:command patch})))))

(deftest split-payload-is-one-piece-per-file
  (let [pieces (codex/split-payload (codex-raw "apply_patch" {:command patch}))]
    (is (= ["Write" "Edit" "Edit"] (map :tool_name pieces)))
    (is (every? #(= "s" (:session_id %)) pieces))
    (is (every? #(some? (gp/decode-event codex/instance %)) pieces)))
  (let [bash (codex-raw "Bash" {:command "ls"})]
    (is (= [bash] (codex/split-payload bash)))))

(defn- recording-decide
  "A stub seam: answers per file from `by-path`, records what it was asked."
  [by-path calls]
  (fn [raw]
    (swap! calls conj raw)
    (get by-path (get-in raw [:tool_input :file_path]) {})))

(def deny-out
  {:hookSpecificOutput {:hookEventName "PreToolUse" :permissionDecision "deny"
                        :permissionDecisionReason "no"}})

(defn- warn-out [s]
  {:hookSpecificOutput {:hookEventName "PreToolUse" :additionalContext s}})

(deftest decide-each-judges-every-file-and-a-deny-anywhere-wins
  (let [calls (atom [])
        out   (codex/decide-each (recording-decide {src deny-out
                                                     "/w/README.md" (warn-out "w")}
                                                    calls)
                                 (codex-raw "apply_patch" {:command patch}))]
    (is (= deny-out out))
    (is (= 3 (count @calls)))))

(deftest decide-each-folds-advisories-and-reports-a-gap
  (testing "advisories join, deduplicated"
    (is (= (warn-out "a\n\nb")
           (codex/fold-outputs [(warn-out "a") {} (warn-out "b") (warn-out "a")]))))
  (testing "an unjudged piece is not reported as judged"
    (is (= :no-guard
           (:guard/gap (codex/fold-outputs [(warn-out "a") {:guard/gap :no-guard}])))))
  (testing "a deny still outranks a gap"
    (is (= deny-out (codex/fold-outputs [{:guard/gap :no-guard} deny-out]))))
  (testing "all silent is silent"
    (is (= {} (codex/fold-outputs [{} {}])))))

(deftest the-codex-dispatcher-fans-out-and-falls-back-to-the-seam
  (let [s (codex/dispatcher-script "p")]
    (is (re-find #"requiring-resolve 'hive-guard.projection.codex/decide-each" s))
    (is (re-find #"\(into \{\} \(d# :codex '~payload\)\)" s))))
