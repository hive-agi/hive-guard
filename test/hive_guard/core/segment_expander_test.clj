;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.segment-expander-test
  "Contract tests for the segment-expander port: the segments a command runs
   that its own text does not spell reach every argv, read and write check."
  (:require [clojure.test :refer [deftest is testing use-fixtures]]
            [hive-guard.core.match :as gm]))

(def ^:private scripts
  {"scan.sh"   [["find" "/x" "-name" "target"] ["du" "-s" "/x/target"]]
   "commit.sh" [["git" "add" "-A"] ["tee" "src/a.clj"]]})

(defn- script-expander
  "Stub expander: the segments of the script a `bash FILE` segment names."
  [_command segments]
  (mapcat (fn [[head file]] (when (= "bash" head) (get scripts file))) segments))

(use-fixtures :each
  (fn [f]
    (try (f)
         (finally
           (doseq [k (gm/registered-segment-expanders)]
             (gm/unregister-segment-expander! k))))))

(deftest no-expander-leaves-segments-as-they-were
  (is (= #{} (gm/registered-segment-expanders)))
  (is (= [["bash" "commit.sh"]] (gm/command-segments "bash commit.sh")))
  (is (not (gm/argv-match? "bash commit.sh" ["git" "add" "-A"]))))

(deftest an-expander-adds-the-segments-a-script-runs
  (gm/register-segment-expander! :test/script script-expander)
  (is (= #{:test/script} (gm/registered-segment-expanders)))
  (testing "argv checks see through the script"
    (is (gm/argv-match? "bash commit.sh" ["git" "add" "-A"]))
    (is (gm/argv-match? "cd /r && bash commit.sh" ["git" "add" "-A"]))
    (is (not (gm/argv-match? "bash scan.sh" ["git" "add" "-A"]))))
  (testing "write checks see through the script"
    (is (some #{"src/a.clj"} (gm/write-targets "bash commit.sh")))
    (is (not (some #{"src/a.clj"} (gm/write-targets "bash scan.sh")))))
  (testing "the command's own segments stay first and intact"
    (is (= ["bash" "scan.sh"] (first (gm/command-segments "bash scan.sh"))))
    (is (= 3 (count (gm/command-segments "bash scan.sh"))))))

(deftest a-rule-with-a-textual-prefilter-sees-the-script
  (gm/register-builtin-preds!)
  (let [rule  {:rule/id    :test/no-git-add-all
               :rule/match {:match/tool          ["Bash" "mcp__hive__bash"]
                            :match/input-pattern "git\\s+add"
                            :match/pred          :pred/argv-match
                            :match/argv          ["git" "add" "(-A|--all|-u|\\.)"]}}
        event (fn [command] {:guard/phase :pre-tool
                             :tool/name   "mcp__hive__bash"
                             :tool/input  {:command command}})]
    (testing "without an expander the script hides the command from the pre-filter"
      (is (not (gm/matches? rule (event "bash commit.sh")))))
    (gm/register-segment-expander! :test/script script-expander)
    (testing "with one, the rule fires on the script"
      (is (gm/matches? rule (event "bash commit.sh")))
      (is (gm/matches? rule (event "cd /r && bash commit.sh"))))
    (testing "and still not on a script that runs no git"
      (is (not (gm/matches? rule (event "bash scan.sh")))))
    (testing "an inline command is judged as before"
      (is (gm/matches? rule (event "git add -A")))
      (is (not (gm/matches? rule (event "echo 'git add -A'")))))))

(deftest an-expander-sees-the-event-s-directory
  (gm/register-builtin-preds!)
  (let [seen  (atom [])
        rule  {:rule/id    :test/no-git-add-all
               :rule/match {:match/tool ["Bash" "mcp__hive__bash"]
                            :match/pred :pred/argv-match
                            :match/argv ["git" "add" "-A"]}}
        event (fn [input extra] (merge {:guard/phase :pre-tool
                                        :tool/name   "mcp__hive__bash"
                                        :tool/input  input}
                                       extra))]
    (gm/register-segment-expander! :test/cwd (fn [_ _] (swap! seen conj gm/*cwd*) []))
    (testing "hive bash's working_directory wins"
      (gm/matches? rule (event {:command "bash x.sh" :working_directory "/srv/w"} {:cwd "/srv/s"}))
      (is (= "/srv/w" (last @seen))))
    (testing "then the caller's cwd, then the hook's session directory"
      (gm/matches? rule (event {:command "bash x.sh" :_caller_cwd "/srv/c"} {:cwd "/srv/s"}))
      (is (= "/srv/c" (last @seen)))
      (gm/matches? rule (event {"command" "bash x.sh"} {:cwd "/srv/s"}))
      (is (= "/srv/s" (last @seen))))
    (testing "unknown is nil, and the binding does not outlive the match"
      (gm/matches? rule (event {:command "bash x.sh" :working_directory "  "} {}))
      (is (nil? (last @seen)))
      (is (nil? gm/*cwd*)))))

(deftest a-faulty-expander-contributes-nothing
  (gm/register-segment-expander! :test/throws (fn [_ _] (throw (ex-info "boom" {}))))
  (gm/register-segment-expander! :test/garbage (fn [_ _] [nil "git" [] [:git "add"] ["ok" "seg"]]))
  (is (= [["bash" "scan.sh"] ["ok" "seg"]] (gm/command-segments "bash scan.sh"))))

(deftest unregistering-removes-the-contribution
  (gm/register-segment-expander! :test/script script-expander)
  (gm/unregister-segment-expander! :test/script)
  (is (not (gm/argv-match? "bash commit.sh" ["git" "add" "-A"]))))
