(ns hive-guard.core.pred.md-index-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.md-index :as md]))

(defn- event [tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :tool/name tool :tool/input input})

(defn- temp-md-with [name text]
  (let [dir (doto (java.io.File/createTempFile "md-index" "") (.delete) (.mkdirs) (.deleteOnExit))
        f   (doto (io/file dir name) (.deleteOnExit))]
    (spit f text)
    (.getPath f)))

(deftest index-lines-are-pointers-and-nothing-else
  (testing "pointers pass"
    (doseq [l ["" "   " "# Index" "## Auth"
               "- [Auth flow](auth.md) - token expiry"
               "* [[deploy-steps]]"
               "1. Resume: `memory query tags=[\"resume-state\"]`"
               "- see 20260529133309-1805d6d4"
               "+ id=20260529133309-1805d6d4"]]
      (is (md/index-line? l) (pr-str l))))
  (testing "content fails"
    (doseq [l ["The DB listens on 5432."
               "- a plain bullet with no pointer"
               "```bash" "| a | b |"
               (str "- [x](y.md) " (apply str (repeat 200 "z")))
               (str "# " (apply str (repeat 90 "h")))
               "#nospace"
               "- 2026052913330-1805d6d4 is one digit short"]]
      (is (not (md/index-line? l)) (pr-str l)))))

(deftest memory-ids-are-exact
  (is (md/memory-id? "20260529133309-1805d6d4"))
  (is (not (md/memory-id? "20260529133309-1805D6D4")))
  (is (not (md/memory-id? "2026052913330x-1805d6d4"))))

(deftest only-added-lines-are-judged
  (let [legacy "Legacy prose that predates the guard.\n- [a](a.md)\n"
        read   (constantly legacy)]
    (testing "removing content passes"
      (is (empty? (md/content-lines {:old_string "Legacy prose that predates the guard.\n" :new_string ""}
                                    "/x/MEMORY.md" read))))
    (testing "adding a pointer next to legacy content passes"
      (is (empty? (md/content-lines {:old_string "- [a](a.md)" :new_string "- [a](a.md)\n- [b](b.md)"}
                                    "/x/MEMORY.md" read))))
    (testing "adding content fails, and only the added line is named"
      (is (= ["New fact."]
             (md/content-lines {:old_string "- [a](a.md)" :new_string "- [a](a.md)\nNew fact."}
                               "/x/MEMORY.md" read))))
    (testing "MultiEdit edits apply in order"
      (is (= ["two"]
             (md/content-lines {:edits [{:old_string "- [a](a.md)" :new_string "one"}
                                        {:old_string "one" :new_string "two"}]}
                               "/x/MEMORY.md" read))))
    (testing "replace_all"
      (is (= "b b" (md/resulting-text {:old_string "a" :new_string "b" :replace_all true} "a a"))))))

(deftest the-predicate-reads-the-real-file-and-only-judges-agent-md
  (let [p    md/pred-md-content-write
        path (temp-md-with "CLAUDE.md" "Old prose.\n")]
    (is (not (p (event "Edit" {:file_path path :old_string "Old prose.\n" :new_string ""}) {})))
    (is (p (event "Edit" {:file_path path :old_string "Old prose." :new_string "New prose."}) {}))
    (is (not (p (event "Write" {:file_path "/p/README.md" :content "prose"}) {})))
    (is (p (event "Write" {:file_path "/p/memory.MD" :content "prose"}) {}))
    (testing ":match/md-names narrows the judged files"
      (is (not (p (event "Write" {:file_path "/p/CLAUDE.md" :content "prose"})
                  {:match/md-names #{"memory.md"}}))))
    (testing "total"
      (is (false? (p {} {})))
      (is (false? (p (event "Write" "not a map") {})))
      (is (false? (p (event "Write" {:content "prose"}) {}))))))

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/md_index.edn"))))

(deftest the-rule-block-holds-its-own-examples
  (md/register-preds!)
  (is (contains? (set (match/registered-preds)) :pred/md-content-write))
  (let [report (gx/audit rules)]
    (is (= #{:guard/agent-md-index-only :guard/no-shell-write-to-agent-md}
           (set (map :rule/id rules))))
    (is (= [] (:failed report)) (pr-str (remove #(= :ok (:status %)) (:results report))))))
