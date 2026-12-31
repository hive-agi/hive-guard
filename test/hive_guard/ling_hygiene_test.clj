;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.ling-hygiene-test
  "The ling tool-hygiene rules (resources/hive_guard/rules/ling_hygiene.edn)
   and their predicates: what a ling's shell read, raw Clojure edit, leading
   cd and covered git verb resolve to, that each rule honours its examples,
   and that a coordinator or harness session is never judged."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as gm]
            [hive-guard.core.source :as source]
            [hive-guard.ling-hygiene :as lh]
            [hive-guard.preds :as preds]
            [hive-spi.guard.ports :as gp]
            [hive-spi.guard.rule :as gr]))

(preds/register-all! gm/register-pred!)

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/ling_hygiene.edn"))))

(deftest every-rule-is-valid-and-honours-its-examples
  (is (= 4 (count rules)))
  (is (every? gr/valid? rules))
  (let [report (gx/audit rules)]
    (is (= [] (:failed report)) (pr-str (mapcat :failures (:results report))))
    (is (= [] (:unexampled report)))))

(deftest every-reason-names-the-replacement-call
  (let [by-id (into {} (map (juxt :rule/id :rule/reason)) rules)]
    (is (re-find #"read_form file=" (by-id :guard/ling-no-shell-file-read)))
    (is (re-find #"fs command=read" (by-id :guard/ling-no-shell-file-read)))
    (is (re-find #"write_form file=" (by-id :guard/ling-no-raw-clojure-edit)))
    (is (re-find #"bash cwd=" (by-id :guard/ling-shell-leading-cd)))
    (is (re-find #"git command=status" (by-id :guard/ling-shell-git-covered)))))

(defn- are-nil [cmds]
  (doseq [c cmds] (is (nil? (lh/file-read-paths c)) c)))

(deftest file-read-paths-separates-a-read-from-a-commands-output
  (testing "reads, searches and listings"
    (is (= ["src/a.clj"] (lh/file-read-paths "cat src/a.clj")))
    (is (= ["src/a.clj"] (lh/file-read-paths "cd /x && sed -n 1,40p src/a.clj")))
    (is (= ["a.md"] (lh/file-read-paths "grep -n x a.md | head")))
    (is (= ["src"] (lh/file-read-paths "grep -rn foo src")))
    (is (= ["."] (lh/file-read-paths "rg foo")))
    (is (= ["src"] (lh/file-read-paths "find src -name '*.clj'")))
    (is (= ["."] (lh/file-read-paths "ls"))))
  (testing "not a file read"
    (are-nil ["make test 2>&1 | tail -25" "kubectl logs x | grep err" "cat a.md > b.md"
              "sed -i s/a/b/ x.clj" "find . -delete" "echo hi" "wc -l a.md" "cd /x"
              "grep foo" "git status"])))

(deftest leading-cd-and-git-verbs
  (is (lh/leading-cd? "cd /x && make"))
  (is (lh/leading-cd? "cd /x; make"))
  (is (not (lh/leading-cd? "cd /x")))
  (is (not (lh/leading-cd? "make -C /x")))
  (is (= ["status"] (lh/covered-git-verbs "git status")))
  (is (= ["diff"] (lh/covered-git-verbs "git -C /r diff --stat")))
  (is (= ["add" "commit"] (lh/covered-git-verbs "cd /r && git add a && git commit -m x")))
  (is (= [] (lh/covered-git-verbs "git rev-parse HEAD")))
  (is (= [] (lh/covered-git-verbs "echo 'git status'"))))

(deftest a-broken-clojure-file-is-left-to-a-raw-edit
  (let [f (java.io.File/createTempFile "ling-hygiene" ".clj")]
    (try
      (spit f "(ns ok)\n(defn a [] 1)\n")
      (is (lh/parses? (str f)))
      (spit f "(ns broken)\n(defn a [] (\n")
      (is (not (lh/parses? (str f))))
      (finally (.delete f)))))

(defn- guard [] (doto (engine/make-guard [(source/make-inline-source :source/ling-hygiene rules)])
                  (gp/refresh!)))

(defn- verdict [g event]
  (let [d (gp/evaluate g (merge {:guard/phase :pre-tool :guard/harness :mcp} event))]
    [(:guard/verdict d) (:guard/rule-id d)]))

(deftest only-a-ling-is-judged
  (let [g   (guard)
        cat {:tool/name "bash" :tool/input {:command "cat src/a.clj"}}]
    (is (= [:deny :guard/ling-no-shell-file-read] (verdict g (assoc cat :agent/kind :ling))))
    (testing "a coordinator, a human session and an unresolved caller are not judged"
      (is (= :allow (first (verdict g (assoc cat :agent/kind :coordinator)))))
      (is (= :allow (first (verdict g (assoc cat :agent/kind :human-session)))))
      (is (= :allow (first (verdict g cat))))
      (is (= :allow (first (verdict g {:tool/name "Bash" :tool/input {:command "cat src/a.clj"}
                                       :guard/harness :claude-code})))))))
