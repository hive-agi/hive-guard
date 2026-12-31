(ns hive-guard.wip-cap-test
  "The WIP worktree cap: unset, below, at and above the cap, over the
   enricher with stub ports, the pure predicate, and the rule's own examples
   through the engine."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as gm]
            [hive-guard.wip-cap :as wc]))

(gm/register-pred! wc/pred-key wc/pred-worktree-cap-reached)

(def ^:private add-ev
  {:guard/phase :pre-tool :guard/harness :claude-code
   :tool/name "Bash" :tool/input {:command "git -C /r/repo worktree add -b feat/x /r/wt/x"}})

(defn- ports [cap n]
  {:cap (constantly cap)
   :worktrees (fn [dir] {:repo dir :count n})})

(defn- warns? [cap n]
  (let [ev (wc/enrich add-ev (ports cap n))]
    (wc/pred-worktree-cap-reached ev {})))

(deftest the-four-cap-cases
  (testing "unset cap: no warning, nothing attached, the repository is not even counted"
    (let [counted (atom 0)
          ev (wc/enrich add-ev {:cap (constantly nil)
                                :worktrees (fn [d] (swap! counted inc) {:repo d :count 99})})]
      (is (= add-ev ev))
      (is (zero? @counted))
      (is (not (wc/pred-worktree-cap-reached ev {})))))
  (testing "below the cap"
    (is (not (warns? 3 2))))
  (testing "at the cap: warns, because the new worktree would exceed it"
    (is (warns? 3 3)))
  (testing "above the cap"
    (is (warns? 3 5))))

(deftest the-detail-names-repository-count-cap-and-listing-command
  (let [d (get-in (wc/enrich add-ev (ports 3 4)) [:guard/details wc/rule-id])]
    (is (str/includes? d "/r/repo"))
    (is (str/includes? d "4 linked worktree"))
    (is (str/includes? d "is 3"))
    (is (str/includes? d "worktree list"))))

(deftest only-a-creation-is-judged
  (is (= ["/r/repo"] (wc/creation-dirs add-ev)))
  (is (= ["/home/u/r"] (wc/creation-dirs {:tool/name "Bash" :tool/input {:command "cd /home/u && cd r && git worktree add ../x"}})))
  (is (= [] (wc/creation-dirs {:tool/name "Bash" :tool/input {:command "git worktree list"}})))
  (is (= ["/r/repo"] (wc/creation-dirs {:tool/name "mcp__hive__git"
                                         :tool/input {:command "ship worktree enter" :directory "/r" :repo "repo"}})))
  (is (= [] (wc/creation-dirs {:tool/name "mcp__hive__git" :tool/input {:command "ship worktree list" :directory "/r"}})))
  (is (= ["/r/repo"] (wc/creation-dirs {:tool/name "EnterWorktree" :tool/input {} :cwd "/r/repo"})))
  (is (= [] (wc/creation-dirs {:tool/name "EnterWorktree" :tool/input {:path "/r/wt/x"} :cwd "/r/repo"}))))

(defn- shell-dirs [command]
  (wc/creation-dirs {:tool/name "Bash" :tool/input {:command command :working_directory "/r/cwd"}}))

(deftest wrapped-subshelled-and-git-dir-creations-are-found
  (testing "wrapper prefixes"
    (is (= ["/r/repo"] (shell-dirs "sudo git -C /r/repo worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "sudo -u ops git -C /r/repo worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "env A=1 B=2 git -C /r/repo worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "A=1 git -C /r/repo worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "timeout 30 git -C /r/repo worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "timeout -s KILL 30 /usr/bin/git -C /r/repo worktree add /r/wt/x"))))
  (testing "a subshell, and its cd does not leak out of it"
    (is (= ["/r/repo"] (shell-dirs "(cd /r/repo && git worktree add ../wt/x)")))
    (is (= ["/r/repo" "/r/cwd"]
           (shell-dirs "( cd /r/repo; git worktree add ../wt/x ); git worktree add /r/wt/y")))
    (is (= ["/r/repo"] (shell-dirs "{ cd /r/repo; git worktree add ../wt/x; }"))))
  (testing "--git-dir names the repository"
    (is (= ["/r/repo"] (shell-dirs "git --git-dir=/r/repo/.git worktree add /r/wt/x")))
    (is (= ["/r/repo"] (shell-dirs "git --git-dir /r/repo/.git worktree add /r/wt/x")))
    (is (= ["/r/bare.git"] (shell-dirs "git --git-dir=/r/bare.git worktree add /r/wt/x"))))
  (testing "carto worktree-enter"
    (is (= ["/r/repo"] (wc/creation-dirs {:tool/name "mcp__hive__carto"
                                         :tool/input {:command "worktree-enter" :workspace "/r" :repo "repo"}})))
    (is (= [] (wc/creation-dirs {:tool/name "mcp__hive__carto"
                                 :tool/input {:command "worktree-list" :workspace "/r"}})))))

(deftest help-and-path-less-adds-create-nothing
  (is (= [] (shell-dirs "git worktree add --help")))
  (is (= [] (shell-dirs "git worktree add -h")))
  (is (= [] (shell-dirs "git worktree add")))
  (is (= [] (shell-dirs "git worktree add -b feat/x")))
  (is (= ["/r/cwd"] (shell-dirs "git worktree add -b feat/x ../wt/x")))
  (is (= ["/r/cwd"] (shell-dirs "git worktree add --detach ../wt/x"))))

(deftest a-failing-port-never-blocks
  (is (= add-ev (wc/enrich add-ev {:cap (fn [] (throw (ex-info "x" {}))) :worktrees (constantly nil)})))
  (is (= add-ev (wc/enrich add-ev {:cap (constantly 3) :worktrees (constantly nil)}))))

(deftest porcelain-counts
  (let [s "worktree /r/repo\nHEAD a\nbranch refs/heads/main\n\nworktree /r/wt/x\nHEAD b\n\nworktree /r/wt/y\nHEAD c\n"]
    (is (= 2 (wc/linked-count s)))
    (is (= "/r/repo" (wc/main-checkout-of s)))
    (is (= 0 (wc/linked-count "")))))

(def ^:private rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/wip_cap.edn"))))

(deftest the-rule-warns-and-holds-its-examples
  (let [r (first rules)]
    (is (= :warn (:rule/verdict r)))
    (is (= [] (gx/check-examples r)))))

(deftest the-engine-warns-with-the-detail-and-never-denies
  (let [r  (first rules)
        ev (wc/enrich add-ev (ports 3 3))
        d  (engine/rule->decision r ev)]
    (is (= :warn (:guard/verdict d)))
    (is (str/includes? (:guard/reason d) "/r/repo"))))

(deftest install-registers-through-the-seams
  (let [calls (atom [])]
    (is (= {:pred? true :enricher? true}
           (wc/install! (fn [sym] (fn [& args] (swap! calls conj [sym (first args)]))))))
    (is (= #{['hive-guard.core.match/register-pred! wc/pred-key]
             ['hive-knowledge.guard.addon/register-enricher! wc/enricher-key]}
           (set @calls)))))

(deftest uninstall-removes-the-enricher-only
  (let [calls (atom [])]
    (is (nil? (wc/uninstall! (fn [sym] (fn [& args] (swap! calls conj [sym (first args)]))))))
    (is (= [['hive-knowledge.guard.addon/unregister-enricher! wc/enricher-key]] @calls)))
  (testing "absent host and a throwing seam are both total"
    (is (nil? (wc/uninstall! (constantly nil))))
    (is (nil? (wc/uninstall! (fn [_] (fn [& _] (throw (ex-info "x" {})))))))))

(deftest a-directory-outside-any-repository-answers-nil-promptly
  (let [t0 (System/nanoTime)]
    (is (nil? (wc/git-worktrees (System/getProperty "java.io.tmpdir"))))
    (is (< (quot (- (System/nanoTime) t0) 1000000) 2500))))
