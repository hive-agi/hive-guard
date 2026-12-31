(ns hive-guard.core.pred.temp-cleanup-test
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.examples :as gx]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.temp-cleanup :as tc]))

(defn- event [tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :tool/name tool :tool/input input})

(deftest creation-and-cleanup-markers
  (testing "creation is seen in every language the rule names"
    (doseq [s ["(Files/createTempDirectory \"p\" (make-array FileAttribute 0))"
               "(File/createTempFile \"a\" \".b\")"
               "(fs/create-temp-dir)"
               "d = tempfile.mkdtemp()"
               "fs.mkdtempSync(prefix)"
               "dir, _ := os.MkdirTemp(\"\", \"x\")"
               "dir=$(mktemp -d)"]]
      (is (tc/creates-temp? s) s)))
  (testing "cleanup is seen"
    (doseq [s ["(finally (fs/delete-tree d))"
               "(.deleteOnExit f)"
               "(fs/with-temp-dir [d {}] (f d))"
               "with tempfile.TemporaryDirectory() as d:"
               "defer os.RemoveAll(dir)"
               "trap 'rm -rf \"$dir\"' EXIT"]]
      (is (tc/cleans-up? s) s)))
  (testing "plain code is neither"
    (is (not (tc/creates-temp? "(ns a.core)")))
    (is (not (tc/cleans-up? "(ns a.core)")))
    (is (not (tc/cleans-up? nil)))))

(deftest only-added-creations-are-judged
  (let [legacy "(ns a.b-test)\n(defn- t [] (Files/createTempDirectory \"a\" attrs))\n"
        read   (constantly legacy)]
    (testing "a legacy leak the write does not touch is not this write's warning"
      (is (not (tc/leaks-temp? {:old_string "(ns a.b-test)" :new_string "(ns a.b-test (:require [x]))"}
                               "/x/a_test.clj" read))))
    (testing "adding a second creation without cleanup warns"
      (is (tc/leaks-temp? {:old_string legacy
                           :new_string (str legacy "(defn- u [] (fs/create-temp-dir))\n")}
                          "/x/a_test.clj" read)))
    (testing "adding the cleanup next to a creation passes"
      (is (not (tc/leaks-temp? {:old_string legacy
                                :new_string (str legacy "(defn- u [] (let [d (fs/create-temp-dir)] (fs/delete-tree d)))\n")}
                               "/x/a_test.clj" read))))
    (testing "a form tool's new_body is judged against the file it joins"
      (is (tc/leaks-temp? {:new_body "(defn- u [] (fs/create-temp-dir))"} "/x/a_test.clj" read))
      (is (not (tc/leaks-temp? {:new_body "(defn- u [] (fs/create-temp-dir))"}
                               "/x/a_test.clj"
                               (constantly "(use-fixtures :each (fn [f] (f) (fs/delete-tree root)))")))))
    (testing "carto find-replace's find/replace pair"
      (is (tc/leaks-temp? {:find "(defn- t" :replace "(fs/create-temp-dir) (defn- t"}
                          "/x/b_test.clj" (constantly "(defn- t [] 1)"))))))

(deftest the-predicate-judges-only-source
  (let [p tc/pred-temp-without-cleanup
        leak "(let [d (fs/create-temp-dir)] d)"]
    (is (p (event "Write" {:file_path "/nonexistent/a/b_test.clj" :content leak}) {}))
    (is (p (event "Write" {:file_path "/nonexistent/a/run" :content "d=$(mktemp -d)"}) {}))
    (doseq [path ["/nonexistent/a/README.md" "/nonexistent/a/rules.edn" "/nonexistent/a/notes.txt"]]
      (is (not (p (event "Write" {:file_path path :content leak}) {})) path))
    (testing "total"
      (is (false? (p {} {})))
      (is (false? (p (event "Write" "not a map") {})))
      (is (false? (p (event "Write" {:content leak}) {}))))))

(def rules
  (edn/read-string (slurp (io/resource "hive_guard/rules/temp_cleanup.edn"))))

(deftest the-rule-block-holds-its-own-examples
  (tc/register-preds!)
  (is (contains? (set (match/registered-preds)) :pred/temp-without-cleanup))
  (let [report (gx/audit rules)]
    (is (= #{:guard/temp-without-cleanup} (set (map :rule/id rules))))
    (is (= [:warn] (mapv :rule/verdict rules)))
    (is (= [] (:failed report)) (pr-str (remove #(= :ok (:status %)) (:results report))))))
