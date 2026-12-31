(ns hive-guard.carto-create-test
  "`:pred/carto-creates-path` against stubbed ports: carto presence and path
   existence are bound per test, never redefined."
  (:require [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.carto-create :as cc]
            [hive-guard.preds :as preds]))

(defn- write-event [tool input]
  {:event/phase :pre-tool :tool/name tool :tool/input input})

(defn- judge
  ([event] (judge event {}))
  ([event spec & {:keys [loaded? existing in-project?] :or {loaded? true existing #{} in-project? true}}]
   (binding [cc/*carto-loaded?*   (constantly loaded?)
             cc/*path-exists?*    (fn [p] (contains? existing p))
             cc/*under-manifest?* (constantly in-project?)]
     (cc/creates-path? event spec))))

(deftest a-path-under-no-manifest-is-not-a-carto-creation
  ;; an earlier bug report: a scratch script outside any project has
  ;; no scope for carto to index into.
  (is (false? (judge (write-event "Write" {:file_path "/home/u/.claude/jobs/j/tmp/gt.clj" :content "x"})
                     {} :in-project? false)))
  (is (true? (judge (write-event "Write" {:file_path "/r/src/gt.clj" :content "x"})
                    {} :in-project? true))))

(deftest the-real-manifest-probe-walks-up-to-a-manifest
  (let [root (.toFile (java.nio.file.Files/createTempDirectory "cc" (make-array java.nio.file.attribute.FileAttribute 0)))
        sub  (java.io.File. root "a/b")]
    (.mkdirs sub)
    (is (false? (boolean (cc/*under-manifest?* (str sub "/x.clj")))))
    (spit (java.io.File. root ".hive-project.edn") "{:project-id \"t\"}")
    (is (true? (boolean (cc/*under-manifest?* (str sub "/x.clj")))))))

(deftest a-new-source-in-every-indexed-language-is-a-carto-creation
  (doseq [p ["/r/src/a/core.clj" "/r/src/a/core.cljs" "/r/src/a/core.cljc"
             "/r/src/a/core.cljd" "/r/bb/task.bb" "/r/main.go" "/r/src/lib.rs"
             "/r/src/a.zig" "/r/lib/m.dart"]]
    (is (true? (judge (write-event "Write" {:file_path p :content "x"}))) p)))

(deftest outside-the-indexed-set-nothing-fires
  (doseq [p ["/r/README.md" "/r/deps.edn" "/r/m.py" "/r/x.cljfoo" "/r/a.go.bak"]]
    (is (false? (judge (write-event "Write" {:file_path p :content "x"}))) p)))

(deftest an-overwrite-is-not-a-creation
  (is (false? (judge (write-event "Write" {:file_path "/r/main.go" :content "x"})
                     {} :existing #{"/r/main.go"}))))

(deftest carto-absent-means-the-rule-stays-silent
  (is (false? (judge (write-event "Write" {:file_path "/r/main.go" :content "x"})
                     {} :loaded? false))))

(deftest the-path-key-follows-the-tool-spelling
  (testing "hive fs and emacs tools spell it :path"
    (is (true? (judge (write-event "mcp__hive__fs" {:command "write" :path "/r/a.zig"})))))
  (testing "string keys from a JSON decode"
    (is (true? (judge (write-event "Write" {"file_path" "/r/a.rs"})))))
  (testing "no path at all"
    (is (false? (judge (write-event "Write" {:content "x"}))))))

(deftest a-rule-may-narrow-the-language-set
  (let [clj-only {:match/creates-path ".*\\.clj"}]
    (is (true? (judge (write-event "Write" {:file_path "/r/a.clj"}) clj-only)))
    (is (false? (judge (write-event "Write" {:file_path "/r/a.go"}) clj-only)))))

(deftest loaded-means-required-not-merely-on-the-classpath
  (is (true? (cc/loaded-var? 'clojure.core/map)))
  (is (false? (cc/loaded-var? 'hive-guard.never-loaded-namespace/f)))
  (is (false? (cc/loaded-var? 'clojure.core/no-such-var-here))))

(deftest the-predicate-is-part-of-the-registered-contribution
  (is (= #'cc/creates-path? (get preds/predicates :pred/carto-creates-path))))

(defspec an-existing-path-never-fires 200
  (prop/for-all [stem gen/string-alphanumeric
                 ext  (gen/elements ["clj" "cljs" "go" "rs" "zig" "dart" "md" "py"])
                 loaded? gen/boolean]
    (let [path (str "/r/" stem "." ext)]
      (false? (cc/creates-indexed-source?
               {:path path :re cc/default-creates-path
                :loaded? loaded? :exists? true})))))
