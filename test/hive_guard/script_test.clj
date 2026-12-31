(ns hive-guard.script-test
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.script :as script]))

(defn- stub-ports
  "Ports over a recording stub analysis: `calls` collects every analyze call."
  [calls invocations]
  {:analyze     (fn [command opts]
                  (swap! calls conj {:command command :opts opts})
                  {:invocations invocations})
   :segments    (fn [invs] (mapv :argv invs))
   :read-script (fn [_] nil)
   :vars        {"HOME" "/srv/u"}})

(def ^:private invocations
  [{:argv ["bash" "/x/commit.sh"] :script nil}
   {:argv ["git" "add" "-A"] :script "/x/commit.sh"}
   {:argv ["tee" "src/a.clj"] :script "/x/commit.sh"}])

(deftest only-script-derived-commands-become-segments
  (let [calls (atom [])]
    (is (= [["git" "add" "-A"] ["tee" "src/a.clj"]]
           (script/script-segments (stub-ports calls invocations) "bash /x/commit.sh")))
    (testing "the analysis is handed the reader and the variables"
      (is (= "bash /x/commit.sh" (:command (first @calls))))
      (is (= {"HOME" "/srv/u"} (:vars (:opts (first @calls)))))
      (is (fn? (:read-script (:opts (first @calls))))))
    (testing "so does anything else the top level does not spell"
      (is (= [["sed" "-i" "s/a/b/" "src/**/*.clj"] ["rm" "-f" "./**/*.orig"]]
             (script/script-segments
              (stub-ports calls [{:argv ["find" "src"]}
                                 {:argv ["sed" "-i" "s/a/b/" "src/**/*.clj"] :via :find-exec}
                                 {:argv ["rm" "-f" "./**/*.orig"] :via :find-delete}])
              "find ..."))))))

(deftest the-expander-reads-one-call-once
  (let [calls (atom [])
        f     (script/expander (stub-ports calls invocations))]
    (is (= (f "bash /x/commit.sh" []) (f "bash /x/commit.sh" [])))
    (is (= 1 (count @calls)))
    (f "bash /x/other.sh" [])
    (is (= 2 (count @calls)))))

(deftest the-expander-hands-the-call-s-directory-to-the-analysis
  (let [calls (atom [])
        dir   (atom "/srv/u/x")
        f     (script/expander (assoc (stub-ports calls invocations) :cwd #(deref dir)))]
    (f "bash commit.sh" [])
    (is (= "/srv/u/x" (:cwd (:opts (first @calls)))))
    (testing "the same command in another directory is analyzed again"
      (reset! dir "/srv/u/y")
      (f "bash commit.sh" [])
      (is (= 2 (count @calls)))
      (is (= "/srv/u/y" (:cwd (:opts (second @calls))))))
    (testing "no :cwd port means no directory"
      (let [calls (atom [])]
        ((script/expander (stub-ports calls invocations)) "bash commit.sh" [])
        (is (nil? (:cwd (:opts (first @calls)))))))))

(deftest read-script-is-bounded-and-total
  (let [f (java.io.File/createTempFile "hive-guard-script" ".sh")]
    (try
      (spit f "echo hi\n")
      (is (= "echo hi\n" (script/read-script (.getAbsolutePath f))))
      (testing "a relative path is not followed"
        (is (nil? (script/read-script (.getName f)))))
      (testing "a file over the cap is not followed"
        (spit f (apply str (repeat (inc script/max-script-bytes) "x")))
        (is (nil? (script/read-script (.getAbsolutePath f)))))
      (finally (io/delete-file f true))))
  (is (nil? (script/read-script nil)))
  (is (nil? (script/read-script "/no/such/file.sh")))
  (is (nil? (script/read-script (System/getProperty "java.io.tmpdir")))))

(deftest install-names-what-is-missing
  (let [r (script/install!)]
    (is (false? (:installed? r)))
    (is (contains? #{:engine-absent :parser-absent} (:reason r)))))
