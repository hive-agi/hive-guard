(ns hive-guard.core.pred.size-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.size :as size]))

(defn- lines [n] (str/join "\n" (map #(str "line " %) (range n))))

(defn- temp-file-with [n]
  (let [f (doto (java.io.File/createTempFile "size-test" ".go") (.deleteOnExit))]
    (spit f (lines n))
    (.getPath f)))

(defn- event [tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :tool/name tool :tool/input input})

(def ^:private write-spec
  {:match/input-lines-over {:file_path {:re "(?s).*\\.go"}
                            :content   {:over 400}}})

(def ^:private edit-spec
  {:match/input-lines-over {:file_path {:re "(?s).*\\.go" :over 400 :of :file}}})

(deftest text-lines-counts-like-an-editor
  (is (= 0 (size/text-lines "")))
  (is (= 1 (size/text-lines "a")))
  (is (= 3 (size/text-lines "a\nb\nc\n"))))

(deftest entry-holds-is-pure-over-an-injected-counter
  (testing "the file counter is only consulted for :of :file"
    (is (size/entry-holds? "/any" {:over 10 :of :file} (constantly 11)))
    (is (not (size/entry-holds? "/any" {:over 10 :of :file} (constantly 10))))
    (is (not (size/entry-holds? "/any" {:over 10 :of :file} (constantly nil)))))
  (testing "a regex that does not parse throws, so the engine fails the rule closed"
    (is (thrown? Exception (size/entry-holds? "x" {:re "("} (constantly 0))))))

(deftest a-write-is-judged-by-the-size-of-its-content
  (let [p size/pred-input-lines-over]
    (is (p (event "Write" {:file_path "/p/src/big.go" :content (lines 401)}) write-spec))
    (is (not (p (event "Write" {:file_path "/p/src/ok.go" :content (lines 400)}) write-spec)))
    (is (not (p (event "Write" {:file_path "/p/README.md" :content (lines 900)}) write-spec)))))

(deftest an-edit-is-judged-by-the-size-of-the-file-it-grows
  (let [p size/pred-input-lines-over]
    (is (p (event "Edit" {:file_path (temp-file-with 450) :new_string "x"}) edit-spec))
    (is (not (p (event "Edit" {:file_path (temp-file-with 120) :new_string "x"}) edit-spec)))
    (testing "a file that does not exist matches nothing"
      (is (not (p (event "Edit" {:file_path "/nonexistent/x.go" :new_string "x"}) edit-spec))))
    (testing "a key the input does not carry matches nothing"
      (is (not (p (event "Edit" {:new_string "x"}) edit-spec))))))

(deftest a-net-neutral-edit-of-an-oversized-file-is-not-growth
  ;; an earlier bug report: the warning measured the file, not the edit.
  (let [f    (temp-file-with 450)
        spec {:match/input-lines-over {:file_path {:over 400 :of :file}}
              :match/input-grows {:old :old_string :new :new_string}}
        ev   (fn [old new] {:tool/name "Edit"
                            :tool/input {:file_path (str f) :old_string old :new_string new}})]
    (testing "same line count and shrinking edits pass"
      (is (false? (size/pred-input-lines-over (ev "a\nb" "c\nd") spec)))
      (is (false? (size/pred-input-lines-over (ev "a\nb\nc" "x") spec)))
      (is (false? (size/pred-input-lines-over (ev "x" "y") spec))))
    (testing "an edit that adds lines still fires"
      (is (true? (size/pred-input-lines-over (ev "a" "a\nb") spec)))
      (is (true? (size/pred-input-lines-over (ev "" "a\nb\nc") spec))))
    (testing "a spec without :match/input-grows is unchanged"
      (is (true? (size/pred-input-lines-over (ev "x" "y") (dissoc spec :match/input-grows)))))
    (testing "net-growth is nil when the input names neither key"
      (is (nil? (size/net-growth {:file_path "f"} {:old :old_string :new :new_string}))))))

(deftest registering-is-a-registration-not-an-edit
  (size/register-preds!)
  (is (contains? (set (match/registered-preds)) :pred/input-lines-over))
  (is (match/matches? {:rule/match (merge {:match/tool ["Write"] :match/pred :pred/input-lines-over}
                                          write-spec)}
                      (event "Write" {:file_path "/p/src/big.go" :content (lines 500)}))))
