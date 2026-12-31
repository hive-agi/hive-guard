(ns hive-guard.diff-preview-r5-test
  "Review round 4 findings (verdict 20261217151118-1348ad83): the preview is
   optional, so whenever it is in doubt it answers `:unavailable`, cheaply and
   BEFORE any work, and it never leaks.

   Mutations that kill these tests (each run by hand with with-redefs):
   - F-A `max-path-chars` -> Long/MAX_VALUE: `a-megabyte-path-returns-fast`
     and `a-megabyte-patch-path-returns-fast` fail (the decision waits out the
     500 ms budget and a pool thread stays busy on the credential regex).
   - F-A `within-budget` back to an unbounded `future`:
     `a-full-pool-answers-busy-at-once` fails (the third preview runs).
   - F-B `grown-past-cap!` -> no-op: `doubling-edits-are-refused-fast` fails
     (the preview takes the whole budget and the pool stays busy).
   - F-B `max-edits` -> Long/MAX_VALUE: `too-many-edits-are-refused` fails."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.diff-preview :as dp]))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-r5" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- pre-tool [cwd tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :cwd cwd
   :tool/name tool :tool/input input})

(defn- elapsed-ms [f]
  (let [t0 (System/nanoTime)
        r  (f)]
    [r (/ (- (System/nanoTime) t0) 1e6)]))

(def ^:private deny {:guard/verdict :deny :guard/reason "no edits here"})

(defn- idle-after-1s?
  "True when no preview is still running 1 s from now."
  []
  (Thread/sleep 1000)
  (zero? (dp/previews-in-flight)))

;;; --- F-A --------------------------------------------------------------------

(deftest a-megabyte-path-returns-fast
  (let [dir  (tmp-dir)
        path (str "/tmp/" (apply str (repeat 1000000 "a")))
        [d ms] (elapsed-ms #(dp/attach deny (pre-tool dir "Write" {:file_path path :content "x"})))]
    (is (= :deny (:guard/verdict d)))
    (is (< ms 100.0) (str "took " ms " ms"))
    (is (string? (get-in d [:guard/diff-preview :unavailable])))
    (testing "no preview thread is busy 1 s later"
      (is (idle-after-1s?)))))

(deftest a-megabyte-patch-path-returns-fast
  (let [dir   (tmp-dir)
        patch (str "*** Begin Patch\n*** Add File: /tmp/" (apply str (repeat 1000000 "a"))
                   "\n+x\n*** End Patch")
        ;; the patch text itself is over the input cap; drive the path check
        ;; past it so the path gate, not the size gate, is what answers
        [d ms] (with-redefs [dp/max-input-chars Long/MAX_VALUE]
                 (elapsed-ms #(dp/attach deny (pre-tool dir "apply_patch" {:command patch}))))]
    (is (= :deny (:guard/verdict d)))
    (is (< ms 100.0) (str "took " ms " ms"))
    (is (string? (get-in d [:guard/diff-preview :unavailable])))
    (is (idle-after-1s?))))

(deftest a-long-path-is-refused-before-any-regex
  (let [path (str "/tmp/" (apply str (repeat (inc dp/max-path-chars) "a")))
        [r ms] (elapsed-ms #(dp/credential-file? nil path))]
    (is (true? r) "a path too long to judge fails closed")
    (is (< ms 20.0) (str "took " ms " ms"))))

(deftest a-full-pool-answers-busy-at-once
  (let [dir (tmp-dir)
        ev  (pre-tool dir "Write" {:file_path (str dir "/s.txt") :content "x"})
        started (java.util.concurrent.CountDownLatch. (int dp/preview-threads))]
    (binding [dp/*preview* (fn [_] (.countDown started) (Thread/sleep 300) {:diff "late"})]
      (let [holders (doall (repeatedly dp/preview-threads #(future (dp/attach deny ev))))]
        (.await started 2 java.util.concurrent.TimeUnit/SECONDS)
        (let [[d ms] (elapsed-ms #(dp/attach deny ev))]
          (is (= :deny (:guard/verdict d)))
          (is (< ms 50.0) (str "took " ms " ms"))
          (is (str/includes? (str (get-in d [:guard/diff-preview :unavailable])) "busy")))
        (run! deref holders)))
    (is (idle-after-1s?))))

;;; --- F-B --------------------------------------------------------------------

(defn- doubling-event [dir]
  (spit (str dir "/f.txt") (apply str (repeat 4096 "e")))
  (pre-tool dir "MultiEdit"
            {:file_path (str dir "/f.txt")
             :edits (vec (repeat 30 {:old_string "e" :new_string "ee" :replace_all true}))}))

(deftest doubling-edits-are-refused-fast
  (let [dir (tmp-dir)
        ev  (doubling-event dir)]
    (dp/preview ev)                      ; warm the JIT
    (let [[p ms] (elapsed-ms #(dp/preview ev))]
      (is (str/includes? (str (:unavailable p)) "grow past"))
      (is (< ms 50.0) (str "took " ms " ms")))
    (testing "through the seam, and nothing left running"
      (let [d (dp/attach deny ev)]
        (is (= :deny (:guard/verdict d)))
        (is (string? (get-in d [:guard/diff-preview :unavailable]))))
      (is (idle-after-1s?)))))

(deftest too-many-edits-are-refused
  (let [dir (tmp-dir)
        _   (spit (str dir "/g.txt") "abc")
        ev  (pre-tool dir "MultiEdit"
                      {:file_path (str dir "/g.txt")
                       :edits (vec (repeat (inc dp/max-edits)
                                           {:old_string "a" :new_string "a"}))})]
    (is (string? (:unavailable (dp/preview ev))))
    (testing "the edit count is checked before any edit runs"
      (with-redefs-fn {#'dp/over-long-path? (constantly false)}
        #(is (str/includes? (str (:unavailable (dp/preview ev))) "edits"))))))
