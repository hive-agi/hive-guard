(ns hive-guard.diff-preview-r6-test
  "Review round 5: apply_patch work bounded by
   constants, not by how many ops or hunks the payload repeats.

   N1: K `*** Delete File: h` ops of a 256 KB file re-read and held h K times
   (2 GB heap at K = 3300). N2: 4168 hunks rebuilt a 25k-line file once each
   and pinned both preview threads ~40 s. N3: nothing pinned the projected
   size arithmetic of a replace_all.

   Mutations that kill them (each checked by hand, with-redefs in the REPL):
   - `no-op-cap`: `too-many-patch-parts?` answers false:
     `many-delete-ops-are-refused-before-any-read` and
     `many-hunks-are-refused-fast-and-leave-no-thread-busy` fail (a read
     happens; the reason names the byte budget or the placing cost instead).
   - `no-patch-budget`: `patch-ops` builds every op with no running sum:
     `repeated-ops-share-one-read-and-one-budget` fails.
   - `re-read-per-op`: `read-once` returns `read-before` itself:
     `repeated-ops-share-one-read-and-one-budget` fails (3 reads, not 1).
   - `no-placing-cap`: `placing-past-cap!` does nothing:
     `an-update-too-costly-to-place-is-refused-before-any-hunk` fails.
   - `occurrence-count-1`: `occurrence-count` answers 1:
     `a-growing-replace-all-is-refused-before-it-is-built` fails."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.diff-preview :as dp]))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-r6" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- pre-tool [cwd tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :cwd cwd
   :tool/name tool :tool/input input})

(defn- elapsed-ms [f]
  (let [t0 (System/nanoTime) r (f)]
    [r (/ (- (System/nanoTime) t0) 1e6)]))

(defn- used-bytes []
  (let [rt (Runtime/getRuntime)] (- (.totalMemory rt) (.freeMemory rt))))

(defn- patch [& body]
  (str "*** Begin Patch\n" (apply str body) "*** End Patch\n"))

(defn- big-file!
  "A file of exactly `max-read-bytes` chars (readable, at the cap) in `dir`."
  [dir name]
  (let [f (str (io/file dir name))
        line (str (apply str (repeat 63 "a")) "\n")]
    (spit f (subs (apply str (repeat (inc (quot dp/max-read-bytes 64)) line))
                  0 dp/max-read-bytes))
    f))

(defn- counting-reads
  "`[reads-atom read-fn]`: a `*read-file*` that counts its calls."
  []
  (let [n (atom 0) orig dp/*read-file*]
    [n (fn [p] (swap! n inc) (orig p))]))

(deftest patch-counts-reads-headers-and-hunks
  (is (= [0 0] (dp/patch-counts nil)))
  (is (= [3 2] (dp/patch-counts (patch "*** Add File: a\n+x\n"
                                       "*** Update File: b\n@@\n-y\n+z\n@@ q\n"
                                       "*** Move to: c\n"
                                       "*** Delete File: d\n")))))

(deftest many-delete-ops-are-refused-before-any-read
  (let [dir (tmp-dir)
        _   (big-file! dir "h")
        txt (patch (apply str (repeat 3300 "*** Delete File: h\n")))
        ev  (pre-tool dir "apply_patch" {:command txt})
        [reads rf] (counting-reads)]
    (is (< (count txt) dp/max-input-chars) "the payload is under the input cap")
    (dp/preview (pre-tool dir "apply_patch" {:command (patch "*** Delete File: h\n")})) ; warm
    (reset! reads 0)
    (System/gc)
    (let [u0     (used-bytes)
          [p ms] (binding [dp/*read-file* rf] (elapsed-ms #(dp/preview ev)))
          delta  (- (used-bytes) u0)]
      (is (str/starts-with? (str (:unavailable p)) "a path or edit count over the preview limit")
          (pr-str p))
      (is (< ms 50.0) (str "took " ms " ms"))
      (is (zero? @reads) "refused before any file is read")
      (is (< delta (* 50 1024 1024)) (str "heap grew " (quot delta (* 1024 1024)) " MB")))))

(deftest many-hunks-are-refused-fast-and-leave-no-thread-busy
  (let [dir (tmp-dir)
        f   (str (io/file dir "f"))
        _   (spit f (str/join "\n" (map #(str "l" %) (range 25000))))
        txt (patch "*** Update File: f\n"
                   (apply str (map #(str "@@\n-l" % "\n+a\n") (range 4168))))
        ev  (pre-tool dir "apply_patch" {:command txt})
        [reads rf] (counting-reads)]
    (is (= 4168 (second (dp/patch-counts txt))))
    (is (< (count txt) dp/max-input-chars) "the payload is under the input cap")
    (let [[d ms] (binding [dp/*read-file* rf]
                   (elapsed-ms #(dp/attach {:guard/verdict :ask :guard/reason "ask"} ev)))]
      (is (= :ask (:guard/verdict d)))
      (is (str/starts-with? (str (get-in d [:guard/diff-preview :unavailable]))
                            "a path or edit count over the preview limit")
          (pr-str (:guard/diff-preview d)))
      (is (< ms 100.0) (str "took " ms " ms"))
      (is (zero? @reads) "refused before any file is read"))
    (Thread/sleep 1000)
    (is (zero? (dp/previews-in-flight)) "no preview thread busy 1 s later")))

(deftest repeated-ops-share-one-read-and-one-budget
  (testing "three deletes of one file at the read cap: one read, then the budget refuses"
    (let [dir (tmp-dir)
          _   (big-file! dir "h")
          ev  (pre-tool dir "apply_patch"
                        {:command (patch (apply str (repeat 3 "*** Delete File: h\n")))})
          [reads rf] (counting-reads)
          p   (binding [dp/*read-file* rf] (dp/preview ev))]
      (is (str/starts-with? (str (:unavailable p)) "the patch touches more than") (pr-str p))
      (is (= 1 @reads) "a path named by several ops is read once")))
  (testing "one update of a file at the read cap still previews"
    (let [dir (tmp-dir)
          f   (str (io/file dir "u"))
          _   (spit f (str/join "\n" (map #(str "l" %) (range 20000))))
          p   (dp/preview (pre-tool dir "apply_patch"
                                    {:command (patch "*** Update File: u\n@@\n-l7\n+L7\n")}))]
      (is (string? (:diff p)) (pr-str p))
      (is (str/includes? (:diff p) "+L7")))))

(deftest an-update-too-costly-to-place-is-refused-before-any-hunk
  (let [dir    (tmp-dir)
        f      (str (io/file dir "f"))
        _      (spit f (str/join "\n" (map #(str "l" %) (range 25000))))
        ;; 90 hunks (under max-edits), each cheap alone (25k steps), but
        ;; 25000 x (90 + 90) = 4.5M > max-match-steps together
        txt    (patch "*** Update File: f\n"
                      (apply str (map #(str "@@\n-l" (* 7 %) "\n+a\n") (range 90))))
        placed (atom 0)
        orig   @#'dp/apply-hunk]
    (is (< 90 dp/max-edits))
    (with-redefs-fn {#'dp/apply-hunk (fn [c s] (swap! placed inc) (orig c s))}
      (fn []
        (let [p (dp/preview (pre-tool dir "apply_patch" {:command txt}))]
          (is (= "the patch is too costly to place; no diff preview" (:unavailable p)) (pr-str p))
          (is (zero? @placed) "no hunk is placed"))))))

(deftest a-growing-replace-all-is-refused-before-it-is-built
  ;; 1000 occurrences of "a" -> 1000 chars each: 1000 + 1000 x 999 chars, far
  ;; past max-read-bytes. occurrence-count -> 1 projects 1999 and builds it.
  (let [dir  (tmp-dir)
        f    (str (io/file dir "r.txt"))
        _    (spit f (apply str (repeat 1000 "a")))
        orig str/replace]
    (with-redefs [str/replace (fn [s match rep]
                                (if (string? match)
                                  (throw (IllegalStateException. "replace_all was built"))
                                  (orig s match rep)))]
      (let [p (dp/preview (pre-tool dir "Edit" {:file_path f :old_string "a"
                                                :new_string (apply str (repeat 1000 "b"))
                                                :replace_all true}))]
        (is (str/starts-with? (str (:unavailable p)) "the edited content would grow past")
            (pr-str p))))))
