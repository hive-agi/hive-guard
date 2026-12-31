(ns hive-guard.diff-preview-budget-test
  "The diff preview never holds the decision up (review round 3, F1).

   The bb hook dispatcher waits 5 s for the guard and ALLOWS UNJUDGED on a
   timeout. A preview whose work grew with the payload (a scrub regex that
   backtracked quadratically over an unbounded diff) let a model turn any
   denied Write/Edit into an allow by padding it with ~20 KB of filler. These
   tests drive the live seam's sequence (`rt/evaluate` -> `rt/apply-mode!`,
   the production caller of `diff-preview/attach`) under a DENY rule and
   require a fast, still-denying answer.

   Mutations that kill them (each checked by hand):
   - `scrub-unbounded`: env-secret-re back to `[A-Z][A-Z0-9_]*(?:KEY|..)` and
     userinfo-re back to `([A-Za-z][A-Za-z0-9+.\\-]*)://...` (backtracking):
     `scrub-is-linear` and the filler/hex seam tests time out.
   - `no-input-cap`: `max-input-chars` set to Long/MAX_VALUE: the 14 MB Write
     test exceeds its budget.
   - `no-scrub-window`: `preview` scrubs `raw` instead of `window`:
     `only-a-window-is-scrubbed` fails.
   - `no-time-budget`: `attach` calls `build` directly instead of
     `within-budget`: `a-slow-preview-is-abandoned` fails.
   - `ledger-full-print`: `hive-guard.core.ledger/digest-inline-chars` set to
     Long/MAX_VALUE (digest12 pr-strs the whole 14 MB input again, ~0.75 s):
     the 14 MB Write case exceeds its budget."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]
            [hive-guard.diff-preview :as dp]))

(defrecord NullLedger []
  gl/IGuardLedger
  (record! [_ _] nil)
  (tallies [_] gl/empty-tallies)
  (close! [_] nil))

(def rules
  "Deny every file write: the verdict a padded payload tried to escape."
  [{:rule/id :t/deny-edit
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Edit" "Write" "MultiEdit"]}
    :rule/verdict :deny
    :rule/reason "no edits here"}])

(defn- elapsed-ms
  "`[result ms]` of calling `f`."
  [f]
  (let [t0 (System/nanoTime)
        r  (f)]
    [r (/ (- (System/nanoTime) t0) 1e6)]))

(defn- seam
  "`[decision ms]` the live seam answers for `event`, timing `rt/apply-mode!`."
  [event]
  (let [g (engine/make-guard [(source/make-inline-source :source/t rules)])
        r (rt/make-runtime {:mode :enforce} {:ledger (->NullLedger)})
        d (rt/evaluate r g event)]
    (elapsed-ms #(rt/apply-mode! r d event))))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-budget" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- pre-tool [cwd tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :cwd cwd
   :tool/name tool :tool/input input})

(defn- hex [n] (apply str (take n (cycle "0123456789abcdef"))))

(defn- warm!
  "Run the seam once on a small Write so class loading and regex compilation
   are not charged to the first timed case."
  []
  (seam (pre-tool (tmp-dir) "Write" {:file_path "/tmp/guard-budget-warm.txt" :content "x"})))

(deftest scrub-is-linear
  (testing "20000-char adversarial runs (7.3 s before the fix) scrub in under 500 ms (wall clock on a shared runner; backtracking costs seconds)"
    (dp/scrub "warm")
    (doseq [[label s] [["a" (apply str (repeat 20000 "a"))]
                       ["KEY" (apply str (repeat 7000 "KEY"))]
                       ["hex" (hex 20000)]
                       ["-eyJ" (apply str (repeat 5000 "-eyJ"))]
                       ;; F2 round-4 patterns, each fed its own worst case
                       ["keyed-value quotes" (apply str (repeat 20000 "\""))]
                       ["keyed-value single quotes" (apply str (repeat 20000 "'"))]
                       ["keyed-value \"a\" pairs" (apply str (repeat 10000 "\"a"))]
                       ["keyed-value keywords" (apply str (repeat 1600 ":db/password "))]
                       ["keyed-value colons" (apply str (repeat 20000 ":"))]
                       ["authorization" (apply str (repeat 1500 "authorization:"))]
                       ["aws long base64 run" (str "aws " (apply str (repeat 20000 "A")))]
                       ["aws 40-char runs" (apply str (repeat 450 "aws AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "))]
                       ["empty-user userinfo" (apply str (repeat 10000 ":a"))]
                       ["userinfo schemes" (apply str (repeat 5000 "a://"))]
                       ["camelCase key words" (apply str (repeat 2000 "apiKeypass"))]]]
      (let [[_ ms] (elapsed-ms #(dp/scrub s))]
        (is (< ms 500.0) (str label " took " ms " ms"))))))

(deftest padded-writes-are-judged-fast-and-still-denied
  (warm!)
  (let [dir (tmp-dir)]
    (testing "a 30 KB filler Write"
      (let [[d ms] (seam (pre-tool dir "Write" {:file_path (str dir "/a.txt")
                                                :content (apply str (repeat 30000 "a"))}))]
        (is (= :deny (:guard/verdict d)))
        (is (< ms 100.0) (str "took " ms " ms"))))
    (testing "a 45 KB hex Edit new_string"
      (let [f (str (io/file dir "fw.c"))]
        (spit f "int x = 0;\nint y = 1;\n")
        (let [[d ms] (seam (pre-tool dir "Edit" {:file_path f :old_string "int y = 1;"
                                                 :new_string (hex 45000)}))]
          (is (= :deny (:guard/verdict d)))
          (is (< ms 100.0) (str "took " ms " ms")))))
    (testing "a 14 MB Write is refused a preview before any work"
      (let [big    (apply str (repeat (* 14 1024 1024) "a"))
            [d ms] (seam (pre-tool dir "Write" {:file_path (str dir "/big.txt") :content big}))]
        (is (= :deny (:guard/verdict d)))
        (is (< ms 100.0) (str "took " ms " ms"))
        (is (str/starts-with? (str (get-in d [:guard/diff-preview :unavailable]))
                              "change too large"))))))

(deftest change-too-large-counts-every-input
  (let [dir  (tmp-dir)
        over (inc dp/max-input-chars)
        half (apply str (repeat (quot over 2) "b"))]
    (testing "summed MultiEdit edits over the cap"
      (is (str/starts-with?
           (str (:unavailable (dp/preview (pre-tool dir "MultiEdit"
                                                    {:file_path (str dir "/m.txt")
                                                     :edits [{:old_string "x" :new_string half}
                                                             {:old_string "y" :new_string half}
                                                             {:old_string "z" :new_string "zz"}]}))))
           "change too large")))
    (testing "an apply_patch text over the cap"
      (is (str/starts-with?
           (str (:unavailable (dp/preview (pre-tool dir "apply_patch"
                                                    {:command (apply str (repeat over "p"))}))))
           "change too large")))))

(deftest only-a-window-is-scrubbed
  (let [dir   (tmp-dir)
        seen  (atom 0)
        orig  dp/scrub]
    (with-redefs [dp/scrub (fn [t] (reset! seen (count t)) (orig t))]
      (let [p (dp/preview (pre-tool dir "Write" {:file_path (str dir "/w.txt")
                                                 :content (str/join "\n" (repeat 3000 "line"))}))]
        (is (:truncated? p))
        (testing "scrub sees about max-chars, never the ~18000-char raw diff"
          (is (<= @seen (+ dp/default-max-chars 1024)) (str "scrub saw " @seen " chars")))
        (testing "the marker counts what was never scrubbed too"
          (let [n (parse-long (second (re-find #"truncated: (\d+) more" (:diff p))))]
            (is (> n 10000))))))))

(deftest a-slow-preview-is-abandoned
  (let [dir (tmp-dir)
        ev  (pre-tool dir "Write" {:file_path (str dir "/s.txt") :content "x"})
        d0  {:guard/verdict :deny :guard/reason "no edits here"}]
    (binding [dp/*preview* (fn [_] (Thread/sleep 5000) {:diff "late"})]
      (let [[d ms] (elapsed-ms #(dp/attach d0 ev))]
        (is (= :deny (:guard/verdict d)))
        (is (< ms (+ dp/preview-budget-ms 300.0)) (str "took " ms " ms"))
        (is (str/starts-with? (str (get-in d [:guard/diff-preview :unavailable]))
                              "preview took too long"))))))
