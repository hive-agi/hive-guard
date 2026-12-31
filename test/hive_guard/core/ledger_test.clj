(ns hive-guard.core.ledger-test
  "The file ledger: counts survive a reopen, damage is reported, nothing
   secret reaches disk, and the on-disk format stays readable by (and
   identical to) the hive-knowledge ledger it replaces."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.ledger :as gl]))

(defn- tmp-path []
  (str (System/getProperty "java.io.tmpdir")
       "/guard-core-ledger-test-" (System/nanoTime) ".ednl"))

(defn- entry [rule shadowed?]
  {:rule-id rule :shadowed? shadowed? :tool "Bash" :harness :mcp})

(deftest counts-accumulate-across-a-reopen
  (doseq [fmt [:edn :jsonl]]
    (testing (str "format " fmt)
      (let [p (tmp-path)]
        (try
          (let [l1 (gl/file-ledger p {:format fmt})]
            (gl/record! l1 (entry :guard/a false))
            (gl/record! l1 (entry :guard/a false))
            (gl/record! l1 (entry :guard/b true))
            (gl/close! l1)
            (let [t1 (gl/tallies l1)
                  l2 (gl/file-ledger p {:format fmt})
                  t2 (gl/tallies l2)]
              (is (= {:guard/a 2 :guard/b 1} (:by-rule t1)))
              (is (= (:by-rule t1) (:by-rule t2)))
              (is (= 2 (:denied t2)))
              (is (= 1 (:shadowed t2)))
              (is (= (:since t1) (:since t2)))
              (gl/record! l2 (entry :guard/a false))
              (is (= 3 (get-in (gl/tallies l2) [:by-rule :guard/a])))
              (gl/close! l2)))
          (finally (io/delete-file (io/file p) true)))))))

(deftest a-truncated-line-costs-one-entry-not-the-file
  (let [p (tmp-path)]
    (try
      (let [l (gl/file-ledger p)]
        (gl/record! l (entry :guard/a false))
        (gl/close! l))
      (spit p "{:rule-id :guard/b :shadowed? fal" :append true)
      (let [t (gl/tallies (gl/file-ledger p))]
        (is (= {:guard/a 1} (:by-rule t)))
        (is (= 1 (:unreadable t))))
      (finally (io/delete-file (io/file p) true)))))

(deftest the-noop-ledger-records-nothing-and-still-answers
  (let [l (gl/noop-ledger)]
    (is (nil? (gl/record! l (entry :guard/a false))))
    (is (= {} (:by-rule (gl/tallies l))))
    (is (nil? (gl/close! l)))))

(deftest a-digest-identifies-without-disclosing
  (let [secret {:command "curl -H 'Authorization: Bearer s3cr3t-token'"}
        d      (gl/digest12 secret)]
    (is (= 12 (count d)))
    (is (= d (gl/digest12 secret)))
    (is (not= d (gl/digest12 (assoc secret :command "echo hi"))))
    (is (not (str/includes? d "s3cr3t")))))

(deftest a-record-never-throws-on-the-hot-path
  (let [p (tmp-path)
        l (gl/file-ledger p)]
    (try
      (is (nil? (gl/record! l {:rule-id nil :shadowed? false})))
      (is (nil? (gl/record! l {})))
      (finally (gl/close! l) (io/delete-file (io/file p) true)))))

(deftest an-unknown-format-is-fail-loud
  (let [ex (try (gl/file-ledger (tmp-path) {:format :csv}) (catch Exception e e))]
    (is (= :guard/invalid-ledger-format (:error (ex-data ex))))))

;;; ---------------------------------------------------------------------------
;;; Compatibility with the live ~/.config/hive-mcp/guard-ledger.ednl
;;; ---------------------------------------------------------------------------

(def live-lines
  "Verbatim lines of the shape the hive-knowledge ledger wrote (2026-08 to
   2026-10): an unattributed entry and an attributed one."
  ["{:rule-id :guard/carto-first-no-shell-write-to-source, :shadowed? false, :harness :claude-code, :phase :pre-tool, :tool \"mcp__hive__bash\", :input-sha \"974786eb7ec2\", :at 1788214090468}"
   "{:tags [\"agent:goc-ledger-modes\" \"agent-unverified\"], :agent-id \"goc-ledger-modes\", :shadowed? false, :harness :mcp, :tool \"read_file\", :phase :pre-tool, :input-sha \"5df15b402af0\", :rule-id :guard/carto-first-no-native-read-of-clojure-source, :at 1792076212917, :agent-source :args, :agent-claimed \"goc-ledger-modes\"}"])

(deftest the-live-edn-ledger-reads-unchanged
  (let [p (tmp-path)]
    (try
      (spit p (str (str/join "\n" live-lines) "\n"))
      (let [t (gl/tallies (gl/file-ledger p))]
        (is (= {:guard/carto-first-no-shell-write-to-source 1
                :guard/carto-first-no-native-read-of-clojure-source 1}
               (:by-rule t)))
        (is (= 2 (:denied t)))
        (is (zero? (:unreadable t)))
        (is (= 1788214090468 (:since t))))
      (finally (io/delete-file (io/file p) true)))))

(deftest the-edn-codec-writes-what-the-old-ledger-wrote
  (testing "prn-str per line, byte for byte"
    (let [e (gl/decode-line (second live-lines))]
      (is (= (prn-str e) (gl/encode-line :edn e))))))

(deftest every-live-line-round-trips-through-jsonl
  (doseq [line live-lines]
    (let [e (gl/decode-line line)]
      (is (= e (gl/decode-line (gl/encode-line :jsonl e)))
          "keywords, strings, vectors and longs all come back"))))

(deftest a-mixed-file-reads-whole
  (testing "switching :format never costs the history"
    (let [p (tmp-path)]
      (try
        (spit p (str (first live-lines) "\n"))
        (let [l (gl/file-ledger p {:format :jsonl})]
          (gl/record! l (entry :guard/j false))
          (gl/close! l))
        (let [t (gl/tallies (gl/file-ledger p))]
          (is (= {:guard/carto-first-no-shell-write-to-source 1 :guard/j 1}
                 (:by-rule t)))
          (is (zero? (:unreadable t))))
        (finally (io/delete-file (io/file p) true))))))

(deftest migrate-file-rewrites-explicitly
  (let [from (tmp-path)
        to   (str (tmp-path) ".jsonl")]
    (try
      (spit from (str (str/join "\n" live-lines) "\n{:broken\n"))
      (is (= {:written 2 :unreadable 1} (gl/migrate-file! from to :jsonl)))
      (is (every? #(str/starts-with? % "{\"") (str/split-lines (slurp to))))
      (is (= (dissoc (gl/tallies (gl/file-ledger from)) :unreadable)
             (dissoc (gl/tallies (gl/file-ledger to)) :unreadable)))
      (finally (io/delete-file (io/file from) true)
               (io/delete-file (io/file to) true)))))

(deftest ledger-entry-is-pure-and-total
  (let [e (gl/ledger-entry {:guard/rule-id :r} {:guard/harness :mcp :tool/name "Bash"} false)]
    (is (= :r (:rule-id e)))
    (is (not (contains? e :agent-id)))
    (is (not (contains? e :tags)))))
