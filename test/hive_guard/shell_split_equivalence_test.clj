;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.shell-split-equivalence-test
  "The linear `split-pipelines` against the reduce-based scan it replaced,
   driven by the original `split-step`, over random shell-ish text. Equal
   output on every input is the proof the rewrite changed only the cost."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [are deftest is]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.match :as gm]
            [hive-guard.shell :as shell]))

(defn- frozen-split-pipelines
  "The split-pipelines loop as it stood before the rewrite, but trimming only
   space, tab and newline, the characters sh splits on
   ([GUARD-TOKENIZER-WHITESPACE])."
  [command]
  (let [split-step @#'shell/split-step
        s   (or command "")
        n   (count s)
        at  (fn [i] (when (< -1 i n) (.charAt ^String s (int i))))
        sh-blank #{\space \tab \newline}
        sh-trim (fn [t] (->> t (drop-while sh-blank) reverse (drop-while sh-blank) reverse (apply str)))
        fin (loop [i 0 st {:q nil :depth 0 :cur "" :stages [] :out [] :skip 0}]
              (cond
                (>= i n)           st
                (pos? (:skip st))  (recur (inc i) (update st :skip dec))
                :else              (recur (inc i) (split-step st [(at i) (at (inc i)) (at (dec i))]))))
        out (conj (:out fin) {:stages (conj (:stages fin) (:cur fin)) :background? false})]
    (into []
          (comp (map (fn [p] (update p :stages #(into [] (comp (map sh-trim)
                                                               (remove empty?))
                                                         %))))
                (filter (comp seq :stages)))
          out)))

(def ^:private gen-shellish
  (gen/fmap str/join
            (gen/vector (gen/frequency
                         [[6 (gen/elements ["sleep" "600" "timeout" "5" "nohup" "sh" "-c" "x"
                                            "&" "&&" "||" "|" "|&" ";" "\n" "(" ")" "$(" ">" "<"
                                            "2>&1" "&>f" ">&2" "<&0" "'" "\"" " " "  " "\t"])]
                          [2 (gen/fmap str/join (gen/vector gen/char-ascii 0 5))]])
                        0 40)))

(defspec linear-split-pipelines-equals-the-frozen-scan 2000
  (prop/for-all [s gen-shellish]
    (= (frozen-split-pipelines s)
       (shell/split-pipelines s)
       (gm/with-parse-cache (shell/split-pipelines s) (shell/split-pipelines s)))))

(deftest equal-on-edge-cases
  (doseq [s [nil "" "&" "&&" "|" "a &" "a&&b||c|d|&e;f\ng" "(a & b) &" "a >&2 &" "a &>f"
             "'a & b' &" "a)&" (apply str (repeat 3000 "x | "))]]
    (is (= (frozen-split-pipelines s) (shell/split-pipelines s)) (pr-str s))))

(deftest command-boundaries-and-background-markers
  (are [command expected] (= expected (shell/split-pipelines command))
    nil []
    "" []
    " \t\n; | && || &" []
    "a" [{:stages ["a"] :background? false}]
    "a &" [{:stages ["a"] :background? true}]
    "a & b" [{:stages ["a"] :background? true}
             {:stages ["b"] :background? false}]
    "a&&b||c;d\ne" [{:stages ["a"] :background? false}
                    {:stages ["b"] :background? false}
                    {:stages ["c"] :background? false}
                    {:stages ["d"] :background? false}
                    {:stages ["e"] :background? false}]
    "a | b |& c" [{:stages ["a" "b" "c"] :background? false}]
    "a | | b" [{:stages ["a" "b"] :background? false}]
    "a ||>b" [{:stages ["a"] :background? false}
              {:stages [">b"] :background? false}]
    "a &&>b" [{:stages ["a"] :background? false}
              {:stages [">b"] :background? false}]))

(deftest quotes-and-parentheses-protect-separators
  (are [command expected] (= expected (shell/split-pipelines command))
    "'a & b' | \"c;d\" &" [{:stages ["'a & b'" "\"c;d\""] :background? true}]
    "\"unterminated | &" [{:stages ["\"unterminated | &"] :background? false}]
    "(a & b | c) & d" [{:stages ["(a & b | c)"] :background? true}
                       {:stages ["d"] :background? false}]
    "(a | (b && c)) | d" [{:stages ["(a | (b && c))" "d"] :background? false}]
    "(')' & \"(\") | x" [{:stages ["(')' & \"(\")" "x"] :background? false}]
    "a)&b" [{:stages ["a)"] :background? true}
            {:stages ["b"] :background? false}]))

(deftest redirection-ampersands-stay-in-the-stage
  (are [command expected] (= expected (shell/split-pipelines command))
    "a >&2 &" [{:stages ["a >&2"] :background? true}]
    "a &>f" [{:stages ["a &>f"] :background? false}]
    "a <&0" [{:stages ["a <&0"] :background? false}]
    "a &<f" [{:stages ["a"] :background? true}
             {:stages ["<f"] :background? false}]))

(deftest trimming-is-limited-to-shell-whitespace
  (is (= [{:stages ["a"] :background? false}
          {:stages ["b"] :background? false}]
         (shell/split-pipelines " \ta \n| b\t ")))
  (is (= [{:stages [(str \u2003 " \t" (char 11))] :background? false}]
         (shell/split-pipelines (str \u2003 " \t" (char 11))))))

(deftest shell-source-loads-without-reflection-warnings
  (let [w (java.io.StringWriter.)]
    (binding [*warn-on-reflection* true *err* w *ns* *ns*]
      (with-open [r (io/reader (io/resource "hive_guard/shell.clj"))]
        (clojure.lang.Compiler/load r "hive_guard/shell.clj" "shell.clj")))
    (is (not (str/includes? (str w) "shell.clj")) (str w))))

(deftest split-pipelines-stays-linear-and-cheap
  (let [s (apply str (repeat 16000 "ab 'c|d' && (e;f) | g & "))
        scan @#'shell/split-pipelines*
        timed-run (fn []
                    (let [started (System/nanoTime)
                          result (scan s)]
                      {:result result
                       :elapsed-ms (/ (- (System/nanoTime) started) 1e6)}))]
    (dotimes [_ 8] (scan s))
    (let [runs (vec (repeatedly 5 timed-run))
          fastest-ms (apply min (map :elapsed-ms runs))]
      (is (every? (comp seq :result) runs))
      (is (< fastest-ms 250)
          (format "fastest of 5 runs over 384,000 characters took %.1f ms"
                  fastest-ms)))))

(defn- frozen-words
  "`words` as it stood before the rewrite, but for the one deliberate change
   since: words break on space, tab and newline only, as sh breaks them, not
   on every Character/isWhitespace ([GUARD-TOKENIZER-WHITESPACE])."
  [stage]
  (loop [[c & more :as cs] (seq stage) q nil cur nil acc []]
    (cond
      (empty? cs)       (cond-> acc cur (conj cur))
      q                 (if (= c q)
                          (recur more nil (or cur "") acc)
                          (recur more q (str cur c) acc))
      (#{\' \"} c)      (recur more c (or cur "") acc)
      (#{\space \tab \newline} c) (recur more nil nil (cond-> acc cur (conj cur)))
      :else             (recur more nil (str cur c) acc))))

(defspec linear-words-equals-the-frozen-words 2000
  (prop/for-all [s gen-shellish]
    (= (frozen-words s) (@#'shell/words s))))

(deftest words-equal-on-edge-cases
  (doseq [s ["" " " "''" "a''b" "'' x" "x ''" "'unclosed" "\"a b\"c d" "a\tb\n c"]]
    (is (= (frozen-words s) (@#'shell/words s)) (pr-str s))))
