;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.tokenize-equivalence-test
  "The linear `tokenize` against a FROZEN copy of the reduce-based tokenizer it
   replaced, over random shell-ish text: quotes, escapes, `$( )`, heredoc
   markers, separators, whitespace. Equal output on every input is the proof
   that the rewrite changed the cost and nothing else.

   Also pins the per-evaluation parse cache: a parse is shared inside one
   `with-parse-cache` and never outlives it."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.match :as gm]))

;;; The tokenizer as it stood before the rewrite, verbatim. Do not edit.

(def ^:private frozen-separators #{\; \| \& \newline})

(defn- frozen-flush-token
  [{:keys [cur toks] :as st} force?]
  (if (or force? (seq cur))
    (assoc st :cur "" :toks (conj toks cur))
    st))

(defn- frozen-flush-segment
  [st]
  (let [{:keys [toks segs] :as st'} (frozen-flush-token st false)]
    (if (seq toks)
      (assoc st' :toks [] :segs (conj segs toks))
      st')))

(defn- frozen-step
  [{:keys [q] :as st} c]
  (cond
    q                    (if (= c q)
                           (assoc st :q nil)
                           (update st :cur str c))
    (#{\' \"} c)         (assoc st :q c :cur (or (:cur st) ""))
    (frozen-separators c) (frozen-flush-segment st)
    ;; The one deliberate change since the freeze: words break on space and
    ;; tab only, as sh breaks them, not on every Character/isWhitespace
    ;; ([GUARD-TOKENIZER-WHITESPACE]). tokenize_bash_argv_test pins that rule
    ;; against bash itself.
    (#{\space \tab} c)   (frozen-flush-token st false)
    :else                (update st :cur str c)))

(defn- frozen-tokenize
  [s]
  (if (or (nil? s) (every? #{\space \tab \newline} s))
    []
    (:segs (frozen-flush-segment (reduce frozen-step {:q nil :cur "" :toks [] :segs []} s)))))

;;; Generators

(def ^:private gen-piece
  (gen/frequency
   [[6 (gen/elements ["git" "add" "-A" "sh" "-c" "bash" "cat" "f.clj" "x" "=" "a=b"
                      "$(" ")" "$(dirname a)" "<<'EOF'" "<<EOF" "EOF" "<<<" ">" ">>" "2>&1"
                      "&&" "||" "|" ";" "&" "\n" "\\" "\\\"" "\\'" "{" "}" "[" "]" "~/.ssh"])]
    [3 (gen/elements [" " "  " "\t" "\r" "'" "\"" "''" "\"\"" "\u00a0" "\u2003" "\u0001"])]
    [2 (gen/fmap str/join (gen/vector gen/char-ascii 0 6))]
    [1 (gen/fmap str gen/char)]]))

(def ^:private gen-shellish
  (gen/fmap str/join (gen/vector gen-piece 0 40)))

(defspec linear-tokenize-equals-the-frozen-tokenizer 2000
  (prop/for-all [s gen-shellish]
    (= (frozen-tokenize s) (gm/tokenize s))))

(defspec equal-inside-a-parse-cache-too 500
  (prop/for-all [s gen-shellish]
    (= (frozen-tokenize s)
       (gm/with-parse-cache (gm/tokenize s) (gm/tokenize s)))))

(deftest equal-on-edge-cases
  (doseq [s [nil "" " " "\n" ";;" "''" "\"\"" "a''b" "'" "\"" "'unclosed ;x" "a\\ b"
             "x ''" "'' x" "a;'';b" "a | | b" "\u00a0a\u00a0" "sh -c \"bash -c 'git add -A'\""
             (apply str (repeat 5000 "a' ;'"))]]
    (is (= (frozen-tokenize s) (gm/tokenize s)) (pr-str s))))

(deftest tokenize-is-linear
  (testing "a 64 KB single word parses in well under the quadratic cost"
    (let [w (apply str (repeat 65536 \a))]
      (dotimes [_ 3] (gm/tokenize w))
      (let [t (System/nanoTime)
            r (gm/tokenize w)
            ms (/ (- (System/nanoTime) t) 1e6)]
        (is (= [[w]] r))
        (is (< ms 200.0) (str "took " ms " ms"))))))

(deftest the-parse-cache-is-scoped-to-one-evaluation
  (let [calls (atom 0)
        parse #(gm/memo-parse ::probe "k" (fn [] (swap! calls inc) [:v]))]
    (testing "unbound: every call parses"
      (parse) (parse)
      (is (= 2 @calls)))
    (testing "bound: one parse per key, the same value to every reader"
      (reset! calls 0)
      (gm/with-parse-cache
        (is (identical? (parse) (parse)))
        (gm/with-parse-cache (parse)))
      (is (= 1 @calls)))
    (testing "a nil answer is cached as well"
      (let [n (atom 0)]
        (gm/with-parse-cache
          (gm/memo-parse ::nil-probe "k" #(do (swap! n inc) nil))
          (gm/memo-parse ::nil-probe "k" #(do (swap! n inc) nil)))
        (is (= 1 @n))))
    (testing "nothing outlives the evaluation"
      (reset! calls 0)
      (gm/with-parse-cache (parse))
      (gm/with-parse-cache (parse))
      (is (= 2 @calls))
      (is (nil? gm/*parse-cache*)))
    (testing "another thread does not see this evaluation's cache"
      (let [seen (promise)]
        (gm/with-parse-cache
          (doto (Thread. #(deliver seen gm/*parse-cache*)) .start .join))
        (is (nil? @seen))))))
