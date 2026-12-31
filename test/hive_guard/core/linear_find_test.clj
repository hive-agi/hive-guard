;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.linear-find-test
  "A planned find answers exactly what `re-find` answers, and its work grows
   with the input, not with the square of it."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.linear-find :as lf]
            [hive-guard.core.match :as gm])
  (:import [java.util.regex PatternSyntaxException]))

;;; ---------------------------------------------------------------------------
;;; Generators
;;; ---------------------------------------------------------------------------

(def ^:private gen-text
  "Short texts over a small alphabet: line ends, a word break, both cases, a
   surrogate pair and its two halves alone."
  (gen/fmap str/join
            (gen/vector (gen/frequency
                         [[8 (gen/elements ["a" "b" "A" " "])]
                          [2 (gen/elements ["\n" "\r\n" "_"])]
                          [1 (gen/elements ["\uD83D\uDE00" "\uD83D" "\uDE00"])]])
                        0 10)))

(def ^:private gen-atom
  (gen/elements ["a" "b" "ab" "ba" "B" " " "." "\\n" "\\s" "\\S" "\\w"
                 "[ab]" "[^a]" "[|)(]" "[^\\s]" "\\b" "\\B" "^" "$" "\\A" "\\z" "\\Z"
                 "(a|b)" "(?:a|ab)" "(?:a|)" "(?:ab)?" "(?i:a)" "(?i)b"
                 "(a|b)*" "(?:a|b )+" "(ab?)*" "(?:a*b)+?"
                 "(?<=a)" "(?<!b)" "(?<=\\s)" "(?=b)" "(?!a)" "(?>a|ab)"
                 "a*" "b+" "a*?" "b++" "a{2}" ".*" "[^b]*" "\\(" "\\|"
                 "[\\uDC00-\\uDFFF]" "\\uD83D"]))

(def ^:private gen-body
  "What follows the leading star of a part; the empty body included."
  (gen/fmap str/join (gen/vector gen-atom 0 3)))

(def ^:private gen-star (gen/elements ["[\\s\\S]*" "[\\S\\s]*" ".*"]))

(def ^:private gen-flags
  (gen/elements ["(?s)" "(?is)" "(?si)" "(?sm)" "(?ism)" "(?su)"]))

(def ^:private gen-form
  "Patterns of the recognised forms, always under DOTALL."
  (gen/let [flags gen-flags
            looks (gen/vector (gen/let [op   (gen/elements ["(?=" "(?!"])
                                        star gen-star
                                        body gen-body]
                                (str op star body ")"))
                              1 3)
            tail  (gen/one-of [(gen/return "")
                               (gen/fmap str/join (gen/tuple gen-star gen-body))])]
    (str flags (str/join looks) tail)))

(def ^:private gen-near-form
  "Patterns that look like the recognised forms and mostly are not: loose
   flags, alternation, quantified parts, back references, missing stars."
  (let [piece (gen/one-of
               [gen-atom
                gen-star
                (gen/elements ["|" "*" "?" "+" "{0}" "{0,1}" "(" ")" "\\1" "\\G" "(?m)" "(?-s)"
                               "(?x)" "\\Q(\\E" "[]a]" "[a[b]]" "[ab&&[^a]]" "(?<n>a)" "\\k<n>"])
                (gen/let [op   (gen/elements ["(?=" "(?!" "(?<=" "(?:" "("])
                          star (gen/one-of [gen-star (gen/elements ["" ".*+" ".*?" "[\\s\\S]*?" "[\\s\\S]+"])])
                          body gen-body
                          alt  (gen/elements ["" "" "|a" "|"])]
                  (str op star body alt ")"))])]
    (gen/let [flags  (gen/elements ["" "(?i)" "(?s)" "(?m)" "(?sm)" "(?x)" "(?d)" "(?s)(?i)"])
              anchor (gen/elements ["" "" "^" "\\A" "^?" "^*"])
              pieces (gen/vector piece 1 4)]
      (str flags anchor (str/join pieces)))))

(defn- same-answer?
  "True when the planned find and `re-find` agree on `text`; a source that
   does not compile has to be refused by both."
  [source text]
  (let [answer (fn [f] (try (f) (catch PatternSyntaxException _refused :refused)))]
    (= (answer #(boolean (re-find (re-pattern source) text)))
       (answer #(lf/found? (lf/finder source) text)))))

;;; ---------------------------------------------------------------------------
;;; Equality
;;; ---------------------------------------------------------------------------

(defspec a-recognised-form-answers-what-re-find-answers 60000
  (prop/for-all [source gen-form, text gen-text]
    (same-answer? source text)))

(defspec a-near-form-answers-what-re-find-answers 60000
  (prop/for-all [source gen-near-form, text gen-text]
    (same-answer? source text)))

(defspec every-generated-form-is-recognised 2000
  (prop/for-all [source gen-form]
    (not= :find (:plan/kind (lf/plan source)))))

;;; ---------------------------------------------------------------------------
;;; Recognition
;;; ---------------------------------------------------------------------------

(deftest the-recognised-forms
  (is (= {:plan/kind :parts :plan/flags "(?i)"
          :plan/present ["\\bnc\\b" "\\d+"] :plan/absent []}
         (lf/plan "(?i)(?=[\\s\\S]*\\bnc\\b)(?=[\\s\\S]*\\d+)")))
  (is (= {:plan/kind :parts :plan/flags "(?s)"
          :plan/present ["(?:b|c)"] :plan/absent ["a"]}
         (lf/plan "(?s)(?!.*a).*(?:b|c)")))
  (is (= {:plan/kind :parts :plan/flags ""
          :plan/present ["a[)|]" "b"] :plan/absent []}
         (lf/plan "(?=[\\s\\S]*a[)|])[\\S\\s]*b"))))

(deftest everything-else-stays-a-plain-find
  (doseq [source ["nc" "" "(?s)" "(?s).*a" "(?s).*a|b"
                  "(?=.*a)(?=.*b)"                       ; no DOTALL
                  "(?s)(?=.*a)b"                         ; the tail has no star
                  "(?s)(?=.*a|b)" "(?s)(?=.*a)|(?=.*b)"  ; alternation
                  "(?s)(?=.*a).*b|c"
                  "(?s)(?=.*a)?(?=.*b)"                  ; quantified part
                  "(?s)(?=.*(a))(?=.*\\1)"               ; back reference
                  "(?s)(?=.*(?<n>a))(?=.*\\k<n>)"
                  "(?s)(?=.*+a)" "(?s)(?=.*?a)" "(?s)(?=a)(?=.*b)"
                  "(?s)(?=.*\\Ga)" "(?s)(?=.*\\Q)\\E)" "(?s)(?=.*\\c))"
                  "(?sx)(?=.*a)" "(?s)(?=.*(?x:a))" "(?s-i)(?=.*a)"
                  "(?s)(?=.*[]a])" "(?s)(?=.*[a[b]])" "(?s)(?=.*[a&&b])"
                  "(?s)(?=.*a)(?i)(?=.*b)"
                  ;; anchored at the start: `re-find` tries one start only
                  "(?s)^(?!.*a).*b" "(?m)^(?![\\s\\S]*a)b" "\\A(?=[\\s\\S]*a)"
                  "(?s)(?=.*a"]]
    (testing source
      (is (= {:plan/kind :find} (lf/plan source))))))

(deftest a-source-that-does-not-compile-still-throws
  (is (thrown? PatternSyntaxException (lf/finder "(?s)(?=.*a"))))

(deftest a-plan-that-throws-falls-back-to-the-plain-find
  (let [broken (assoc (lf/finder "(?s)(?!.*a).*b")
                      :finder/parts {:present [nil] :absent []})]
    (is (true? (lf/found? broken "a b")))
    (is (false? (lf/found? broken "b a")))))

(deftest a-start-inside-a-surrogate-pair-is-left-to-the-plain-find
  (doseq [source ["(?s)(?=.*[\\uDC00-\\uDFFF])(?=.*a)" "(?s)(?!.*[\\uDC00-\\uDFFF]).*a"
                  "(?s)(?!.*\\uDE00)(?=.*)" "(?s)(?=.*(?<=\\uD83D))"]
          text   ["\uD83D\uDE00" "a\uD83D\uDE00" "\uD83D\uDE00a" "\uDE00a" "a\uD83D" ""]]
    (testing (pr-str source text)
      (is (same-answer? source text)))))

;;; ---------------------------------------------------------------------------
;;; Work
;;; ---------------------------------------------------------------------------

(defn- counted
  "`text` as a CharSequence that adds each character read to `reads`."
  [^String text ^java.util.concurrent.atomic.AtomicLong reads]
  (reify CharSequence
    (length [_] (.length text))
    (charAt [_ i] (.incrementAndGet reads) (.charAt text i))
    (subSequence [_ from to] (.subSequence text from to))
    (toString [_] text)))

(defn- reads-per-char
  [source text]
  (let [reads (java.util.concurrent.atomic.AtomicLong.)]
    (lf/found? (lf/finder source) (counted text reads))
    (quot (.get reads) (count text))))

(deftest the-work-is-linear-in-the-input
  (let [filler (fn [n unit] (apply str (repeat (quot n (count unit)) unit)))]
    (doseq [[label source text]
            [["both parts missing" "(?i)(?=[\\s\\S]*\\bnc\\b)(?=[\\s\\S]*\\d{1,3}(?:\\.\\d{1,3}){3})"
              (filler 4000 "(defn f [x] y) ")]
             ["the second part missing" "(?i)(?=[\\s\\S]*\\bnc\\b)(?=[\\s\\S]*\\d{1,3}(?:\\.\\d{1,3}){3})"
              (filler 4000 "a nc in text ")]
             ["a surrogate pair in the text" "(?i)(?=[\\s\\S]*\\bnc\\b)(?=[\\s\\S]*\\d{1,3}(?:\\.\\d{1,3}){3})"
              (filler 4000 "a nc in text \uD83D\uDE00 ")]
             ["a consuming tail" "(?s)(?=.*\\bwrite-form\\b).*src/core"
              (filler 4000 "write-form of a ")]
             ["an absent part" "(?s)(?!.*catalog\\.zig).*setErrorFmt\\s*\\("
              (filler 4000 "plain zig text ")]]]
      (testing label
        (is (> 100 (reads-per-char source text)))))))

(deftest the-guard-uses-the-plan
  (testing "a rule matches and does not match as before"
    (let [rule {:rule/match {:match/input-pattern "(?i)(?=[\\s\\S]*\\bnc\\b)(?=[\\s\\S]*\\d{1,3}(?:\\.\\d{1,3}){3})"}}
          event (fn [command] {:tool/name "Bash" :tool/input {:command command}})]
      (is (true? (gm/matches? rule (event "203.0.113.9 | nc"))))
      (is (false? (gm/matches? rule (event "nc is a tool"))))
      (testing "and a 24 KB input takes milliseconds (7.5 s with the plain find)"
        (let [text    (apply str (repeat 1600 "(defn f [x] y) "))
              started (System/nanoTime)]
          (is (false? (gm/matches? rule (event text))))
          (is (> 3000 (quot (- (System/nanoTime) started) 1000000))))))))
