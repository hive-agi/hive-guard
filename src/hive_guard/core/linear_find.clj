;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.linear-find
  "`re-find` as a yes or no, without the rescans of chained lookaheads.

   `(?=[\\s\\S]*A)(?=[\\s\\S]*B)` makes `re-find` read to the end of the text
   from every start. The same answer comes from separate finds:

     (?=STAR X), and a last STAR X   X matches at or after the start
     (?!STAR X)                      X matches nowhere at or after the start

   A later start sees less of the text, so the best start is the first one
   after the last match of every absent part, and each present part has to
   match from there on.

   `plan` recognises only sources of exactly this form. Every other source,
   and every plan that fails or cannot answer, is the plain `re-find`."
  (:require [clojure.string :as str])
  (:import [java.util.regex Pattern]))

;; pattern-exempt: the patterns are sources a guard rule supplies, run as given.

;;; ---------------------------------------------------------------------------
;;; Reading a pattern source. Each reader answers nil for what it does not know.
;;; ---------------------------------------------------------------------------

(def ^:private plain-escapes
  "Letters and digits whose escape stands alone. Left out on purpose: back
   references, \\G, \\Q, \\E, \\c and \\k."
  (set "bBdDsSwWhHvVnrtfaeAzZuxpP0"))

(defn- escape-end
  "Index after the escape at `i`."
  [^String s i]
  (when (< (inc i) (.length s))
    (let [c (.charAt s (inc i))]
      (when (or (plain-escapes c) (not (Character/isLetterOrDigit c)))
        (+ i 2)))))

(defn- class-end
  "Index after the character class at `i`; nested classes, intersections and a
   leading `]` are not read."
  [^String s i]
  (let [n     (.length s)
        start (if (str/starts-with? (subs s i) "[^") (+ i 2) (inc i))]
    (loop [j start]
      (when (and j (< j n))
        (case (.charAt s j)
          \\ (recur (escape-end s j))
          \] (when (< start j) (inc j))
          (\[ \&) nil
          (recur (inc j)))))))

(def ^:private group-opener
  "A group opener, or an inline flag group (which closes itself)."
  #"\((?!\?)|\(\?(?:[:=!>]|<[=!])|\(\?[idmsu]*(?:-[idmsu]+)?[:)]")

(defn- group-step
  "[index after the opener at `i`, how many groups it leaves open]."
  [^String s i]
  (let [m (.matcher ^Pattern group-opener s)]
    (.region m i (.length s))
    (when (.lookingAt m)
      [(.end m) (if (str/ends-with? (.group m) ")") 0 1)])))

(defn- atom-end
  "Index after the escape, the character class or the single character at `i`."
  [^String s i]
  (case (.charAt s i)
    \\ (escape-end s i)
    \[ (class-end s i)
    (inc i)))

(defn- step
  "[next index, depth] after the token at `i`."
  [^String s i depth]
  (case (.charAt s i)
    \( (when-let [[end opened] (group-step s i)] [end (+ depth opened)])
    \) [(inc i) (dec depth)]
    \| (when (pos? depth) [(inc i) depth])
    (when-let [end (atom-end s i)] [end depth])))

(defn- body-end
  "Index of the `)` that closes the group whose body starts at `start`, or the
   length of `s` when the body runs to its end."
  [^String s start]
  (let [n (.length s)]
    (loop [i start depth 0]
      (cond
        (= i n) (when (zero? depth) n)
        (and (zero? depth) (= \) (.charAt s i))) i
        :else (when-let [[i depth] (step s i depth)]
                (recur (long i) (long depth)))))))

(defn- star-body
  "[body, end] of the STAR body at `i`: a star over every character, not made
   lazy or possessive by what follows."
  [^String s i dotall?]
  (when-let [star (some #(when (.startsWith s ^String % (int i)) %)
                        (cond-> ["[\\s\\S]*" "[\\S\\s]*"] dotall? (conj ".*")))]
    (let [start (+ i (count star))
          end   (body-end s start)]
      (when end
        (let [body (subs s start end)]
          (when-not (#{\* \+ \? \{} (first body))
            [body end]))))))

(defn- look-at
  "{:kind :body :next} of the lookahead at `i`."
  [^String s i dotall?]
  (when-let [kind (cond (.startsWith s "(?=" (int i)) :present
                        (.startsWith s "(?!" (int i)) :absent)]
    (when-let [[body end] (star-body s (+ i 3) dotall?)]
      (when (< end (.length s))
        {:kind kind :body body :next (inc end)}))))

(defn- parts-from
  "The parts of `s` from `i` on: lookaheads, then at most one STAR body."
  [^String s i dotall?]
  (loop [i i parts []]
    (if (= i (.length s))
      parts
      (if-let [look (look-at s i dotall?)]
        (recur (:next look) (conj parts look))
        (when-let [[body end] (star-body s i dotall?)]
          (when (and (seq parts) (= end (.length s)))
            (conj parts {:kind :present :body body})))))))

(defn plan
  "How `source` is searched, as data:

     {:plan/kind :find}    the plain `re-find`
     {:plan/kind :parts    separate finds, each compiled under :plan/flags
      :plan/flags \"(?s)\" :plan/present [source ..] :plan/absent [source ..]}

   Pure. A source it does not fully recognise is a plain find."
  [source]
  (let [flags (or (re-find #"^\(\?[idmsu]+\)" source) "")
        parts (parts-from source (count flags) (str/includes? flags "s"))
        of    (fn [kind] (into [] (comp (filter #(= kind (:kind %))) (map :body)) parts))]
    (if (seq parts)
      {:plan/kind    :parts
       :plan/flags   flags
       :plan/present (of :present)
       :plan/absent  (of :absent)}
      {:plan/kind :find})))

;;; ---------------------------------------------------------------------------
;;; Searching
;;; ---------------------------------------------------------------------------

(defn- inside-pair?
  "True when `i` splits a surrogate pair of `text`. A star steps over whole
   pairs, so a match that starts there counts for some starts only."
  [^CharSequence text i]
  (and (< 0 i (.length text))
       (Character/isSurrogatePair (.charAt text (dec i)) (.charAt text i))))

(defn- first-free-start
  "The first start after the last match of `pattern`, 0 when it matches
   nowhere, ::unknown when a match splits a surrogate pair."
  [^Pattern pattern ^CharSequence text]
  (let [m (.matcher pattern text)
        n (.length text)]
    (loop [from 0]
      (cond
        (or (> from n) (not (.find m (int from)))) from
        (inside-pair? text (.start m)) ::unknown
        :else (recur (inc (.start m)))))))

(defn- present-from
  "Whether `pattern` matches at or after `from`; ::unknown as above."
  [^Pattern pattern ^CharSequence text from]
  (let [m (.matcher pattern text)]
    (cond
      (not (.find m (int from)))     false
      (inside-pair? text (.start m)) ::unknown
      :else                          true)))

(defn- parts-answer
  "true, false, or ::unknown when only the plain find can tell."
  [{:keys [present absent]} ^CharSequence text]
  (let [starts (mapv #(first-free-start % text) absent)
        from   (if (some #{::unknown} starts) ::unknown (reduce max 0 starts))]
    (cond
      (= ::unknown from)       ::unknown
      (> from (.length text))  false
      :else (reduce (fn [_ pattern]
                      (let [answer (present-from pattern text from)]
                        (if (true? answer) true (reduced answer))))
                    true present))))

(defn- compile-parts
  "The compiled parts of `source`, or nil for a plain find. A part that does
   not compile on its own leaves the whole source to the plain find."
  [source]
  (try
    (let [{:plan/keys [kind flags present absent]} (plan source)
          compiled (fn [bodies] (mapv #(re-pattern (str flags %)) bodies))]
      (when (= :parts kind)
        {:present (compiled present) :absent (compiled absent)}))
    (catch Exception _plain-find-instead nil)))

(defn finder
  "`source` ready for `found?`. THROWS on a source that does not compile, as
   `re-pattern` does."
  [source]
  {:finder/pattern (re-pattern source)
   :finder/parts   (compile-parts source)})

(defn found?
  "Exactly `(boolean (re-find pattern text))` for the finder's source."
  [{:finder/keys [pattern parts]} text]
  (let [answer (if parts
                 (try (parts-answer parts text)
                      (catch Exception _plain-find-instead ::unknown)
                      (catch StackOverflowError _plain-find-instead ::unknown))
                 ::unknown)]
    (if (= ::unknown answer)
      (boolean (re-find pattern text))
      answer)))
