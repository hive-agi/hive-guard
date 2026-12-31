;; Copyright (c) 2026 Pedro Gomes Branquinho (BuddhiLW)
;; This file is part of hive-guard.
;; See LICENSE.
;;
;; SPDX-License-Identifier: LicenseRef-MITNC-1.1

(ns hive-guard.dispatcher-parse-test
  "THE GENERATED SCRIPT MUST PARSE. Every generated hook is Clojure text built
   out of Clojure string literals, and it is written to disk, made executable
   and run as a program that can deny a tool call. A template whose brackets do
   not balance produces text that READS like Clojure and is not compilation
   units at all \u2014 the failure surfaces at `bb` start-up, on the operator's
   machine, on every tool call.

   The defect this namespace pins (fixed 2026-11-27): `bb-script` emitted
   `(defn open! [reason] ...)` and the two tail `let`s without their closers and
   relied on the CALLER's `:open-body`/`:answer-body` strings to carry them.
   Every shipped projection happened to supply exactly the right number of
   stray `)`, so the scripts parsed \u2014 and any caller with a neutral body
   emitted `FORM 7 FAILED: EOF while reading, expected ) to match ( at [63,3]`.

   So these assertions READ the script, with `read`, to EOF. A substring check
   would have passed on the broken text; that is the whole point.

   The neutral-body case is the regression test proper: it is the reproduction,
   reduced to four arguments."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.walk]
            [hive-guard.dispatcher :as dispatcher]))

;;; ===========================================================================
;;; Reading a generated script the way bb will
;;; ===========================================================================

(defn read-all-forms
  "Every top-level form in `text`, exactly as `bb`/`load-string` would read them.

   Throws on malformed input, which is the assertion: capture nothing, let it
   propagate. Returns the vector of forms so a caller can also count them."
  [text]
  (with-open [r (java.io.PushbackReader. (java.io.StringReader. text))]
    (loop [acc []]
      (let [form (read {:eof ::eof :read-cond :allow} r)]
        (if (= ::eof form)
          acc
          (recur (conj acc form)))))))

(defn form-count-or-error
  "`[:done n]`, or `[:failed n message]` keeping the count reached, so a failure
   names the form it died on the way a hook author would see it."
  [text]
  (with-open [r (java.io.PushbackReader. (java.io.StringReader. text))]
    (loop [n 0]
      (let [form (try (read {:eof ::eof :read-cond :allow} r)
                      (catch Throwable e ::failed))]
        (cond
          (= ::eof form) [:done n]
          (= ::failed form) [:failed n]
          :else (recur (inc n)))))))

;;; ===========================================================================
;;; The reproduction, as a test
;;; ===========================================================================

(def neutral-bodies
  "A caller that emits the vendor's answer with no structural knowledge at all.

   This is the exact argument map from the bug report, minus the harness, plus
   the `:fail-body` a dispatcher now must carry (fail closed: `bb-script`
   refuses to build a script that would print `{}` and allow unjudged)."
  {:generator   "hive-guard.dispatcher-parse-test"
   :provenance  "neutral bodies: no trailing parens supplied by the caller"
   :fail-body   "(println \"{\\\"fail\\\":true}\")\n"
   :answer-body "(println :a)\n"})

(deftest a-neutral-body-still-yields-a-parseable-script
  (testing "the reproduction: neutral bodies used to emit 7 forms then EOF"
    (let [text  (dispatcher/bb-script (assoc neutral-bodies :harness :dirge))
          forms (read-all-forms text)]
      (is (vector? forms))
      (is (pos? (count forms)))
      (testing "every form is a real form, not a fragment of one"
        (is (every? #(or (seq? %) (symbol? %) (vector? %) (map? %) (set? %) (number? %) (string? %) (keyword? %) (nil? %))
                    forms)))
      (testing "the expected shape is present, by name"
        (let [defined (->> forms
                           (filter #(and (seq? %) (= 'defn (first %))))
                           (map second)
                           set)]
          (is (contains? defined 'candidate-ports))
          (is (contains? defined 'decide-form))
          (is (contains? defined 'ask))
          (is (contains? defined 'open!)))))))

(deftest neutral-bodies-do-not-shift-the-form-count
  ;; A body that opens no bracket of its own must not change the count: the
  ;; template owns the structure, so n statements are n forms of payload.
  (let [counts (into {}
                     (for [harness [:dirge :codex :kimi :opencode]]
                       [harness (form-count-or-error
                                 (dispatcher/bb-script (assoc neutral-bodies :harness harness)))]))]
    (is (every? (fn [[_ v]] (= :done (first v))) counts)
        (str "some harness emitted unreadable text with neutral bodies: " (pr-str counts)))
    (is (apply = (map second (vals counts)))
        (str "the form count must not depend on the caller's body text: " (pr-str counts)))))

(deftest a-body-is-a-statement-not-a-closer
  ;; The defect in one assertion: appending an ordinary statement must add
  ;; nothing structural. Prepending an extra closer must BREAK the parse,
  ;; which proves the template is not tolerating closers from the caller.
  (testing "an ordinary statement parses"
    (is (= :done (first (form-count-or-error
                         (dispatcher/bb-script
                          (assoc neutral-bodies :harness :dirge
                                 :answer-body "(println :a)\n(println :b)\n")))))))
  (testing "a caller that closes the template's forms is unbalanced, loudly"
    (let [[status] (form-count-or-error
                    (dispatcher/bb-script
                     (assoc neutral-bodies :harness :dirge
                            :answer-body "(println :a)))\n")))]
      (is (= :failed status)
          "if this passes, the caller is closing the template's brackets again"))))

;;; ===========================================================================
;;; candidate-ports must never throw: it runs before any fail-open handler
;;; ===========================================================================

(defn- emitted-candidate-ports
  "The `(defn candidate-ports ...)` form `text` carries, as data."
  [text]
  (->> (read-all-forms text)
       (filter #(and (seq? %) (= 'defn (first %)) (= 'candidate-ports (second %))))
       first))

(defn- call-with-resolver
  "Invoke the emitted `candidate-ports` with `resolve-hive-port` bound to
   `stub`. The emitted form is re-pointed at the stub rather than required,
   because bb-mcp is not on this library's classpath."
  [text stub]
  (let [form (emitted-candidate-ports text)
        _    (is (some? form) "the script must define candidate-ports")
        body (->> form (drop-while #(not (vector? %))) rest) ; drop docstring + argvec
        f    (eval (list 'fn [] (clojure.walk/postwalk-replace
                                 {'nrepl/resolve-hive-port stub
                                  ;; the emitted text aliases clojure.string as str;
                                  ;; an eval'd form has no alias table.
                                  'str/trim clojure.string/trim}
                                 (cons 'do body))))]
    (f)))

(deftest candidate-ports-survives-a-throwing-resolver
  ;; THE FAIL-OPEN HAZARD. `candidate-ports` is called from the tail `let`,
  ;; before the script has emitted anything at all, so a throw here kills the
  ;; hook instead of letting it print the vendor's no-op answer. A hook that
  ;; dies is a hook that blocks the tool call or panics the agent.
  (let [text (dispatcher/bb-script (assoc neutral-bodies :harness :dirge))]
    (testing "a resolver that throws is dropped, not propagated"
      (is (= [7910] (call-with-resolver text (fn [] (throw (ex-info "no bb-mcp" {})))))
          "the ladder must still offer the built-in default, as an int"))
    (testing "a resolver that answers keeps its port first"
      (is (= [7910] (call-with-resolver text (fn [] {:port nil}))))
      (is (= [7910] (call-with-resolver text (fn [] {:port 7910})))
          "distinct collapses the duplicate with the default")
      (is (= [7999 7910] (call-with-resolver text (fn [] {:port 7999})))
          "a resolved port is tried before the default"))
    (testing "a resolver returning something unusable is dropped"
      (is (= [7910] (call-with-resolver text (fn [] nil))))
      (is (= [7910] (call-with-resolver text (fn [] {:port "not-a-port"})))))))

;;; ===========================================================================
;;; EVERY harness in the repo
;;; ===========================================================================

(defn- projection-namespaces
  "Every `hive-guard.projection.*` namespace that has a source file, so a new
   harness is covered the day it is added rather than the day someone
   remembers to extend a list here."
  []
  (let [dir (io/file (System/getProperty "user.dir") "src" "hive_guard" "projection")]
    (if (.isDirectory dir)
      (->> (.listFiles dir)
           (map #(.getName ^java.io.File %))
           (keep #(when (str/ends-with? % ".clj")
                    (str "hive-guard.projection." (subs % 0 (- (count %) 4)))))
           sort
           vec)
      [])))

(defn- harness-scripts
  "`{ns-symbol dispatcher-script-fn}` for every projection that publishes one."
  []
  (into (sorted-map)
        (for [n (projection-namespaces)
              :let [_ (try (require (symbol n)) (catch Throwable _ nil))
                    v (ns-resolve (symbol n) 'dispatcher-script)]
              :when (some? v)]
          [(symbol n) @v])))

(deftest every-harness-in-the-repo-emits-a-parseable-script
  (let [scripts (harness-scripts)]
    (is (seq scripts)
        "no projection found: the scan is broken, not the repo")
    (doseq [[ns-sym f] scripts]
      (testing (str ns-sym)
        (let [text (f "Generated from 1 rule(s) covering PreToolUse.")
              [status n] (form-count-or-error text)
              pre        (or (some-> (ns-resolve ns-sym 'preamble) deref
                                     form-count-or-error second)
                             0)]
          (is (= :done status)
              (str ns-sym " emitted text that does not read to EOF; it died after "
                   n " form(s). bb would refuse to start this hook."))
          (is (= (+ 10 pre) n)
              (str ns-sym " emitted " n " forms, expected " (+ 10 pre) ": two requires, "
                   "deps/add-deps, def timeout-ms, defn candidate-ports, "
                   "defn decide-form, defn ask, the harness preamble's " pre
                   " form(s), def seen-payload, defn open!, and the tail let. "
                   "A different count means the template's structure moved.")))))))

(deftest every-harness-in-the-repo-emits-a-parseable-script-with-a-fan-out
  ;; The :fan-out branch swaps one emitted line for a three-line if-let. It is
  ;; the one other shape the template can take, and it must balance the same.
  (doseq [[ns-sym _f] (harness-scripts)]
    (testing (str ns-sym)
      (let [text (dispatcher/bb-script
                  (assoc neutral-bodies
                         :harness :dirge
                         :fan-out "hive-mcp.extensions.guard/fan-out"))
            [status n] (form-count-or-error text)]
        (is (= :done status) (str ns-sym "'s fan-out shape is unbalanced after " n " forms"))
        (is (= 10 n) "no preamble: the nine template forms plus def seen-payload")))))
