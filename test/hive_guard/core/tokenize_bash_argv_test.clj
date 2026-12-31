;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.tokenize-bash-argv-test
  "The guard's word split against the argv bash really builds.

   Random words mix ASCII, \\v, \\f, \\r, \\x1c-\\x1f, U+00A0, U+2003 and
   single/double quotes, joined by spaces and tabs. Each command is handed to
   a real bash as `printf '%s\\0' <cmd>`, and the NUL-separated words it prints
   must equal the tokens `tokenize` reads after `printf '%s\\0'`. Every
   reader that decides argv boundaries is checked the same way: the shell
   effects' `words`, idle-wait's `tokens` and `shell-space/words` for unquoted
   text.

   Skipped when bash is not on PATH.

   The alphabet leaves out what the tokenizer documents it does not model
   (`$`, backslash, backtick, globs, `~`, separators): those are a different
   question from where words break. Quoted spans are never empty, because sh
   keeps an empty quoted word that the guard's tokenizer drops by design.

   [GUARD-TOKENIZER-WHITESPACE]"
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.match :as gm]
            [hive-guard.core.shell-space :as shell-space]
            [hive-guard.idle-wait :as idle-wait]
            [hive-guard.shell :as shell]))

(def ^:private odd-chars
  "Characters `Character/isWhitespace` (or `str/trim`) treats as blank and sh
   does not, plus the Unicode spaces it does not."
  [\u000b \f \return \u001c \u001d \u001e \u001f \u00a0 \u2003])

(def ^:private gen-plain-char
  (gen/frequency [[5 (gen/elements (seq "abcXYZ019/-._=,:@%+"))]
                  [3 (gen/elements odd-chars)]]))

(def ^:private gen-unquoted
  (gen/fmap str/join (gen/vector gen-plain-char 1 6)))

(defn- gen-quoted [q forbidden]
  (gen/fmap #(str q (str/join %) q)
            (gen/vector (gen/such-that #(not (contains? forbidden %))
                                       (gen/frequency [[4 gen-plain-char]
                                                       [1 (gen/elements [\space \tab \' \"])]]))
                        1 6)))

(def ^:private gen-chunk
  (gen/frequency [[5 gen-unquoted]
                  [2 (gen-quoted "'" #{\'})]
                  [2 (gen-quoted "\"" #{\"})]]))

(def ^:private gen-word
  (gen/fmap str/join (gen/vector gen-chunk 1 3)))

(def ^:private gen-blank
  (gen/fmap str/join (gen/vector (gen/elements [" " "\t"]) 1 2)))

(def ^:private gen-command
  "Words joined by space/tab runs, optionally with leading and trailing blanks."
  (gen/let [ws  (gen/vector gen-word 1 5)
            bs  (gen/vector gen-blank (count ws))
            pre (gen/elements ["" " " "\t"])
            suf (gen/elements ["" " " "\t"])]
    (str pre (str/join (map str bs ws)) suf)))

(defn- bash-path []
  (some #(let [f (java.io.File. ^String % "bash")] (when (.canExecute f) (.getPath f)))
        (str/split (or (System/getenv "PATH") "") #":")))

(defn- bash-argv
  "The words bash passes to `printf` for `cmd`, read from a script on stdin
   so no JVM argument encoding sits between the text and bash."
  [bash cmd]
  (let [pb (doto (ProcessBuilder. ^java.util.List [bash "--noprofile" "--norc"])
             (.redirectErrorStream false))
        _  (doto (.environment pb) (.clear) (.put "LC_ALL" "C"))
        p  (.start pb)]
    (with-open [o (.getOutputStream p)]
      (.write o (.getBytes (str "printf '%s\\0' " cmd "\n") "UTF-8")))
    (let [out (String. (.readAllBytes (.getInputStream p)) "UTF-8")]
      (.waitFor p)
      (if (empty? out) [] (vec (.split out "\u0000" -1))))))

(defn- drop-last-empty [v] (if (= "" (peek v)) (pop v) v))

(defn- guard-argv [cmd]
  (vec (drop 2 (first (gm/tokenize (str "printf '%s\\0' " cmd))))))

(deftest tokenize-reads-the-argv-bash-runs
  (if-let [bash (bash-path)]
    (let [r (tc/quick-check
             400
             (prop/for-all [cmd gen-command]
               (let [want (drop-last-empty (bash-argv bash cmd))]
                 (and (= want (guard-argv cmd))
                      (= want (vec (drop 2 (@#'shell/words (str "printf '%s\\0' " cmd))))))))
             :seed 20261017)]
      (is (:pass? r) (pr-str (select-keys r [:shrunk :fail :seed]))))
    (println "SKIP tokenize-reads-the-argv-bash-runs: bash not found on PATH")))

(deftest idle-wait-tokens-read-the-argv-bash-runs
  (if-let [bash (bash-path)]
    (let [r (tc/quick-check
             200
             (prop/for-all [cmd gen-command]
               (= (drop-last-empty (bash-argv bash cmd))
                  (vec (drop 2 (@#'idle-wait/tokens (str "printf '%s\\0' " cmd))))))
             :seed 20261018)]
      (is (:pass? r) (pr-str (select-keys r [:shrunk :fail :seed]))))
    (println "SKIP idle-wait-tokens-read-the-argv-bash-runs: bash not found on PATH")))

(deftest unquoted-field-split-reads-as-bash
  (if-let [bash (bash-path)]
    (let [r (tc/quick-check
             200
             (prop/for-all [ws (gen/vector gen-unquoted 1 5) bs (gen/vector gen-blank 5)]
               (let [cmd (str/join (map str bs ws))]
                 (= (drop-last-empty (bash-argv bash cmd)) (shell-space/words cmd))))
             :seed 20261019)]
      (is (:pass? r) (pr-str (select-keys r [:shrunk :fail :seed]))))
    (println "SKIP unquoted-field-split-reads-as-bash: bash not found on PATH")))

(deftest the-review-repro
  (testing "a leading \\v is part of the head word, as bash runs ./\\v/usr/bin/ssh"
    (is (= [["\u000b/usr/bin/ssh" "-i" "k"]] (gm/tokenize "\u000b/usr/bin/ssh -i k")))
    (is (= [["/usr/bin/ssh\u2003-i" "k"]] (gm/tokenize "/usr/bin/ssh\u2003-i k")))
    (is (= [["a\rb"]] (gm/tokenize "a\rb"))))
  (testing "space, tab and newline still split"
    (is (= [["a" "b" "c"] ["d"]] (gm/tokenize " a\tb  c \n d "))))
  (testing "a command of odd characters only is not blank to sh"
    (is (= [["\u000b"]] (gm/tokenize "\u000b")))
    (is (= [] (gm/tokenize " \t\n"))))
  (testing "the head keeps its \\v, so it is not read as an absolute path"
    (is (= "\u000b/usr/bin/git" (ffirst (gm/tokenize "\u000b/usr/bin/git push"))))
    (is (not (str/starts-with? (ffirst (gm/tokenize "\u000b/usr/bin/ssh -i k")) "/")))))

(deftest shell-space-helpers
  (is (shell-space/blank? nil))
  (is (shell-space/blank? " \t\n"))
  (is (not (shell-space/blank? "\u000b")))
  (is (not (shell-space/blank? "\u2003")))
  (is (= "\u000bx\r" (shell-space/trim " \t\u000bx\r\n ")))
  (is (= ["a\u000bb" "c"] (shell-space/words "  a\u000bb\tc\n"))))

(deftest tokenize-stays-linear-with-odd-characters
  (let [w (apply str (take 65536 (cycle "a\u000b\u2003\r")))]
    (dotimes [_ 3] (gm/tokenize w))
    (let [t  (System/nanoTime)
          r  (gm/tokenize w)
          ms (/ (- (System/nanoTime) t) 1e6)]
      (is (= [[w]] r))
      (is (< ms 200.0) (str "took " ms " ms")))))
