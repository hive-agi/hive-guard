;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.shell-space
  "The characters sh splits words on, and the blank / trim / split tests built
   from them.

   sh separates words on space, tab and newline only (the blanks of its lexer
   and the default IFS). `Character/isWhitespace`, `str/blank?`, `str/trim`
   and the regex class `\\s` all admit more: \\v, \\f, \\r, \\x1c-\\x1f,
   U+2003 and the rest. A reader that decides argv or command boundaries with
   those sees a different argv than the shell runs: a leading \\v before
   `/usr/bin/ssh` reads as the absolute path, while bash runs the relative
   `./\\v/usr/bin/ssh`. Every such reader in the guard uses this namespace
   instead, so the only word breaks are the ones sh makes.

   Pure; never throws on a string.")

(defn blank-char?
  "True for a character sh splits words on: space, tab or newline. Every other
   character, whatever `Character/isWhitespace` says of it, is an ordinary
   word character to sh."
  [c]
  (let [ci (int c)]
    (or (== ci 32) (== ci 9) (== ci 10))))

(defn blank?
  "True when `s` is nil or holds only space, tab and newline: text in which sh
   finds no word. The sh counterpart of `str/blank?`."
  [^CharSequence s]
  (or (nil? s)
      (let [n (.length s)]
        (loop [i 0]
          (cond
            (== i n)                      true
            (blank-char? (.charAt s i))   (recur (inc i))
            :else                         false)))))

(defn trim
  "`s` without its leading and trailing space, tab and newline. The sh
   counterpart of `str/trim`, which strips every character up to U+0020."
  [^String s]
  (let [n (.length s)
        b (loop [i 0]
            (if (and (< i n) (blank-char? (.charAt s i))) (recur (inc i)) i))
        e (loop [j n]
            (if (and (> j b) (blank-char? (.charAt s (dec j)))) (recur (dec j)) j))]
    (subs s b e)))

(defn words
  "`s` split on runs of space, tab and newline, empty pieces dropped. No
   quoting: the split sh's field splitting makes of an unquoted expansion."
  [s]
  (into [] (remove empty?) (.split ^String (trim (or s "")) "[ \\t\\n]+")))
