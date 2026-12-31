;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.write-targets-operands-test
  "Copy DESTINATIONS through the argv operand reader.

   `write-targets` used to name a copy verb's destination as its last flagless
   operand. That misses every spelling where the destination is a flag value:
   `cp -t dir/ src.clj`, `--target-directory=dir/`, the getopt_long
   abbreviations `--target=dir/` and `--t=dir/`, and an env-prefixed head. The
   new reading comes from `hive-guard.core.argv`, the reader `read-targets`
   already uses, and it is MONOTONE: old targets UNION new targets, never
   fewer."
  (:require [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.argv :as argv]
            [hive-guard.core.match :as gm]))

(defn- writes? [target command]
  (boolean (some #{target} (gm/write-targets command))))

(deftest target-directory-spellings-name-the-destination
  (doseq [cmd ["cp -t dir/ src.clj"
               "cp -tdir/ src.clj"
               "cp -vt dir/ src.clj"
               "cp --target-directory dir/ src.clj"
               "cp --target-directory=dir/ src.clj"
               "cp --target=dir/ src.clj"
               "cp --t=dir/ src.clj"
               "cp --targ dir/ src.clj"
               "cp src.clj --target-directory=dir/"
               "mv -t dir/ a.clj b.clj"
               "ln -s -t dir/ a.clj"
               "install -m 600 -t dir/ a.clj"]]
    (is (writes? "dir/" cmd) cmd)))

(deftest env-prefixed-and-redirected-copies-name-the-destination
  (is (writes? "dst.clj" "FOO=1 cp src.clj dst.clj"))
  (is (writes? "dst.clj" "cp src.clj dst.clj 2>/dev/null"))
  (is (writes? "dir/" "LC_ALL=C cp --target=dir/ src.clj")))

(deftest flag-values-are-not-mistaken-for-the-destination
  (testing "-S takes a suffix, so the destination is still the last operand"
    (is (writes? "dst.clj" "cp -S .bak src.clj dst.clj")))
  (testing "-t makes every operand a source: the new reading adds dir/ only"
    (is (= ["dir/"] (argv/copy-destinations ["cp" "-t" "dir/" "a" "b"])))))

(deftest copy-destinations-reads-the-operand-or-the-target-flag
  (is (= ["b"] (argv/copy-destinations ["cp" "a" "b"])))
  (is (= ["d"] (argv/copy-destinations ["cp" "--target=d" "a"])))
  (is (= ["d"] (argv/copy-destinations ["mv" "-td" "a"])))
  (is (= ["host:/dst"] (argv/copy-destinations ["scp" "-i" "k" "a" "host:/dst"])))
  (is (empty? (argv/copy-destinations ["cp"])))
  (is (empty? (argv/copy-destinations ["cp" "-t"]))))

(deftest non-copy-commands-are-unchanged
  (is (empty? (gm/write-targets "ls -t dir/")))
  (is (empty? (gm/write-targets "grep --target=dir/ x"))))

;;; Monotone: the old reading is a subset of the new one.

(def ^:private old-dest-verbs #{"cp" "mv" "install" "rsync" "ln"})

(defn- old-dest-reading
  "The pre-change copy-destination reading, kept here as the reference: the
   last flagless operand of a dest verb, per whitespace-split segment."
  [command]
  (let [toks (str/split (str/trim command) #"\s+")
        head (last (str/split (first toks) #"/"))]
    (when (old-dest-verbs head)
      (some-> (seq (remove #(str/starts-with? % "-") (rest toks))) last vector))))

(def ^:private gen-copy
  (gen/let [verb  (gen/elements ["cp" "mv" "ln" "install" "rsync" "/bin/cp"])
            flags (gen/vector (gen/elements ["-v" "-r" "-a" "-f" "-t d/" "-td/"
                                             "--target-directory=d/" "--target=d/"
                                             "--t=d/" "-S .bak" "--force" "--"])
                              0 3)
            ops   (gen/vector (gen/elements ["a.clj" "src/b.clj" "c" "dst/"]) 1 3)
            order gen/boolean]
    (str/join " " (concat [verb] (if order (concat flags ops) (concat ops flags))))))

(defspec new-reading-never-drops-an-old-destination 2000
  (prop/for-all [cmd gen-copy]
    (set/subset? (set (old-dest-reading cmd)) (set (gm/write-targets cmd)))))
