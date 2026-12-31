;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.interpreter-reads-test
  "Ported from hive-knowledge.guard.interpreter-reads-test (staging 2cd114e).
   The registration check runs only where hive-system.pattern is on the
   classpath; the path cases run on whichever scanner is active."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.core.interpreter-reads :as interpreter-reads]))

(deftest every-pattern-is-registered-with-the-pattern-subsystem
  (if-let [match? (and (interpreter-reads/via-pattern-subsystem?)
                       (requiring-resolve 'hive-system.pattern.core/match?))]
    (doseq [id (keys interpreter-reads/patterns)]
      (is (contains? (match? id "") :ok) (str id " resolves")))
    (is (not (interpreter-reads/via-pattern-subsystem?))
        "without hive-system.pattern the regex fallback is active")))

(deftest each-interpreter-read-yields-its-path
  (testing "clojure slurp, with any whitespace"
    (is (= ["src/a.clj"] (interpreter-reads/paths "(slurp \"src/a.clj\")")))
    (is (= ["m"] (interpreter-reads/paths "(slurp\n\"m\")"))))
  (testing "python open without a mode, and with a read mode"
    (is (= ["f.py"] (interpreter-reads/paths "open('f.py')")))
    (is (= ["g"] (interpreter-reads/paths "open(\"g\", 'rb')")))
    (is (= ["k"] (interpreter-reads/paths "open( 'k' , \"rt+\" )"))))
  (testing "pathlib read_text / read_bytes"
    (is (= ["p.txt"] (interpreter-reads/paths "Path('p.txt').read_text()")))
    (is (= ["q"] (interpreter-reads/paths "Path(\"q\") .read_bytes("))))
  (testing "clojure.java.io reader"
    (is (= ["r.edn"] (interpreter-reads/paths "(io/reader \"r.edn\")"))))
  (testing "inside a heredoc body"
    (is (= ["/etc/x"]
           (interpreter-reads/paths "python3 - <<EOF\nprint(open('/etc/x').read())\nEOF")))))

(deftest a-write-mode-or-no-interpreter-is-not-a-read
  (is (empty? (interpreter-reads/paths "open('h', 'w')")))
  (is (empty? (interpreter-reads/paths "cat a > b")))
  (is (empty? (interpreter-reads/paths nil))))
