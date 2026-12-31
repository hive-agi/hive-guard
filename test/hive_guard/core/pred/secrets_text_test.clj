;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.pred.secrets-text-test
  "The secret predicates judge the program a command RUNS, not text it only
   carries: a data here-document's body, and a proven store directory listed
   with `pass ls`."
  (:require [clojure.test :refer [deftest is are testing]]
            [hive-guard.core.pred.secrets :as s]))

(defn- ev [c] {:tool/name "Bash" :tool/input {:command c}})

(def ^:private show (str "pa" "ss sh" "ow"))

(deftest a-data-heredoc-body-is-not-a-command
  (testing "trifecta: prose naming the store's show command, written to a file, passes"
    (are [c] (false? (s/pass-value-print? (ev c)))
      (str "cat > /tmp/brief.md <<'EOF'\nRule: never run\n" show " infra/db\nEOF")
      (str "cat > /tmp/brief.md <<EOF\n" show " infra/db\nEOF\necho done")
      (str "cat <<-\"EOF\" > /tmp/b.md\n\t" show " x\n\tEOF")
      (str "tee /tmp/b.md <<'EOF' >/dev/null\n" show " x\nEOF")))
  (testing "teeth: a here-document a program runs, and a real call, still refuse"
    (are [c] (true? (s/pass-value-print? (ev c)))
      (str "bash <<'EOF'\n" show " infra/db\nEOF")
      (str "cat <<'EOF' | sh\n" show " infra/db\nEOF")
      (str "ssh host <<'EOF'\n" show " infra/db\nEOF")
      (str "cat > /tmp/b.md <<'EOF'\nx\nEOF\n" show " infra/db")
      (str "cat > /tmp/b.md <<'EOF'\n" show " infra/db")
      (str "echo '<<EOF'\n" show " infra/db\nEOF"))))

(deftest pass-ls-of-a-proven-directory-lists-names
  (let [root  (.toFile (java.nio.file.Files/createTempDirectory
                        "guard-pass-text" (make-array java.nio.file.attribute.FileAttribute 0)))
        _     (doseq [f ["Bookstore/Whatsapp/token.gpg"]]
                (let [file (java.io.File. root ^String f)]
                  (.mkdirs (.getParentFile file))
                  (spit file "dummy")))
        spec  {:match/pass-store-dir (.getPath root)}]
    (testing "trifecta: a directory proven by stat is listed"
      (are [c] (false? (s/pass-value-print? (ev c) spec))
        "pass ls Bookstore/Whatsapp"
        "pass ls Bookstore/"
        "pass list Bookstore"))
    (testing "teeth: a leaf, an unproven path, a traversal or a variable is refused"
      (are [c] (true? (s/pass-value-print? (ev c) spec))
        "pass ls Bookstore/Whatsapp/token"
        "pass ls gitea/token"
        "pass ls Bookstore/../gitea/token"
        "pass ls $P"
        "pass ls /etc"))))
