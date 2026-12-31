;; SPDX-License-Identifier: LicenseRef-MITNC-1.1
;; Copyright (C) 2026 Pedro Gomes Branquinho (BuddhiLW)

(ns hive-guard.core.ssh-proof-test
  "The ssh key-consumer proof is an ALLOWLIST, and the read reading stays
   monotone over staging's. The round-4 bypasses are pinned as rows; the
   property is checked over GENERATED rsync `-e` strings that mix allowlisted
   tokens with every bad spelling class review has found, labelled by the
   generator rather than by the code under test."
  (:require [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]
            [hive-guard.core.match :as gm]
            [hive-guard.core.match-test :as mt]
            [hive-guard.core.ssh-proof :as proof]))

(use-fixtures :once (fn [f] (gm/register-builtin-preds!) (f)))

(def ^:private no-secret-file-read @#'mt/no-secret-file-read)
(def ^:private staging-read-targets @#'mt/staging-read-targets)
(def ^:private bash-running @#'mt/bash-running)
(defn- denied? [cmd] (gm/matches? no-secret-file-read (bash-running cmd)))
(def ^:private secret-re (re-pattern mt/secret-path-re))
(defn- secret? [targets] (boolean (some #(re-find secret-re %) targets)))

(def ^:private round-4-table
  "[command denied?]: every spelling review round 4 found, and its neighbours.
   An `-e` string is subtracted only when every token is allowlisted."
  [;; head is not exactly ssh, or ssh may resolve elsewhere
   ["rsync -e './ssh -i ~/.ssh/id_rsa' x host:y"                                   true]
   ["rsync -e '/tmp/x/ssh -i ~/.ssh/id_rsa' x host:y"                              true]
   ["rsync -e 'bin/ssh -i ~/.ssh/id_rsa' x host:y"                                 true]
   ["PATH=/tmp/x:$PATH rsync -e 'ssh -i ~/.ssh/id_rsa' x host:y"                   true]
   ["export PATH=/tmp/x:$PATH; rsync -e 'ssh -i ~/.ssh/id_rsa' x host:y"           true]
   ["rsync -e 'PATH=/tmp/x ssh -i ~/.ssh/id_rsa' x host:y"                         true]
   ["rsync -e 'env ssh -i ~/.ssh/id_rsa' x host:y"                                 true]
   ["FOO=1 rsync -e 'ssh -i ~/.ssh/id_rsa' x host:y"                               true]
   ["./rsync -e 'ssh -i ~/.ssh/id_rsa' x host:y"                                   true]
   ;; -F inside a cluster
   ["rsync -e 'ssh -vF /tmp/cfg -i ~/.ssh/id_rsa' x host:y"                        true]
   ["rsync -e 'ssh -4F/tmp/cfg -i ~/.ssh/id_rsa' x host:y"                         true]
   ["rsync -e 'ssh -qF /tmp/cfg -i ~/.ssh/id_rsa' x host:y"                        true]
   ["rsync -e 'ssh -vq -i ~/.ssh/id_rsa' x host:y"                                 true]
   ["rsync -e 'ssh -qi ~/.ssh/id_rsa' x host:y"                                    true]
   ;; command-running options in any quoting
   ["rsync -e \"ssh -o Proxy''Command=nc -i ~/.ssh/id_rsa\" x host:y"              true]
   ["rsync -e 'ssh -o Proxy''Command=nc -i ~/.ssh/id_rsa' x host:y"                true]
   ["rsync -e \"ssh -o 'ProxyCommand=cat ~/.ssh/id_rsa' -i ~/.ssh/id_rsa\" x host:y" true]
   ["rsync -e 'ssh -oPrOxYcOmMaNd=nc -i ~/.ssh/id_rsa' x host:y"                   true]
   ["rsync -e 'ssh -i ~/.ssh/id_rsa -o LoCaLcOmMaNd=x' x host:y"                   true]
   ["rsync -e 'ssh -i ~/.ssh/id_rsa -o Include=/tmp/cfg' x host:y"                 true]
   ["rsync -e 'ssh -i ~/.ssh/id_rsa -o Match=all' x host:y"                        true]
   ;; other flags that run, read or forward
   ["rsync -e 'ssh -S /tmp/sock -i ~/.ssh/id_rsa' x host:y"                        true]
   ["rsync -e 'ssh -J jump -i ~/.ssh/id_rsa' x host:y"                             true]
   ["rsync -e 'ssh -W h:22 -i ~/.ssh/id_rsa' x host:y"                             true]
   ["rsync -e 'ssh -Z -i ~/.ssh/id_rsa' x host:y"                                  true]
   ["rsync -e 'ssh -i ~/.ssh/id_rsa host' x host:y"                                true]
   ["rsync -e 'ssh -l $USER -i ~/.ssh/id_rsa' x host:y"                            true]
   ["rsync -e 'ssh -i $HOME/.ssh/id_rsa' x host:y"                                 true]
   ;; the allowlist itself
   ["rsync -e 'ssh -q -i ~/.ssh/id_rsa -o BatchMode=yes -l deploy -p 2222' x host:y" true ]
   ["rsync -e '/usr/bin/ssh -i ~/.ssh/id_rsa' x host:y"                            true ]
   ["/usr/bin/rsync -e 'ssh -i ~/.ssh/id_rsa' x host:y"                            true ]
   ["rsync -e 'ssh -o identityfile=~/.ssh/id_rsa -oStrictHostKeyChecking=no' x host:y" true ]])

(deftest round-4-bypasses-are-denied
  (doseq [[cmd want] round-4-table]
    (is (= want (denied? cmd)) cmd)))

(deftest round-4-rows-stay-monotone-over-staging
  (doseq [[cmd want] round-4-table]
    (if want
      (is (set/subset? (set (staging-read-targets cmd)) (set (gm/read-targets cmd))) cmd)
      (is (secret? (staging-read-targets cmd))
          (str "only a command staging denied may be allowed now: " cmd)))))

;;; ---------------------------------------------------------------------------
;;; Generative monotonicity
;;; ---------------------------------------------------------------------------

(def ^:private gen-key
  (gen/elements ["~/.ssh/id_rsa" "/srv/deploy/.ssh/id_ed25519" "~/.ssh/deploy_key"]))

(defn- ok
  "An allowlisted chunk: its text, and the tokens of it that survive."
  [text rest-toks] (gen/return {:text text :rest rest-toks :bad? false}))

(defn- bad [text] {:text text :bad? true})

(def ^:private gen-good-chunk
  (gen/bind gen-key
            (fn [k]
              (gen/one-of
               [(ok (str "-i " k) [])
                (ok (str "-i" k) [])
                (gen/fmap (fn [[o kw]] {:text (str o kw "=" k) :rest [] :bad? false})
                          (gen/tuple (gen/elements ["-o " "-o"])
                                     (gen/elements ["IdentityFile" "identityfile" "IDENTITYFILE"
                                                    "CertificateFile" "certificatefile"])))
                ;; inside quotes the value may be spelled `K=V`, `K= V` or `K V`
                (gen/fmap (fn [[kw sep]] {:text (str "-o '" kw sep k "'") :rest [] :bad? false})
                          (gen/tuple (gen/elements ["IdentityFile" "CertificateFile" "identityFile"])
                                     (gen/elements [" " "=" "= "])))
                (gen/fmap (fn [f] {:text f :rest [f] :bad? false})
                          (gen/elements ["-q" "-v" "-4" "-6" "-C" "-T" "-x" "-a" "-n" "-N"]))
                (ok "-p 2222" ["-p" "2222"])
                (ok "-p22" ["-p22"])
                (ok "-l deploy" ["-l" "deploy"])
                (gen/fmap (fn [o] {:text (str "-o " o) :rest ["-o" o] :bad? false})
                          (gen/elements ["BatchMode=yes" "port=22" "User=deploy"
                                         "ConnectTimeout=5" "StrictHostKeyChecking=no"
                                         "IdentitiesOnly=yes" "ServerAliveInterval=30"
                                         "ServerAliveCountMax=3" "Compression=yes"
                                         "LogLevel=ERROR"]))
                (gen/fmap (fn [o] {:text (str "-o" o) :rest [(str "-o" o)] :bad? false})
                          (gen/elements ["BatchMode=yes" "Port=22"]))]))))

(def ^:private gen-bad-command-option
  "A command-running or config-reading option in every case/quote/=/space
   spelling."
  (gen/fmap (fn [[kw case-f joiner o]]
              (let [kw (case-f kw)]
                (bad (str o (case joiner
                              :eq     (str kw "=x")
                              :space  (str "'" kw " x'")
                              :split  (str (subs kw 0 3) "''" (subs kw 3) "=x"))))))
            (gen/tuple (gen/elements ["ProxyCommand" "LocalCommand" "KnownHostsCommand"
                                      "PermitLocalCommand" "Include" "Match" "ProxyJump"
                                      "ControlPath" "UserKnownHostsFile" "SendEnv"])
                       (gen/elements [identity str/lower-case str/upper-case])
                       (gen/elements [:eq :space :split])
                       (gen/elements ["-o " "-o"]))))

(def ^:private gen-bad-chunk
  (gen/one-of
   [gen-bad-command-option
    (gen/fmap bad (gen/elements ["-F /tmp/cfg" "-F/tmp/cfg" "-vF /tmp/cfg" "-4F/tmp/cfg"
                                 "-qF /tmp/cfg" "-CS /tmp/s" "-vJ jump" "-S /tmp/s"
                                 "-J jump" "-W h:22" "-vq" "-qi ~/.ssh/id_rsa" "-Z"
                                 "-E /tmp/log" "-L 1:h:2" "-R 1:h:2" "-D 1080" "-A"
                                 "-l $USER" "-l a/b" "-p 2x" "-i $HOME/.ssh/k"
                                 "-i `cat ~/.ssh/id_rsa`" "host" "uptime"]))]))

(def ^:private gen-head
  (gen/one-of [(gen/fmap (fn [h] {:text h :rest [h] :bad? false})
                         (gen/elements ["ssh" "/usr/bin/ssh" "/bin/ssh"]))
               (gen/fmap bad (gen/elements ["./ssh" "/tmp/ssh" "/tmp/x/ssh" "bin/ssh"
                                            "PATH=/tmp/x ssh" "FOO=1 ssh" "env ssh"]))]))

(def ^:private gen-outer
  (gen/one-of [(gen/fmap (fn [h] {:text h :bad? false})
                         (gen/elements ["rsync" "/usr/bin/rsync" "rsync -avz"]))
               (gen/fmap bad (gen/elements ["PATH=/tmp/x:$PATH rsync" "FOO=1 rsync"
                                            "export PATH=/tmp/x:$PATH; rsync" "./rsync"]))]))

(def ^:private gen-case
  "A generated rsync command and whether every token of its `-e` string is on
   the allowlist (the generator's label, not the proof's)."
  (gen/let [outer   gen-outer
            head    gen-head
            good    (gen/vector gen-good-chunk 0 5)
            bads    (gen/frequency [[1 (gen/return [])] [3 (gen/vector gen-bad-chunk 1 2)]])
            order   (gen/shuffle (concat good bads))
            flag    (gen/elements ["-e" "--rsh"])
            src     (gen/elements ["x" "src/" "~/.ssh/id_rsa"])]
    (let [chunks (cons head order)
          rsh    (str/join " " (map :text chunks))]
      {:cmd    (str (:text outer) " " flag " \"" rsh "\" " src " host:/dst/")
       :rsh    rsh
       :clean? (not-any? :bad? (cons outer chunks))
       :rest   (set (mapcat :rest chunks))})))

(defspec the-read-reading-is-monotone-over-staging-on-generated-commands 3000
  (prop/for-all [{:keys [cmd]} gen-case]
    ;; every generated command copies a LOCAL source, so the narrow pull proof
    ;; never holds and nothing staging read may leave, clean -e string or not
    (set/subset? (set (staging-read-targets cmd)) (set (gm/read-targets cmd)))))

(deftest the-generator-reaches-both-sides
  (let [cases (gen/sample gen-case 400)]
    (is (some :clean? cases))
    (is (some (complement :clean?) cases))))

(deftest the-proof-is-an-allowlist-over-dequoted-tokens
  (testing "key operands are the only tokens removed"
    (is (= ["ssh" "-p" "22"] (proof/key-consumer-rest ["ssh" "-i" "k" "-p" "22"])))
    (is (= ["ssh"] (proof/key-consumer-rest ["ssh" "-o" "IdentityFile k"]))))
  (testing "anything not on the list refuses the proof"
    (doseq [toks [["./ssh" "-i" "k"] ["ssh" "-vF" "c"] ["ssh" "-o" "ProxyCommand=x"]
                  ["ssh" "-i" "k" "host"] ["ssh" "-o" "Port=$P"] ["ssh" "-Q"]]]
      (is (nil? (proof/key-consumer-rest toks)) (pr-str toks)))))
