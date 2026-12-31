(ns hive-guard.core.pred.credential-text-test
  "A JSON file that shares a credential extension (.pfx) is readable; a
   binary PKCS#12-shaped one, an empty one and a missing one stay refused.
   Every file is a throwaway of dummy bytes, never a real credential."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.match :as match]
            [hive-guard.core.pred.credential-text :as ct]))

(def ^:private reads-path
  "(?i)(\\.ssh/(?![^/\\s]*(\\.pub|known_hosts|authorized_keys))|(^|/)id_(rsa|dsa|ecdsa|ed25519)(?!\\.pub)|\\.(pem|p12|pfx|jks|keystore|ppk|kdbx)$|(^|/)[^/]+\\.key$)")

(def ^:private exempt "(?i)\\.pfx$")

(defn- temp-dir []
  (.getPath (.toFile (java.nio.file.Files/createTempDirectory
                      "guard-credential-text" (make-array java.nio.file.attribute.FileAttribute 0)))))

(defn- put! [dir name content]
  (let [f (io/file dir name)]
    (io/make-parents f)
    (if (bytes? content)
      (with-open [o (io/output-stream f)] (.write o ^bytes content))
      (spit f content))
    (.getPath f)))

(defn- fixtures []
  (let [d (temp-dir)]
    {:dir    d
     :json   (put! d "fx/graphene.pfx" "  {\"author\": \"x\", \"shader\": \"s.wgsl\"}")
     :array  (put! d "fx/list.pfx" "[1, 2]")
     :der    (put! d "certs/bundle.pfx" (byte-array [0x30 0x82 0x01 0x02 0x02 0x01 0x03]))
     :empty  (put! d "certs/empty.pfx" "")
     :pem    (put! d "certs/server.pem" "{\"not\": \"exempt by extension\"}")}))

(defn- sh [command & [cwd]]
  {:guard/phase :pre-tool :tool/name "Bash"
   :tool/input (cond-> {:command command} cwd (assoc :working_directory cwd))})

(defn- read-tool [path]
  {:guard/phase :pre-tool :tool/name "Read" :tool/input {:file_path path}})

(def ^:private shell-spec {:match/reads-path reads-path :match/text-exempt-path exempt})
(def ^:private input-spec {:match/credential-input {:file_path (str ".*" reads-path ".*")}
                           :match/text-exempt-path exempt})

(deftest text-file-sniffs-the-first-non-blank-byte
  (let [{:keys [json array der empty dir]} (fixtures)]
    (is (ct/text-file? json))
    (is (ct/text-file? array))
    (is (not (ct/text-file? der)))
    (is (not (ct/text-file? empty)))
    (is (not (ct/text-file? (str dir "/missing.pfx"))))
    (is (not (ct/text-file? dir)) "a directory is not text")
    (is (ct/text-file? dir "fx/graphene.pfx") "relative path resolved against cwd")))

(deftest shell-read-of-a-json-pfx-is-allowed-and-a-binary-one-refused
  (let [{:keys [json der empty pem dir]} (fixtures)
        reads? #(ct/pred-shell-reads-credential % shell-spec)]
    (testing "exempt: JSON text under .pfx"
      (is (not (reads? (sh (str "cat " json)))))
      (is (not (reads? (sh "head -c 200 fx/graphene.pfx" dir)))))
    (testing "still refused"
      (is (reads? (sh (str "cat " der))) "DER-shaped .pfx")
      (is (reads? (sh (str "cat " empty))) "empty .pfx")
      (is (reads? (sh (str "cat " dir "/nope.pfx"))) "missing .pfx")
      (is (reads? (sh (str "cat " pem))) ".pem is not in the exempt set even when it is text")
      (is (reads? (sh (str "cat " json " " der))) "one exempt target does not clear another")
      (is (reads? (sh "cat /srv/me/.ssh/id_ed25519"))))
    (testing "without :match/text-exempt-path nothing is exempt"
      (is (ct/pred-shell-reads-credential (sh (str "cat " json)) {:match/reads-path reads-path})))))

(deftest read-tool-of-a-json-pfx-is-allowed-and-a-binary-one-refused
  (let [{:keys [json der pem]} (fixtures)
        opens? #(ct/pred-input-credential-path % input-spec)]
    (is (not (opens? (read-tool json))))
    (is (opens? (read-tool der)))
    (is (opens? (read-tool pem)))
    (is (opens? (read-tool "/srv/me/.ssh/id_rsa")))
    (is (not (opens? (read-tool "/srv/me/src/core.clj"))))
    (is (not (opens? {:tool/name "Read" :tool/input {}})))))

(deftest predicates-are-registered
  (is (contains? (match/registered-preds) :pred/shell-reads-credential))
  (is (contains? (match/registered-preds) :pred/input-credential-path)))

(deftest rule-shaped-match-spec-goes-through-the-engine
  (let [{:keys [json der]} (fixtures)
        rule {:rule/id :t/no-secret-file-read
              :rule/match {:match/tool ["Bash"]
                           :match/pred :pred/shell-reads-credential
                           :match/reads-path reads-path
                           :match/text-exempt-path exempt}}]
    (is (not (match/matches? rule (sh (str "cat " json)))))
    (is (match/matches? rule (sh (str "cat " der))))))

(deftest live-secret-file-rules-exempt-a-tessera-json-manifest
  ;; frictions 20261108034911-2672ea21 and 20261108155659-212d86f3: cat and
  ;; Read of tessera/out/effects/graphene_fermi.pfx (a JSON layer-effect
  ;; manifest) were refused. These are the match specs the live entry
  ;; 20260914162234-23e9c2bf carries for :guard/no-secret-file-read and
  ;; :guard/no-secret-file-open.
  (let [d        (temp-dir)
        manifest (put! d "tessera/out/effects/graphene_fermi.pfx"
                       "{\"author\": \"fosfora\", \"name\": \"graphene_fermi\", \"shader\": \"g.wgsl\", \"inputs\": []}\n")
        der      (put! d "tessera/out/effects/bundle.pfx"
                       (byte-array [0x30 0x82 0x0a 0x1b 0x02 0x01 0x03]))
        live-re  "(?i)(\\.ssh/(?![^/\\s]*(\\.pub|known_hosts|authorized_keys))|\\.gnupg/|\\.password-store/|\\.aws/credentials|\\.kube/config|\\.docker/config\\.json|\\.m2/settings\\.xml|(^|/)\\.(netrc|pgpass|my\\.cnf)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)(?!\\.pub)|(^|/)\\.env(rc)?(\\.[A-Za-z0-9_-]+)?$|\\.(pem|p12|pfx|jks|keystore|ppk|kdbx)$|(^|/)[^/]+\\.key$)"
        file-read {:rule/id :guard/no-secret-file-read
                   :rule/match {:match/tool ["Bash" "mcp__hive__bash"]
                                :match/pred :pred/shell-reads-credential
                                :match/text-exempt-path "(?i)\\.pfx$"
                                :match/reads-path live-re}}
        file-open {:rule/id :guard/no-secret-file-open
                   :rule/match {:match/tool ["Read" "mcp__emacs__read_file"]
                                :match/input-pattern "(?i)\\.(pem|p12|pfx|jks|keystore|ppk|kdbx)\\b"
                                :match/pred :pred/input-credential-path
                                :match/credential-input {:file_path ".*" :path ".*"}
                                :match/text-exempt-path "(?i)\\.pfx$"}}]
    (testing "a JSON .pfx manifest is readable"
      (is (not (match/matches? file-read (sh (str "cat " manifest)))))
      (is (not (match/matches? file-read (sh "cat out/effects/graphene_fermi.pfx"
                                             (str d "/tessera")))))
      (is (not (match/matches? file-open (read-tool manifest)))))
    (testing "binary PKCS#12 (DER, first byte 0x30) stays refused"
      (is (match/matches? file-read (sh (str "cat " der))))
      (is (match/matches? file-open (read-tool der)))
      (is (match/matches? file-open {:guard/phase :pre-tool :tool/name "mcp__emacs__read_file"
                                     :tool/input {:path der}})))
    (testing "other credentials are untouched by the exemption"
      (is (match/matches? file-read (sh "cat /srv/me/.ssh/id_ed25519"))))))
