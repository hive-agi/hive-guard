(ns hive-guard.diff-preview-secrets-test
  "Review round 3, F3 and F5.

   F3: the preview refuses a SUPERSET of the guard's credential-path rule
   (`dp/preview-deny-re`), one assertion per entry, plus near-misses that must
   still be previewed. Mutation `deny-list-empty` (`preview-deny-re` set to a
   pattern that never matches) fails every entry.

   F5: a quoted value under a secret key is scrubbed as one unit, quotes and
   spaces included. Mutation `no-quoted-unit` (drop the
   `secret-quoted-assignment-re` pass in `scrub`) leaks `words` and leaves a
   stray quote."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.diff-preview :as dp]))

(def preview-only-paths
  ["/home/u/.aws/config"
   "/home/u/.npmrc"
   "/home/u/.pypirc"
   "/home/u/.git-credentials"
   "/etc/nginx/.htpasswd"
   "/home/u/.vault-token"
   "/home/u/.config/gh/hosts.yml"
   "/home/u/.claude/.credentials.json"
   "/home/u/.config/gcloud/application_default_credentials.json"
   "/srv/app/service-account.json"
   "/srv/infra/prod.tfvars"
   "/srv/k8s/secrets.yaml"
   "/srv/app/config/credentials.yml.enc"])

(deftest preview-deny-list-is-a-superset
  (doseq [p preview-only-paths]
    (testing p
      (is (true? (dp/credential-file? "/" p))))))

(deftest relative-deny-entries-refused-with-no-cwd
  (doseq [p [".npmrc" "infra/prod.tfvars" "k8s/secrets.yaml" "service-account.json"]]
    (testing p
      (is (true? (dp/credential-file? nil p))))))

(deftest near-misses-are-still-previewed
  (doseq [p ["/srv/app/src/config.clj" "/srv/app/aws/config.go" "/srv/docs/tfvars.md"
             "/srv/app/src/secrets.clj" "/srv/app/npmrc.md" "/srv/app/accounts.json"]]
    (testing p
      (is (false? (dp/credential-file? "/" p))))))

(deftest denied-path-is-never-previewed-end-to-end
  (let [p (dp/preview {:guard/phase :pre-tool :guard/harness :claude-code :cwd "/"
                       :tool/name "Write"
                       :tool/input {:file_path "/srv/infra/prod.tfvars"
                                    :content "db_password = \"tf-hunter2\"\n"}})]
    (is (some? (:unavailable p)))
    (is (not (str/includes? (pr-str p) "tf-hunter2")))))

(deftest quoted-values-are-scrubbed-as-a-unit
  (doseq [[in leak] [["password = \"two words\"" "words"]
                     ["SECRET_KEY = 'x y z'" "y z"]
                     ["DB_PASSWORD=\"hunter 2\"" "hunter"]
                     ["token: 'abc def'" "def"]]]
    (testing in
      (let [out (dp/scrub in)]
        (is (not (str/includes? out leak)) out)
        (is (str/includes? out "\"REDACTED\"") out)
        (is (even? (count (re-seq #"[\"']" out))) (str "stray quote: " out))))))

(deftest bare-values-and-plain-names-unchanged
  (is (= "token: REDACTED" (dp/scrub "token: abc123")))
  (is (= "STRIPE_KEY=REDACTED" (dp/scrub "STRIPE_KEY=whatever")))
  (is (= "HOME=\"/x y\"" (dp/scrub "HOME=\"/x y\""))))
