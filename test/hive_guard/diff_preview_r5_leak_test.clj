(ns hive-guard.diff-preview-r5-leak-test
  "Review round 4, F-C and F-D (verdict 20261217151118-1348ad83): no secret
   from the file on disk reaches the question the operator reads.

   Mutations that kill these tests (each run by hand with with-redefs):
   - F-C `canonical-path` -> identity: `a-symlink-to-a-credential-file` and
     `a-dot-segment-path` fail (the lexical path names no credential file).
   - F-D `*context-lines*` -> 3: every `disk-context-never-shown` case fails
     (YAML `pw:`, XML `<password>`, a .pgpass line and `sshpass -p` are
     shapes `scrub` does not know, so they were shown verbatim)."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.diff-preview :as dp]))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-r5-leak" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- pre-tool [cwd tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :cwd cwd
   :tool/name tool :tool/input input})

(def ^:private deny {:guard/verdict :deny :guard/reason "no edits here"})

(defn- reason [ev] (:guard/reason (dp/attach deny ev)))

(defn- mkdirs [p] (.mkdirs (java.io.File. ^String p)) p)

;;; --- F-C --------------------------------------------------------------------

(deftest a-symlink-to-a-credential-file
  (let [home (tmp-dir)
        kube (str (mkdirs (str home "/.kube")) "/config")
        work (mkdirs (str home "/work"))
        link (str work "/k.yaml")]
    (spit kube "users:\n- name: u\n  user:\n    client-key-data: S3CR3TKEYDATA\n    token: tok\n")
    (java.nio.file.Files/createSymbolicLink
     (java.nio.file.Paths/get link (make-array String 0))
     (java.nio.file.Paths/get kube (make-array String 0))
     (make-array java.nio.file.attribute.FileAttribute 0))
    (is (dp/credential-file? nil link) "the link is judged as the file it reaches")
    (doseq [ev [(pre-tool work "Edit" {:file_path link :old_string "name: u" :new_string "name: v"})
                (pre-tool work "Write" {:file_path "k.yaml" :content "x"})
                (pre-tool work "apply_patch"
                          {:command "*** Begin Patch\n*** Update File: k.yaml\n@@\n- name: u\n+- name: v\n*** End Patch"})]]
      (let [r (reason ev)]
        (is (not (str/includes? r "S3CR3TKEYDATA")) (str (:tool/name ev)))
        (is (str/includes? r "credentials") (str (:tool/name ev)))))))

(deftest a-dot-segment-path
  (let [home (tmp-dir)
        kube (str (mkdirs (str home "/.kube")) "/config")
        dotted (str home "/.kube/./config")]
    (spit kube "token: S3CR3TTOKEN\na: 1\n")
    (is (dp/credential-file? nil dotted))
    (is (not (str/includes? (reason (pre-tool home "Edit" {:file_path dotted :old_string "a: 1" :new_string "a: 2"}))
                            "S3CR3TTOKEN")))
    (testing "an absent file under a linked directory is judged by its parent's real path"
      (let [sshd (mkdirs (str home "/.ssh"))
            link (str home "/s")]
        (java.nio.file.Files/createSymbolicLink
         (java.nio.file.Paths/get link (make-array String 0))
         (java.nio.file.Paths/get sshd (make-array String 0))
         (make-array java.nio.file.attribute.FileAttribute 0))
        (is (dp/credential-file? nil (str link "/id_new")))))))

(deftest an-ordinary-file-is-still-previewed
  (let [dir (tmp-dir)
        f   (str dir "/plain.txt")]
    (spit f "one\ntwo\n")
    (is (not (dp/credential-file? nil f)))
    (is (string? (:diff (dp/preview (pre-tool dir "Edit" {:file_path f :old_string "two" :new_string "three"})))))))

;;; --- F-D --------------------------------------------------------------------

(def ^:private disk-secrets
  "File text whose secret line sits just before the edited line, in a syntax
   `scrub` does not know, and the secret it must never show."
  [["app.yaml"    "a: 1\npw: hunter2ww\nb: 2\n"                       "hunter2ww"]
   ["conf.xml"    "<c>\n<password>xmlhunter2</password>\n<b>2</b>\n</c>\n" "xmlhunter2"]
   ["db.txt"      "x\nhost:5432:db:admin:pgpw77\nb 2\n"               "pgpw77"]
   ["deploy.sh"   "set -e\nsshpass -p 'sshpw99' ssh host\nb 2\n"      "sshpw99"]])

(deftest disk-context-never-shown
  (doseq [[name text secret] disk-secrets]
    (let [dir (tmp-dir)
          f   (str dir "/" name)
          b   (if (str/includes? text "<b>2</b>") "<b>2</b>" (if (str/includes? text "b: 2") "b: 2" "b 2"))]
      (spit f text)
      (let [p (dp/preview (pre-tool dir "Edit" {:file_path f :old_string b :new_string (str/replace b "2" "3")}))]
        (is (string? (:diff p)) name)
        (is (not (str/includes? (str (:diff p)) secret)) name)
        (is (not (str/includes? (reason (pre-tool dir "Edit" {:file_path f :old_string b
                                                               :new_string (str/replace b "2" "3")}))
                                secret))
            name)))))
