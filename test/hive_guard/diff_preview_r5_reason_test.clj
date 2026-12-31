(ns hive-guard.diff-preview-r5-reason-test
  "Review round 4, F-E, F-F and F-G (verdict 20261217151118-1348ad83).

   Mutations that kill these tests (each run by hand with with-redefs):
   - F-E `key-marker?` -> (constantly false): `a-key-body-cut-from-its-begin`
     fails (the body line and END line are shown).
   - F-F `own-reason` -> ex-message: `a-foreign-exception-never-quotes-the-file`
     fails (Jackson quotes the file's first token into the reason).
   - F-G the `(?<=[a-z])pass...` alternative removed from secret-key-words:
     `a-glued-pass-key-is-scrubbed` fails."
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.diff-preview :as dp]))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-r5-reason" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- pre-tool [cwd tool input]
  {:guard/phase :pre-tool :guard/harness :claude-code :cwd cwd
   :tool/name tool :tool/input input})

(def ^:private deny {:guard/verdict :deny :guard/reason "no edits here"})

(defn- reason [ev] (:guard/reason (dp/attach deny ev)))

;;; --- F-E --------------------------------------------------------------------

(deftest a-key-body-cut-from-its-begin
  (let [dir (tmp-dir)
        f   (str dir "/notes.txt")]
    (spit f (str "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                 "b3BlbnNzaC1rZXktdjEBODYBODY1\n"
                 "QUFBQUJBQUFBQkJCQ0NDREREREVF\n"
                 "-----END OPENSSH PRIVATE KEY-----\n"
                 "x\ny\nz\nedit-me\n"))
    (doseq [[label ev] [["edit far from BEGIN"
                         (pre-tool dir "Edit" {:file_path f :old_string "edit-me" :new_string "edited"})]
                        ["a Write over it"
                         (pre-tool dir "Write" {:file_path f :content "gone"})]]]
      (let [r (reason ev)]
        (is (not (str/includes? r "QUFBQUJBQUFBQkJCQ0NDREREREVF")) label)
        (is (not (str/includes? r "b3BlbnNzaC1rZXktdjEBODYBODY1")) label)
        (is (str/includes? r "private key") label)))
    (testing "an END marker alone, carried by the call, hides the change too"
      (let [g (str dir "/g.txt")]
        (spit g "a\n")
        (is (str/includes? (str (:unavailable (dp/preview (pre-tool dir "Edit"
                                                                    {:file_path g :old_string "a"
                                                                     :new_string "QkVHSU5CT0RZ\n-----END RSA PRIVATE KEY-----"}))))
                           "private key"))))))

;;; --- F-F --------------------------------------------------------------------

(deftest a-foreign-exception-never-quotes-the-file
  (let [dir (tmp-dir)
        f   (str dir "/nb.ipynb")]
    (spit f "sk_live_51HfooBARbazQUXquux0123 not json")
    (let [r (reason (pre-tool dir "NotebookEdit" {:notebook_path f :cell_id "c1" :new_source "x"}))]
      (is (not (str/includes? r "sk_live_")) r)
      (is (str/includes? r "Diff preview unavailable: the preview could not be built") r))
    (testing "the namespace's own refusals keep their message"
      (is (str/includes? (str (:unavailable (dp/preview (pre-tool dir "Edit" {:file_path (str dir "/none.txt")
                                                                             :old_string "a" :new_string "b"}))))
                         "file is not readable")))))

;;; --- F-G --------------------------------------------------------------------

(deftest a-glued-pass-key-is-scrubbed
  (doseq [[line secret] [["mypass: hunter2x" "hunter2x"]
                         ["dbpassphrase=abc12" "abc12"]
                         ["userPassword = 'pw9'" "pw9"]]]
    (is (not (str/includes? (dp/scrub line) secret)) line))
  (testing "a glued pass with no separator after it is left alone"
    (is (= "bypass the cache" (dp/scrub "bypass the cache")))))
