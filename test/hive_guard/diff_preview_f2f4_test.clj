(ns hive-guard.diff-preview-f2f4-test
  "Review round 3, F2 and F4 (verdict 20261217132245-5ec4ac70).

   F2: disk context lines leaked secrets. Two defences, both tested:
   (a) when the preview window trips ANY secret pattern, the diff shows only
       the +/- lines, with `context hidden: file holds secrets` on top;
   (b) `scrub` knows quoted-key JSON, EDN map and namespaced keys, camelCase
       names, empty-user userinfo, `Authorization: Basic` and a bare AWS
       secret next to an `aws` key word.
   Every leak the review found is driven END TO END: Claude Code hook JSON ->
   dirge `decode-event` -> `rt/evaluate` -> `rt/apply-mode!` (the production
   caller of `attach`) -> dirge `encode-decision`, on a real temp file, and
   the secret must not appear in `permissionDecisionReason`.

   F4: file_write, mcp__*__edit / mcp__*__write, NotebookEdit, opencode
   `write`/`edit` with camelCase keys and `str_replace_based_edit_tool` are
   previewed, including a live-shaped MCP-floor `file_write` event.

   Mutations that kill these tests (see the fix report):
   - `no-context-hiding`: `shown-diff` always answers `hidden?` false: every
     `context-is-hidden` assertion fails (note missing, context line shown).
   - `no-keyed-values`: drop `redact-keyed-values` from `scrub`: the JSON,
     EDN and namespaced-key rows fail.
   - `no-authorization`: drop `authorization-re`: the Basic header leaks.
   - `no-aws-line`: drop the `redact-aws-line` pass: the bare AWS key leaks.
   - `userinfo-needs-user`: userinfo-re's user run back to `++`: the empty
     user `redis://:pw@` leaks.
   - `no-tool-aliases`: `canonical-tool` without the `mcp__` strip: the
     mcp__ alias and MCP-floor tests fail.
   - `no-key-aliases`: `normalize-input` returns `in` unchanged: opencode
     camelCase and the text editor tool fail."
  (:require [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.engine :as engine]
            [hive-guard.core.ledger :as gl]
            [hive-guard.core.runtime :as rt]
            [hive-guard.core.source :as source]
            [hive-guard.diff-preview :as dp]
            [hive-guard.projection.dirge :as dirge]
            [hive-guard.projection.opencode :as opencode]
            [hive-spi.guard.event :as ge]
            [hive-spi.guard.ports :as gp]))

(defrecord NullLedger []
  gl/IGuardLedger
  (record! [_ _] nil)
  (tallies [_] gl/empty-tallies)
  (close! [_] nil))

(def rules
  "Ask before any file edit, under every spelling this round previews."
  [{:rule/id :t/ask-edit
    :rule/phases #{:pre-tool}
    :rule/match {:match/tool ["Edit" "Write" "MultiEdit" "NotebookEdit" "file_write"
                              "edit" "write" "str_replace_based_edit_tool"]}
    :rule/verdict :ask
    :rule/reason "edits need a yes"}])

(defn- seam
  "The decision the live seam answers for GuardEvent `ev`."
  [ev]
  (let [g (engine/make-guard [(source/make-inline-source :source/t rules)])
        r (rt/make-runtime {:mode :enforce} {:ledger (->NullLedger)})]
    (rt/apply-mode! r (rt/evaluate r g ev) ev)))

(defn- dirge-reason
  "`permissionDecisionReason` the dirge encoder answers for a Claude Code
   PreToolUse payload of `tool` with `input`, through the live seam."
  [cwd tool input]
  (let [raw (json/parse-string
             (json/generate-string
              {:session_id "3f1c2a" :transcript_path "/tmp/t.jsonl" :cwd cwd
               :permission_mode "default" :hook_event_name "PreToolUse" :tool_name tool
               :tool_use_id "toolu_01" :tool_input input})
             true)
        ev  (gp/decode-event dirge/instance raw)
        d   (seam ev)]
    (get-in (gp/encode-decision dirge/instance (assoc d :guard/phase (:guard/phase ev)))
            [:hookSpecificOutput :permissionDecisionReason])))

(defn- tmp-dir []
  (let [d (.toFile (java.nio.file.Files/createTempDirectory
                    "guard-f2f4" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (.deleteOnExit d)
    (str d)))

(defn- spit! [dir rel content]
  (let [f (io/file dir rel)]
    (io/make-parents f)
    (spit f content)
    (str f)))

;;; ===========================================================================
;;; F2 end to end: one test per leak, a secret on a line ADJACENT to the edit
;;; ===========================================================================

(defn- edit-beside-secret
  "Edit `old` -> `new` in file `rel` holding `content` (which has a secret
   line next to `old`); answer the reason the operator reads."
  [rel content old new]
  (let [dir (tmp-dir)
        f   (spit! dir rel content)]
    (dirge-reason dir "Edit" {:file_path f :old_string old :new_string new})))

(defn- context-is-hidden
  "The reason shows the change (a `+` line holding `new-text`), hides the
   context line `ctx-line`, carries the note, and holds no `secret`."
  [reason secret ctx-line new-text]
  (is (str/includes? reason "Diff of the change this call would make:") reason)
  (is (some #(and (str/starts-with? % "+") (not (str/starts-with? % "+++"))
                  (str/includes? % new-text))
            (str/split-lines reason))
      "the +/- lines are shown")
  (is (str/includes? reason dp/context-hidden-note) "the note says why context is gone")
  (is (not (str/includes? reason ctx-line)) "no disk context line is shown")
  (is (not (str/includes? reason secret)) (str "secret leaked: " secret)))

(def leak-cases
  "[label file content old new secret context-line] for every leak the
   review proved, plus every scrub miss it listed."
  [["conf.json password" "conf.json"
    "{\n  \"name\": \"app\",\n  \"password\": \"hunter2-secret\",\n  \"port\": 80\n}\n"
    "\"port\": 80" "\"port\": 81" "hunter2-secret" "\"name\": \"app\""]
   ["conf.json api_key" "conf.json"
    "{\n  \"debug\": true,\n  \"api_key\": \"abc123def456\",\n  \"port\": 80\n}\n"
    "\"port\": 80" "\"port\": 81" "abc123def456" "\"debug\": true"]
   ["gcloud-shaped client_secret" "creds/adc.json"
    "{\n  \"client_id\": \"764086051850.apps\",\n  \"client_secret\": \"d-FL95Q19q7MQmFpd7hHD0Ty\",\n  \"type\": \"authorized_user\"\n}\n"
    "\"type\": \"authorized_user\"" "\"type\": \"user\"" "d-FL95Q19q7MQmFpd7hHD0Ty" "764086051850"]
   ["gcloud-shaped refresh_token" "creds/adc2.json"
    "{\n  \"quota\": \"p1\",\n  \"refresh_token\": \"1//0gLs9xQ2kWzRtYp\",\n  \"type\": \"authorized_user\"\n}\n"
    "\"type\": \"authorized_user\"" "\"type\": \"user\"" "1//0gLs9xQ2kWzRtYp" "\"quota\": \"p1\""]
   ["terraform db_password" "infra/main.tf"
    "region = \"sa-east-1\"\ndb_password = \"tf-hunter2\"\ninstance = \"t3.small\"\n"
    "instance = \"t3.small\"" "instance = \"t3.large\"" "tf-hunter2" "sa-east-1"]
   ["settings.py dict password" "app/settings.py"
    "DEBUG = False\nDATABASES = {'password': 'pg-hunter2'}\nALLOWED = []\n"
    "ALLOWED = []" "ALLOWED = ['*']" "pg-hunter2" "DEBUG = False"]
   ["settings.py SECRET_KEY" "app/settings2.py"
    "DEBUG = False\nSECRET_KEY = 'django-insecure-q8x'\nALLOWED = []\n"
    "ALLOWED = []" "ALLOWED = ['*']" "django-insecure-q8x" "DEBUG = False"]
   ["python db_pass" "app/db.py"
    "host = 'db'\ndb_pass = 'pyhunter2'\nport = 5432\n"
    "port = 5432" "port = 5433" "pyhunter2" "host = 'db'"]
   ["yaml password" "conf/app.yml"
    "user: app\npassword: \"yamlhunter2\"\nport: 80\n"
    "port: 80" "port: 81" "yamlhunter2" "user: app"]
   ["edn string-key password" "conf/db.edn"
    "{\"host\" \"db\"\n \"password\" \"ednhunter2\"\n \"port\" 5432}\n"
    " \"port\" 5432}" " \"port\" 5433}" "ednhunter2" "\"host\" \"db\""]
   ["edn namespaced :db/password" "conf/system.edn"
    "{:db/host \"db\"\n :db/password \"nshunter2\"\n :db/port 5432}\n"
    " :db/port 5432}" " :db/port 5433}" "nshunter2" ":db/host \"db\""]
   ["js camelCase apiKey" "src/client.js"
    "const host = 'x';\nconst apiKey = \"jsapikey99\";\nconst port = 80;\n"
    "const port = 80;" "const port = 81;" "jsapikey99" "const host = 'x';"]
   ["js camelCase clientSecret" "src/oauth.ts"
    "const id = 'x';\nconst clientSecret = 'tssecret99';\nconst port = 80;\n"
    "const port = 80;" "const port = 81;" "tssecret99" "const id = 'x';"]
   ["camelCase refreshToken" "src/auth.ts"
    "const id = 'x';\nlet refreshToken = \"rt-value-99\";\nconst port = 80;\n"
    "const port = 80;" "const port = 81;" "rt-value-99" "const id = 'x';"]
   ["camelCase privateKey" "src/sign.ts"
    "const id = 'x';\nconst privateKey: \"pkvalue99\";\nconst port = 80;\n"
    "const port = 80;" "const port = 81;" "pkvalue99" "const id = 'x';"]
   ["lowercase stripe_key" "conf/app.ini"
    "mode=live\nstripe_key=stripehunter2\nport=80\n"
    "port=80" "port=81" "stripehunter2" "mode=live"]
   ["empty-user redis url" "conf/cache.ini"
    "ttl=60\nurl=redis://:redishunter2@cache:6379/0\nport=80\n"
    "port=80" "port=81" "redishunter2" "ttl=60"]
   ["Authorization: Basic header" "http/req.http"
    "GET /api HTTP/1.1\nAuthorization: Basic dXNlcjpodW50ZXIy\nAccept: */*\n"
    "Accept: */*" "Accept: text/plain" "dXNlcjpodW50ZXIy" "GET /api HTTP/1.1"]
   ["bare AWS secret access key" "conf/aws.txt"
    "region us-east-1\naws wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nport 80\n"
    "port 80" "port 81" "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" "region us-east-1"]])

(deftest every-review-leak-is-closed-end-to-end
  (doseq [[label rel content old new secret ctx] leak-cases]
    (testing (str label ", by default: no disk context at all")
      (let [reason (edit-beside-secret rel content old new)]
        (is (not (str/includes? reason ctx)) "no disk context line is shown")
        (is (not (str/includes? reason secret)) (str "secret leaked: " secret))))
    (testing (str label ", with context opted in: hidden and noted")
      (binding [dp/*context-lines* 3]
        (context-is-hidden (edit-beside-secret rel content old new) secret ctx new)))))

(deftest a-file-without-secrets-keeps-its-context
  (testing "context is opt-in (F-D): with it on, a clean file shows it"
    (binding [dp/*context-lines* 3]
      (let [reason (edit-beside-secret "src/a.clj" "(ns a)\n(defn f [x]\n  (inc x))\n"
                                       "  (inc x))" "  (dec x))")]
        (is (str/includes? reason " (defn f [x]") "a context line is shown")
        (is (not (str/includes? reason dp/context-hidden-note))))))
  (testing "by default no disk line is shown, and no note either"
    (let [reason (edit-beside-secret "src/a.clj" "(ns a)\n(defn f [x]\n  (inc x))\n"
                                     "  (inc x))" "  (dec x))")]
      (is (not (str/includes? reason " (defn f [x]")))
      (is (str/includes? reason "+  (dec x))"))
      (is (not (str/includes? reason dp/context-hidden-note))))))

(deftest a-secret-in-the-changed-lines-is-scrubbed
  (testing "the +/- lines are still scrubbed when context is hidden"
    (let [dir    (tmp-dir)
          f      (spit! dir "conf.json" "{\n  \"port\": 80\n}\n")
          reason (dirge-reason dir "Edit" {:file_path f :old_string "\"port\": 80"
                                           :new_string "\"port\": 80, \"apiKey\": \"addedkey99\""})]
      (is (str/includes? reason "\"apiKey\": \"REDACTED\""))
      (is (not (str/includes? reason "addedkey99"))))))

;;; ===========================================================================
;;; F2 (b): scrub in isolation
;;; ===========================================================================

(deftest scrub-knows-the-new-shapes
  (doseq [[in out] [["\"password\": \"x1y\""       "\"password\": \"REDACTED\""]
                    ["{\"password\" \"x2y\"}"       "{\"password\" \"REDACTED\"}"]
                    ["{\"a\" \"password\" \"x3y\"}" "{\"a\" \"password\" \"REDACTED\"}"]
                    [":db/password \"x4y\""         ":db/password \"REDACTED\""]
                    ["apiKey = \"x5y\""             "apiKey = \"REDACTED\""]
                    ["clientSecret: 'x6y'"          "clientSecret: \"REDACTED\""]
                    ["refreshToken = 'x7y'"         "refreshToken = \"REDACTED\""]
                    ["privateKey: \"x8y\""          "privateKey: \"REDACTED\""]
                    ["redis://:x9y@host"            "redis://REDACTED@host"]
                    ["Authorization: Basic dXNlcg==" "Authorization: REDACTED"]
                    ["aws wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" "aws AWS-SECRET-REDACTED"]]]
    (testing in (is (= out (dp/scrub in))))))

(deftest scrub-leaves-plain-text-alone
  (doseq [s ["{\"name\" \"bob\"}" ":db/user \"bob\"" "bypass = \"ok\"" "compass: 'n'"
             "commit 3f1c2a9d8e7b6a5f4c3d2e1f0a9b8c7d6e5f4a3b"]]
    (testing s (is (= s (dp/scrub s))))))

;;; ===========================================================================
;;; F4: tool aliases and key spellings
;;; ===========================================================================

(deftest edit-tool-aliases
  (doseq [t ["file_write" "mcp__hive__file_write" "mcp__basic-tools__edit" "mcp__x__write"
             "NotebookEdit" "str_replace_based_edit_tool" "write" "Edit"]]
    (testing t (is (dp/edit-tool? t))))
  (doseq [t ["mcp__hive__bash" "read_file" "Bash"]]
    (testing t (is (not (dp/edit-tool? t))))))

(defn- diff-of [p] (str (:diff p)))

(deftest every-alias-previews-a-diff
  (let [dir (tmp-dir)
        f   (spit! dir "a.txt" "one\ntwo\nthree\n")]
    (testing "mcp__hive__edit"
      (is (str/includes? (diff-of (dp/preview {:tool/name "mcp__hive__edit" :cwd dir
                                               :tool/input {:file_path f :old_string "two" :new_string "2"}}))
                         "+2")))
    (testing "mcp__basic-tools__write"
      (is (str/includes? (diff-of (dp/preview {:tool/name "mcp__basic-tools__write" :cwd dir
                                               :tool/input {:file_path (str dir "/n.txt") :content "new"}}))
                         "+new")))
    (testing "str_replace_based_edit_tool str_replace (path / old_str / new_str)"
      (is (str/includes? (diff-of (dp/preview {:tool/name "str_replace_based_edit_tool" :cwd dir
                                               :tool/input {:command "str_replace" :path f
                                                            :old_str "three" :new_str "3"}}))
                         "+3")))
    (testing "str_replace_based_edit_tool create (file_text)"
      (is (str/includes? (diff-of (dp/preview {:tool/name "str_replace_based_edit_tool" :cwd dir
                                               :tool/input {:command "create" :path (str dir "/c.txt")
                                                            :file_text "made"}}))
                         "+made")))
    (testing "NotebookEdit replaces one cell's source"
      (let [nb (spit! dir "n.ipynb" (json/generate-string
                                     {"cells" [{"id" "c1" "cell_type" "code" "source" ["x = 1\n" "y = 2"]}]}))
            d  (diff-of (dp/preview {:tool/name "NotebookEdit" :cwd dir
                                     :tool/input {:notebook_path nb :cell_id "c1" :new_source "x = 1\ny = 3"}}))]
        (is (str/includes? d "-y = 2"))
        (is (str/includes? d "+y = 3"))))))

(deftest opencode-camelcase-write-and-edit
  (let [dir (tmp-dir)
        f   (spit! dir "o.txt" "alpha\nbeta\n")
        ev  (fn [tool in] (opencode/->event {:hook_event_name "PreToolUse" :tool_name tool
                                             :session_id "s" :cwd dir :tool_input in}))]
    (testing "opencode write with filePath, through the opencode decoder"
      (is (str/includes? (diff-of (dp/preview (ev "write" {:filePath (str dir "/w.txt") :content "w1"})))
                         "+w1")))
    (testing "opencode edit with filePath / oldString / newString, raw camelCase"
      (is (str/includes? (diff-of (dp/preview {:tool/name "edit" :cwd dir
                                               :tool/input {:filePath f :oldString "beta" :newString "gamma"}}))
                         "+gamma")))))

(defn- mcp-event
  "The GuardEvent hive-knowledge's McpProjection (`->event`) builds for the
   MCP floor's dispatch context `raw` (`{:tool :input :cwd :agent-id}`): the
   same `ge/guard-event` call, `:guard/harness :mcp`, the arguments as
   `:tool/input` untouched. Built here because hive-knowledge is not on this
   library's classpath."
  [{:keys [tool input cwd agent-id]}]
  (ge/guard-event (cond-> {:guard/phase :pre-tool :guard/harness :mcp
                           :tool/name tool :tool/input input}
                    cwd      (assoc :cwd cwd)
                    agent-id (assoc :agent/id agent-id :agent/id-source :args))))

(deftest a-live-shaped-mcp-file_write-asks-with-its-diff
  (let [dir  (tmp-dir)
        f    (spit! dir "src/notes.md" "# Notes\n\nold line\n")
        ev   (mcp-event {:tool "file_write" :cwd dir :agent-id "ling-7"
                         :input {:file_path f :content "# Notes\n\nnew line\n"}})
        d    (seam ev)]
    (is (= :ask (:guard/verdict d)))
    (is (str/starts-with? (:guard/reason d) "edits need a yes"))
    (is (str/includes? (:guard/reason d) "-old line"))
    (is (str/includes? (:guard/reason d) "+new line"))
    (is (= [f] (get-in d [:guard/diff-preview :files])))))
