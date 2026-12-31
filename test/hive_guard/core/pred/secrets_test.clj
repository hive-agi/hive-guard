(ns hive-guard.core.pred.secrets-test
  "`pass ls <path>` is a listing only when the path is proven a directory of
   the store, by stat alone. Every case runs against a temporary store of
   dummy files; `pass` itself is never run."
  (:require [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]
            [hive-guard.core.pred.secrets :as sec]))

(defn- temp-store
  "A throwaway store: a directory `Bookstore/Whatsapp` holding one entry, a
   leaf `Leaf.gpg`, and `Both`, which is a directory AND a leaf (pass shows
   the leaf). The files hold dummy bytes, never a secret."
  []
  (let [root (.toFile (java.nio.file.Files/createTempDirectory
                       "guard-pass-store" (make-array java.nio.file.attribute.FileAttribute 0)))]
    (doseq [f ["Bookstore/Whatsapp/token.gpg" "Leaf.gpg" "Both.gpg" "Both/inner.gpg"]]
      (let [file (io/file root f)]
        (io/make-parents file)
        (spit file "dummy")))
    (.getPath root)))

(defn- sh [command]
  {:guard/phase :pre-tool :tool/name "Bash" :tool/input {:command command}})

(deftest pass-ls-of-a-proven-directory-is-a-listing
  (let [store (temp-store)
        spec  {:match/pass-store-dir store}]
    (doseq [[label command refused?]
            [["directory"                       "pass ls Bookstore/Whatsapp"             false]
             ["directory, trailing slash"       "pass ls Bookstore/Whatsapp/"            false]
             ["parent directory"                "pass ls Bookstore"                      false]
             ["list spelling"                   "pass list Bookstore"                    false]
             ["bare ls lists the whole tree"    "pass ls"                                false]
             ["leaf prints the secret"          "pass ls Leaf"                           true]
             ["dir and leaf: pass shows leaf"   "pass ls Both"                           true]
             ["path that does not exist"        "pass ls Nope"                           true]
             ["sneaky parent path"              "pass ls Bookstore/../Leaf"              true]
             ["absolute path"                   "pass ls /etc"                           true]
             ["store redirected by the command" "PASSWORD_STORE_DIR=/x pass ls Bookstore" true]
             ["show of a directory still shows" "pass show Bookstore/Whatsapp"           true]
             ["implicit show"                   "pass Bookstore/Whatsapp/token"          true]]]
      (is (= refused? (sec/pred-pass-value-print (sh command) spec)) label))))

(deftest without-a-store-nothing-is-proven
  (testing "no store dir reachable: the old refusal stands"
    (is (true? (sec/pred-pass-value-print (sh "pass ls Bookstore")
                                          {:match/pass-store-dir "/nonexistent/guard-store"})))))
