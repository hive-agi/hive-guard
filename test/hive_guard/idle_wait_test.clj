(ns hive-guard.idle-wait-test
  "The pure-wait classifier against the second review's probes. Pure: no
   ports, no stubs needed."
  (:require [clojure.test :refer [deftest is testing]]
            [hive-guard.idle-wait :as iw]))

(defn- bash-kind [cmd] (iw/wait-kind "Bash" {:command cmd}))

(deftest command-substitution-inside-an-inert-head-is-work
  (doseq [cmd ["sleep 5; echo $(clojure -M:test)"
               "sleep 30 && echo \"$(git log -1)\" > status.txt"
               "sleep 60; echo `git rev-parse HEAD`"
               "sleep 60; cat <(git status)"]]
    (is (nil? (bash-kind cmd)) cmd)))

(deftest an-output-redirect-to-a-file-on-inert-company-is-work
  (doseq [cmd ["sleep 60; echo done > status.txt"
               "sleep 60 && printf ok >> /tmp/progress"]]
    (is (nil? (bash-kind cmd)) cmd))
  (testing "/dev/null and descriptors write nothing"
    (is (= :shell-sleep (bash-kind "sleep 60; echo done >/dev/null 2>&1")))))

(deftest redirects-do-not-split-a-wait
  (doseq [cmd ["sleep 600 >/dev/null 2>&1"
               "nohup sleep 600 > /tmp/w.log 2>&1 &"
               "sleep 600 &> /dev/null"
               "sleep 600 2>/dev/null"]]
    (is (= :shell-sleep (bash-kind cmd)) cmd)))

(deftest wrapped-waits-are-waits
  (doseq [cmd ["for i in 1 2 3; do sleep 60; done"
               "(sleep 600)"
               "( sleep 600 )"
               "{ sleep 600; }"
               "bash -c \"sleep 600\""
               "sh -c 'sleep 600 && echo done'"
               "sleep 600 # waiting; clojure -M:test"
               "# park\nsleep 600"]]
    (is (= :shell-sleep (bash-kind cmd)) cmd)))

(deftest wrappers-around-work-are-work
  (doseq [cmd ["bash -c \"sleep 600; clojure -M:test\""
               "bash run.sh"
               "(sleep 60; git fetch)"
               "for f in *.clj; do sleep 60; clj-kondo --lint $f; done"
               "for f in $(ls); do sleep 60; done"
               "echo '#'; sleep 60; git status"]]
    (is (nil? (bash-kind cmd)) cmd)))

(deftest keep-list-stays-work
  (doseq [cmd ["timeout 900 bash -c 'cd /x && clojure -M:test 2>&1 | grep -E \"tests,\"'"
               "timeout 900 bash -c 'sleep 600; clojure -M:test | tail -5'"
               "sleep 5; clojure -M:test"]]
    (is (nil? (bash-kind cmd)) cmd)))

(deftest a-short-shell-pause-is-not-parking
  (doseq [cmd ["sleep 2" "sleep 29" "sleep 10; sleep 10" "for i in 1 2 3; do sleep 10; done"
               "sleep 0.4m" "sleep $T"]]
    (is (nil? (bash-kind cmd)) cmd))
  (doseq [cmd ["sleep 30" "sleep 20; sleep 15" "sleep 0.5m" "sleep 1m" "sleep 2h" "sleep infinity"
               "for i in 1 2; do sleep 20; sleep 20; done"]]
    (is (= :shell-sleep (bash-kind cmd)) cmd))
  (testing "an endless inert loop parks however short its body"
    (is (= :shell-sleep (bash-kind "while true; do sleep 5; done")))))

(deftest a-collect-with-no-timeout-blocks-the-host-default
  (is (= 300000 iw/default-collect-ms))
  (is (= :long-collect (iw/wait-kind "mcp__hive__swarm" {:command "collect"})))
  (is (= :long-collect (iw/wait-kind "ling-wave" {"command" "collect" "wave_id" "w1"})))
  (is (nil? (iw/wait-kind "swarm" {:command "collect" :timeout_ms 5000}))))
