(ns hive-guard.shell-test
  (:require [clojure.test :refer [deftest is are]]
            [hive-guard.preds :as preds]
            [hive-guard.shell :as shell]))

(deftest unbounded-background-reads-the-effect
  (are [cmd bg expected] (= expected (shell/unbounded-background {:command cmd :run_in_background bg}))
    "sleep 600"                                   true  ["sleep 600"]
    "timeout 660 sleep 600"                       true  []
    "cd /x && timeout 600 make"                   true  []
    "cd /x && make"                               true  ["make"]
    "nohup sleep 600"                             true  ["nohup sleep 600"]
    "env FOO=1 nice -n 5 sleep 9"                 true  ["env FOO=1 nice -n 5 sleep 9"]
    "timeout 60 bash -c 'until x; do sleep 1; done'" true []
    "bash -c 'timeout 5 ls'"                      true  []
    "(cd x && timeout 9 make) > log 2>&1"         true  []
    "make 2>&1 | tail"                            true  ["make 2>&1 | tail"]
    "timeout 600 make 2>&1 | tail -5"             true  []
    "mkdir -p x; echo done"                       true  []
    "sleep 600 &"                                 false ["sleep 600"]
    "timeout 9 sleep 600 &"                       false []
    "ls"                                          false []
    "echo 'a & b'"                                false []
    "echo \"sleep 600\" &"                        false []))

(deftest heredoc-bodies-are-data-not-commands
  (let [body "free -g | awk '/^Mem:/{print \"avail\",$7}'\nsleep 600\ntail -15 log"]
    (are [cmd expected] (= expected (shell/unbounded-background {:command cmd :run_in_background true}))
      (str "cat > /tmp/f <<'EOF'\n" body "\nEOF\ntimeout 60 make")       []
      (str "cat > /tmp/f <<EOF\n" body "\nEOF\ntimeout 60 make")         []
      (str "cat <<\"EOF\" > /tmp/f\n" body "\nEOF\ntimeout 60 make")     []
      (str "cat > /tmp/f <<-EOF\n\t" body "\n\tEOF\ntimeout 60 make")    []
      (str "tee /tmp/f <<'EOF' >/dev/null\n" body "\nEOF\ntimeout 60 make") []
      (str "cat > /tmp/f <<'EOF'\n" body "\nEOF\nsleep 600")             ["sleep 600"]
      (str "cat > /tmp/f <<'EOF'\n" body "\nEOF\ntimeout 60 make\nsleep 600 &") ["sleep 600"]
      (str "bash <<'EOF'\n" body "\nEOF")                                ["bash <<'EOF'"]
      (str "cat /dev/zero <<'EOF'\nx\nEOF")                              ["cat /dev/zero <<'EOF'"]
      "cat > /tmp/f <<'EOF'\nsleep 600"                                  ["sleep 600"]
      "grep x <<< \"a\nsleep 600\""                                      ["grep x <<< \"a\nsleep 600\""])))

(deftest unbounded-background-detail-names-offending-segments
  (let [input {:command "free -g; timeout 30 bash -c 'sleep 2'; sleep 600"
               :run_in_background true}
        detail (preds/background-detail input)
        event (preds/background-detail-enricher {:tool/input input})]
    (is (= ["free -g" "sleep 600"] (shell/unbounded-background input)))
    (is (= "Unwrapped background segment(s) (3 total): [1] `free -g`; [3] `sleep 600`. Wrap each in `timeout N`, or move it inside an existing timeout body."
           detail))
    (is (= detail (get-in event [:guard/details :guard/orphan-background-no-timeout])))
    (is (nil? (preds/background-detail {:command "timeout 30 sleep 20" :run_in_background true})))
    (is (nil? (get-in (preds/background-detail-enricher {:tool/input {:command "timeout 30 sleep 20"
                                                                      :run_in_background true}})
                      [:guard/details :guard/orphan-background-no-timeout])))))

(deftest the-background-flag-takes-either-spelling
  (is (seq (shell/unbounded-background {"command" "sleep 9" "run_in_background" "true"})))
  (is (empty? (shell/unbounded-background {:command "sleep 9" :run_in_background false})))
  (is (= [] (shell/unbounded-background {}))))

(deftest long-foreground-reads-either-timeout-key
  (is (shell/long-foreground? {:command "make" :timeout 600000}))
  (is (shell/long-foreground? {:command "make" :timeout_ms "300000"}))
  (is (not (shell/long-foreground? {:command "make" :timeout 120000})))
  (is (not (shell/long-foreground? {:command "make" :timeout 600000 :run_in_background true})))
  (is (not (shell/long-foreground? {:file_path "x" :timeout 600000}))))

  (is (not (shell/long-foreground? {:command "make" :timeout_ms 1750000 :async true})))
  (is (not (shell/long-foreground? {"command" "make" "timeout_ms" 600000 "async" "true"})))
  (is (shell/long-foreground? {:command "make" :timeout_ms 600000 :async false}))
(deftest register-all-goes-through-the-port
  (let [seen (atom {})]
    (is (= (set (keys preds/predicates))
           (set (preds/register-all! (fn [k f] (swap! seen assoc k f))))))
    (is (= preds/predicates @seen))))
