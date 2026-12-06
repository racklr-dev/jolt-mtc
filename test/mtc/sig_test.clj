;; ML-DSA (FIPS 204) post-quantum signatures through mtc.sig (the only algorithm).
;; Run: cd mtc && JOLT_SKIP_MIN_VERSION=1 jolt -A:crypto run test/mtc/sig_test.clj
(ns mtc.test.sig
  (:require [mtc.sig :as sig]
            [mtc.cosigner :as cos]))

(defn check [label expected got]
  (if (= expected got)
    (println (str "PASS " label))
    (do (println (str "FAIL " label)) (println (str "  expected " (pr-str expected))) (println (str "  got      " (pr-str got))) (System/exit 1))))

(let [kp (sig/key-pair)
      sign (sig/signer)
      verify (sig/verifier)
      msg (.getBytes "message to sign" "UTF-8")
      s (sign (:private kp) msg)]
  (check "ml-dsa verify" true (verify (:public kp) msg s))
  (check "ml-dsa wrong key rejected" false (verify (:public (sig/key-pair)) msg s))
  (check "ml-dsa wrong msg rejected" false (verify (:public kp) (.getBytes "other" "UTF-8") s)))

;; key encoding round-trip (DER SPKI / PKCS#8 — byte arrays, so identity)
(let [kp (sig/key-pair)
      pub (sig/parse-public-key (sig/public-key-bytes (:public kp)))
      priv (sig/parse-private-key (sig/private-key-bytes (:private kp)))
      sign (sig/signer)
      verify (sig/verifier)
      msg (.getBytes "roundtrip" "UTF-8")
      s (sign priv msg)]
  (check "key roundtrip verify" true (verify pub msg s)))

;; CosignedSubtree signed with a real ML-DSA cosigner (RFC 5.3)
(let [kp (sig/key-pair)
      sign (sig/signer)
      verify (sig/verifier)
      cst {:cosigner-name (cos/trust-anchor-name [32473 1])
           :timestamp 0
           :log-origin (cos/trust-anchor-name [32473 1 0 1])
           :start 0 :end 10
           :subtree-hash (byte-array 32)}
      s (cos/sign sign (:private kp) cst)]
  (check "cosigned subtree verifies" true (cos/verify verify (:public kp) cst s))
  (check "cosigned subtree wrong key rejected" false (cos/verify verify (:public (sig/key-pair)) cst s)))

(println "All signature tests passed")
