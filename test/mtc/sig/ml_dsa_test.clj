;; ML-DSA (FIPS 204) post-quantum signatures through OpenSSL 3.5 libcrypto FFI.
;; Run: cd mtc && JOLT_SKIP_MIN_VERSION=1 jolt -A:crypto run test/mtc/sig/ml_dsa_test.clj
(ns mtc.test.sig.ml-dsa
  (:require [mtc.sig.ml-dsa :as ml]
            [mtc.cosigner :as cos]))

(defn check [label expected got]
  (if (= expected got)
    (println (str "PASS " label))
    (do (println (str "FAIL " label)) (println (str "  expected " (pr-str expected))) (println (str "  got      " (pr-str got))) (System/exit 1))))

;; Round-trip + tamper + wrong-key, for every variant (44/65/87).
(doseq [v [:44 :65 :87]]
  (let [kp (ml/key-pair v)
        sign (ml/signer v)
        verify (ml/verifier v)
        msg (.getBytes "ML-DSA post-quantum message" "UTF-8")
        s (sign (:private kp) msg)]
    (check (str v " algorithm name") (str "ML-DSA-" (name v)) (:algorithm kp))
    (check (str v " verify") true (verify (:public kp) msg s))
    (check (str v " wrong key rejected") false (verify (:public (ml/key-pair v)) msg s))
    (check (str v " wrong msg rejected") false (verify (:public kp) (.getBytes "tampered" "UTF-8") s))
    (check (str v " tampered sig rejected") false (verify (:public kp) msg (.getBytes "not a signature" "UTF-8")))
    (check (str v " public key is SPKI DER") true (pos? (alength (:public kp))))
    (check (str v " private key is PKCS#8 DER") true (pos? (alength (:private kp))))))

;; A signature made under one variant must not verify under another (the
;; parameter set is part of the key's OID, so the public key simply won't parse
;; as the other variant — verify answers false, not a throw).
(let [kp44 (ml/key-pair :44)
      kp65 (ml/key-pair :65)
      msg (.getBytes "cross-variant" "UTF-8")
      s (ml/sign :44 (:private kp44) msg)]
  (check "44 sig rejects under 65 key" false (ml/verify :65 (:public kp65) msg s)))

;; CosignedSubtree signed with a real ML-DSA-44 cosigner, through the
;; pluggable cosigner seam (RFC 5.3).
(let [kp (ml/key-pair :44)
      sign (ml/signer :44)
      verify (ml/verifier :44)
      cst {:cosigner-name (cos/trust-anchor-name [32473 1])
           :timestamp 0
           :log-origin (cos/trust-anchor-name [32473 1 0 1])
           :start 0 :end 10
           :subtree-hash (byte-array 32)}
      s (cos/sign sign (:private kp) cst)]
  (check "cosigned subtree verifies" true (cos/verify verify (:public kp) cst s))
  (check "cosigned subtree wrong key rejected" false (cos/verify verify (:public (ml/key-pair :44)) cst s)))

(println "All ML-DSA signature tests passed")
