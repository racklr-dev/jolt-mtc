;; ML-DSA (FIPS 204) post-quantum signatures — the only signature algorithm.
(ns mtc.sig
  "ML-DSA (FIPS 204) post-quantum signatures, backed by OpenSSL 3.5 libcrypto
  through the FFI in mtc.sig.ml-dsa. This is the signature algorithm Let's
  Encrypt uses for Merkle Tree Certificates (ML-DSA-44/65/87; see their Dec
  2026 plans). Keys are plain byte arrays in their standard encodings — the
  public key is X.509 SubjectPublicKeyInfo (SPKI) DER, the private key PKCS#8
  DER — so key encoding/parsing is identity and this namespace is a thin
  facade over mtc.sig.ml-dsa.

  Requires the :crypto alias (jolt-lang/jolt-crypto) and OpenSSL >= 3.5 at
  runtime."
  (:require [mtc.sig.ml-dsa :as ml]))

(def key-pair ml/key-pair)   ; ([& [variant]]) -> {:algorithm :private :public}
(def signer ml/signer)       ; ([& [variant]]) -> (fn [private-key msg] -> sig)
(def verifier ml/verifier)   ; ([& [variant]]) -> (fn [public-key msg sig] -> bool)
(def alg-id ml/alg-id)       ; ([& [variant]]) -> DER AlgorithmIdentifier
(def oid ml/oid)
(def variants ml/variants)

;; Keys are already SPKI / PKCS#8 DER, so these are identity. They exist so the
;; cosigner seam and the service key-file loading read/write the raw bytes.
(defn public-key-bytes [key] key)
(defn private-key-bytes [key] key)
(defn parse-public-key [bytes] bytes)
(defn parse-private-key [bytes] bytes)
