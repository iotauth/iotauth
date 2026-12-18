/*
 * Copyright (c) 2016, Regents of the University of California
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * IOTAUTH_COPYRIGHT_VERSION_1
 */

package org.iot.auth.crypto;

import org.json.simple.JSONObject;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A class for symmetric key cryptography specifications, written as "CIPHER:MAC" such as "AES-128-CBC:SHA256".
 * <p>
 * Encryption-only crypto specs are a supported feature: a MAC of "NONE" (such as "AES-128-CTR:NONE") means
 * messages are encrypted but carry no MAC tag, which saves the tag and the MAC computation on constrained devices.
 * Such messages are not integrity protected unless the cipher itself authenticates them (AES-128-GCM does).
 * Because skipping the MAC is easy to do by mistake, Auth logs a warning for each encryption-only spec it loads.
 * The cipher cannot be NONE.
 * @author Hokeun Kim
 */
public class SymmetricKeyCryptoSpec extends CryptoSpec {
    private static final Logger logger = LoggerFactory.getLogger(SymmetricKeyCryptoSpec.class);

    private enum key {
        cipher,
        mac,
        challenge
    }

    /**
     * Constructor for SymmetricKeyCryptoSpec with cipher algorithm, key size, and MAC algorithm.
     * @param cipherAlgorithm The name of cipher algorithm.
     * @param cipherKeySize Cipher key size in bytes.
     * @param macAlgorithm The name of MAC algorithm.
     */
    public SymmetricKeyCryptoSpec(String cipherAlgorithm, int cipherKeySize, String macAlgorithm) {
        this(cipherAlgorithm, cipherKeySize, macAlgorithm, "");
    }

    /**
     * Constructor for SymmetricKeyCryptoSpec carrying a physical presence verification plan.
     * @param cipherAlgorithm The name of cipher algorithm.
     * @param cipherKeySize Cipher key size in bytes.
     * @param macAlgorithm The name of MAC algorithm.
     * @param challenge The physical presence verification plan (JSON), or empty for none.
     */
    public SymmetricKeyCryptoSpec(String cipherAlgorithm, int cipherKeySize, String macAlgorithm, String challenge) {
        this.cipherAlgorithm = cipherAlgorithm;
        this.cipherKeySize = cipherKeySize;

        this.macAlgorithm = macAlgorithm;
        this.macKeySize = getMacAlgoKeySize(macAlgorithm);

        this.challenge = challenge;
    }

    /**
     * Constructor for symmetric crypto spec that uses MAC only.
     * @param macAlgorithm The name of MAC algorithm
     */
    public SymmetricKeyCryptoSpec(String macAlgorithm) {
        this("", 0, macAlgorithm, "");
    }

    public SymmetricKeyCryptoSpec makeMacOnly() {
        return new SymmetricKeyCryptoSpec(macAlgorithm);
    }

    /**
     * Deserializes SymmetricKeyCryptoSpec from a JSONObject including cipher, mac, and challenge fields.
     * @param jsonObject JSONObject containing crypto spec fields.
     * @return Deserialized SymmetricKeyCryptoSpec instance.
     */
    public static SymmetricKeyCryptoSpec fromJSONObject(JSONObject jsonObject) {
        CryptoAlgoKeySize cipherAlgoKeySize = fromJSCryptoAlgo((String)jsonObject.get(key.cipher.toString()));
        CryptoAlgoKeySize hashAlgoKeySize = fromJSMacAlgo((String)jsonObject.get(key.mac.toString()));
        String challenge = jsonObject.containsKey(key.challenge.toString()) ? (String)jsonObject.get(key.challenge.toString()) : "";

        return new SymmetricKeyCryptoSpec(cipherAlgoKeySize.getCryptoAlgo(), cipherAlgoKeySize.getKeySize(),
                hashAlgoKeySize.getCryptoAlgo(), challenge);
    }

    public static SymmetricKeyCryptoSpec fromSpecString(String cryptoSpecString) {
        String[] stringArray = cryptoSpecString.split(":");
        String cipherAlgo = stringArray[0];
        String hashAlgo = stringArray[1];
        CryptoAlgoKeySize retCipher = fromJSCryptoAlgo(cipherAlgo);
        CryptoAlgoKeySize retHash = fromJSMacAlgo(hashAlgo);

        return new SymmetricKeyCryptoSpec(retCipher.getCryptoAlgo(), retCipher.getKeySize(), retHash.getCryptoAlgo());
    }

    public String toSpecString() {
        return toJavaScriptSpecString(cipherAlgorithm, cipherKeySize) + ":" + toJavaScriptMacString(macAlgorithm);
    }
    /**
     * @return Whether this spec has a MAC; false for "NONE".
     */
    public boolean hasMac() {
        return !macAlgorithm.equals("");
    }

    /**
     * Logs a warning if this spec is encryption only (its MAC is NONE), so the user can check that skipping
     * the MAC was intended and not an oversight.
     * @param usage What this spec is used for, such as "session keys of policy 3".
     * @param isDistributionKey Whether this spec is for a distribution key.
     */
    public void warnIfNoMac(String usage, boolean isDistributionKey) {
        if (hasMac()) {
            return;
        }
        logger.warn("The crypto spec {} for {} has no MAC (encryption only). If this is intended, "
                + "ignore this warning; otherwise, set a MAC such as SHA256.", toSpecString(), usage);
        if (isDistributionKey) {
            logger.warn("The C and Node.js entities in this repository always use a MAC for messages under "
                    + "a distribution key, and Auth migration needs one, so {} will not work with them.", usage);
        }
    }
    public String getCipherAlgorithm() {
        return cipherAlgorithm;
    }
    public int getCipherKeySize() {
        return cipherKeySize;
    }
    public String getMacAlgorithm() {
        return macAlgorithm;
    }
    public int getMacKeySize() {
        return macKeySize;
    }
    /**
     * Gets the physical presence verification plan.
     * @return The plan JSON, or empty if the key has none.
     */
    public String getChallenge() {
        return challenge;
    }

    /**
     * Serializes SymmetricKeyCryptoSpec into a JSONObject including challenge if present.
     * @return Serialized JSONObject.
     */
    @SuppressWarnings("unchecked")
    public JSONObject toJSONObject() {
        JSONObject object = new JSONObject();
        object.put(key.cipher, toJavaScriptSpecString(cipherAlgorithm, cipherKeySize));
        object.put(key.mac, toJavaScriptMacString(macAlgorithm));
        if (challenge != null && !challenge.isEmpty()) {
            object.put(key.challenge, challenge);
        }
        return object;
    }

    public String toString() {
            return "Cipher: " + cipherAlgorithm + "\tCipherKeySize: " + cipherKeySize + "\tMAC Algorithm: " + macAlgorithm;
    }

    private static final String MAC_NONE = "NONE";

    private String cipherAlgorithm;
    private int cipherKeySize;
    private String macAlgorithm;
    private int macKeySize;
    private String challenge;

    private static String toJavaScriptMacString(String macAlgo) {
        if (macAlgo.equals("")) {
            return MAC_NONE;
        }
        return toJavaScriptSpecString(macAlgo, -1);
    }

    private static String toJavaScriptSpecString(String cryptoAlgo, int keySize) {
        if (cryptoAlgo.equals("")) {
            return new String("");
        }
        else if (cryptoAlgo.equals("AES/CBC/PKCS5Padding")) {
            if (keySize == 16) {
                return new String("AES-128-CBC");
            }
            else if (keySize == 24) {
                return new String("AES-192-CBC");
            }
            else if (keySize == 32) {
                return new String("AES-256-CBC");
            }
            // 128 bits -> 16 bytes
        }
        else if (cryptoAlgo.equals("AES/CTR/NoPadding")) {
            if (keySize == 16) {
                return new String("AES-128-CTR");
            }
        }
        else if (cryptoAlgo.equals("AES/GCM/NoPadding")) {
            if (keySize == 16) {
                return new String("AES-128-GCM");
            }
        }
        else if (cryptoAlgo.equals("HmacSHA256")) {
            return new String("SHA256");
        }
        throw new IllegalArgumentException("No such crypto algorithm: " + cryptoAlgo + ", keySize:" + keySize);
    }

    private static int getMacAlgoKeySize(String macAlgo) {
        if (macAlgo.equals("")) {
            return 0;
        }
        else if (macAlgo.equals("HmacSHA256")) {
            return 32;
        }
        else {
            throw new IllegalArgumentException("No such MAC algorithm: " + macAlgo);
        }
    }


    private static class CryptoAlgoKeySize {
        public CryptoAlgoKeySize(String cipherAlgo, int keySize) {
            this.cipherAlgo = cipherAlgo;
            this.keySize = keySize;
        }
        public CryptoAlgoKeySize(String cipherAlgo) {
            this.cipherAlgo = cipherAlgo;
            this.keySize = -1;
        }
        public CryptoAlgoKeySize() {
            this.cipherAlgo = "";
            this.keySize = 0;
        }
        public String getCryptoAlgo() {
            return cipherAlgo;
        }
        public int getKeySize() {
            return keySize;
        }
        private String cipherAlgo;
        private int keySize;
    }

    private static CryptoAlgoKeySize fromJSCryptoAlgo(String jsCryptoAlgo) {
        if (jsCryptoAlgo.equals("")) {
            return new CryptoAlgoKeySize();
        }
        else if (jsCryptoAlgo.equals("AES-128-CBC")) {
            // 128 bits -> 16 bytes
            return new CryptoAlgoKeySize("AES/CBC/PKCS5Padding", 16);
        }
        else if (jsCryptoAlgo.equals("AES-192-CBC")) {
            // 128 bits -> 16 bytes
            return new CryptoAlgoKeySize("AES/CBC/PKCS5Padding", 24);
        }
        else if (jsCryptoAlgo.equals("AES-256-CBC")) {
            // 128 bits -> 16 bytes
            return new CryptoAlgoKeySize("AES/CBC/PKCS5Padding", 32);
        } 
        else if (jsCryptoAlgo.equals("AES-128-CTR")) {
            return new CryptoAlgoKeySize("AES/CTR/NoPadding", 16);
        } 
        else if (jsCryptoAlgo.equals("AES-128-GCM")) {
            return new CryptoAlgoKeySize("AES/GCM/NoPadding", 16);
        }
        else if (jsCryptoAlgo.equals("SHA256")) {
            return new CryptoAlgoKeySize("HmacSHA256");
        }
        throw new IllegalArgumentException("No such JS crypto algorithm: " + jsCryptoAlgo);
    }

    // NONE is only accepted as the MAC.
    private static CryptoAlgoKeySize fromJSMacAlgo(String jsMacAlgo) {
        if (MAC_NONE.equals(jsMacAlgo)) {
            return new CryptoAlgoKeySize();
        }
        return fromJSCryptoAlgo(jsMacAlgo);
    }
}
