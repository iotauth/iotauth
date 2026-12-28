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

package org.iot.auth.test;

import org.iot.auth.crypto.DistributionKey;
import org.iot.auth.crypto.SessionKey;
import org.iot.auth.crypto.SymmetricKey;
import org.iot.auth.crypto.SymmetricKeyCryptoSpec;
import org.iot.auth.io.Buffer;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.Assert;
import org.junit.Test;

import java.util.Date;

/**
 * Tests for symmetric key crypto specs, including the "NONE" MAC.
 */
public class SymmetricKeyCryptoSpecTest {
    private static long inOneHour() {
        return new Date().getTime() + 3600 * 1000;
    }

    // toJSONObject() does not keep key order, so compare the parsed values.
    private static JSONObject parse(String json) throws Exception {
        return (JSONObject) new JSONParser().parse(json);
    }

    @Test
    public void macSha256() throws Exception {
        SymmetricKeyCryptoSpec spec = SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:SHA256");
        Assert.assertTrue(spec.hasMac());
        Assert.assertEquals(32, spec.getMacKeySize());
        Assert.assertEquals("AES-128-CBC:SHA256", spec.toSpecString());
        JSONObject json = parse(spec.toJSONObject().toString());
        Assert.assertEquals("AES-128-CBC", json.get("cipher"));
        Assert.assertEquals("SHA256", json.get("mac"));
    }

    @Test
    public void macNone() throws Exception {
        SymmetricKeyCryptoSpec spec = SymmetricKeyCryptoSpec.fromSpecString("AES-128-CTR:NONE");
        Assert.assertFalse(spec.hasMac());
        Assert.assertEquals(0, spec.getMacKeySize());
        Assert.assertEquals(16, spec.getCipherKeySize());
        Assert.assertEquals("AES-128-CTR:NONE", spec.toSpecString());
        // This JSON is what Auth sends to entities as the session key's cryptoSpec.
        JSONObject json = parse(spec.toJSONObject().toString());
        Assert.assertEquals("AES-128-CTR", json.get("cipher"));
        Assert.assertEquals("NONE", json.get("mac"));
        SymmetricKeyCryptoSpec fromJson = SymmetricKeyCryptoSpec.fromJSONObject(json);
        Assert.assertEquals("AES-128-CTR:NONE", fromJson.toSpecString());
    }

    @Test(expected = IllegalArgumentException.class)
    public void unknownMacIsRejected() {
        SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:MD5");
    }

    @Test(expected = IllegalArgumentException.class)
    public void noneCipherIsRejected() {
        SymmetricKeyCryptoSpec.fromSpecString("NONE:SHA256");
    }

    @Test
    public void distributionKeyWithoutMac() throws Exception {
        DistributionKey key = new DistributionKey(SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:NONE"),
                3600 * 1000);
        Assert.assertNull(key.getMacKeyVal());
        Assert.assertTrue(key.toString().contains("MacKey: none"));
        Buffer plain = new Buffer("hello".getBytes());
        Assert.assertArrayEquals(plain.getRawBytes(),
                key.decryptVerify(key.encryptAuthenticate(plain)).getRawBytes());
    }

    @Test(expected = IllegalStateException.class)
    public void macOperationWithoutMacIsRejected() throws Exception {
        SymmetricKey key = new SymmetricKey(
                SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:NONE"), inOneHour());
        key.authenticateAttachMac(new Buffer("hello".getBytes()));
    }

    @Test
    public void warnIfNoMacAcceptsBothSpecs() {
        // Only logs; it must not reject either spec.
        SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:NONE").warnIfNoMac("test", true);
        SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:SHA256").warnIfNoMac("test", true);
    }

    @Test
    public void sessionKeyWithoutMacPrints() {
        SessionKey key = new SessionKey(1, new String[] {"net1.client"}, 1, "purpose", inOneHour(), 3600 * 1000,
                SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:NONE"), new String[0]);
        Assert.assertTrue(key.toString().contains("MacKey: none"));
    }

    @Test
    public void keyWithoutMac() throws Exception {
        SymmetricKey key = new SymmetricKey(
                SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:NONE"), inOneHour());
        Assert.assertNull(key.getMacKeyVal());
        // 1-byte cipher key length, 16-byte cipher key, 1-byte MAC key length (0).
        Assert.assertEquals(18, key.getSerializedKeyVal().length());

        Buffer plain = new Buffer("hello".getBytes());
        Buffer encrypted = key.encryptAuthenticate(plain);
        // 16-byte IV and one 16-byte block, with no MAC tag.
        Assert.assertEquals(32, encrypted.length());
        Assert.assertArrayEquals(plain.getRawBytes(), key.decryptVerify(encrypted).getRawBytes());
    }

    @Test
    public void gcmKeyMatchesTheCApi() throws Exception {
        SymmetricKey key = new SymmetricKey(
                SymmetricKeyCryptoSpec.fromSpecString("AES-128-GCM:NONE"), inOneHour());
        Buffer plain = new Buffer("hello".getBytes());
        Buffer encrypted = key.encryptAuthenticate(plain);
        // As in the C API: a 12-byte IV field, the ciphertext, and a 12-byte GCM tag.
        Assert.assertEquals(12 + 5 + 12, encrypted.length());
        Assert.assertArrayEquals(plain.getRawBytes(), key.decryptVerify(encrypted).getRawBytes());
    }

    @Test
    public void keyWithMac() throws Exception {
        SymmetricKey key = new SymmetricKey(
                SymmetricKeyCryptoSpec.fromSpecString("AES-128-CBC:SHA256"), inOneHour());
        Assert.assertEquals(32, key.getMacKeyVal().length());
        Buffer plain = new Buffer("hello".getBytes());
        Buffer encrypted = key.encryptAuthenticate(plain);
        // 16-byte IV, one 16-byte block and a 32-byte HMAC-SHA256 tag.
        Assert.assertEquals(64, encrypted.length());
        Assert.assertArrayEquals(plain.getRawBytes(), key.decryptVerify(encrypted).getRawBytes());
    }
}
