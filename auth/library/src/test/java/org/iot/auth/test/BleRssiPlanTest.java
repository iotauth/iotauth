package org.iot.auth.test;

import org.iot.auth.challenge.FeasibleChallengeMatcher;
import org.iot.auth.db.*;
import org.iot.auth.db.bean.*;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class BleRssiPlanTest {
    private static final String PARAMS = "{\"min_rssi_dbm\":-60,\"samples\":20,\"timeout_ms\":10000}";

    private JSONObject json(String s) throws Exception { return (JSONObject)new JSONParser().parse(s); }
    private RegisteredEntity entity(String name, boolean rx, boolean tx) {
        return new RegisteredEntity(new RegisteredEntityTable().setName(name)
                .setDistKeyValidityPeriod("1*hour").setDistCryptoSpec("AES-128-CBC:SHA256")
                .setResources("{\"sensors\":" + (rx ? "[\"BLE\"]" : "[]")
                        + ",\"actuators\":" + (tx ? "[\"BLE\"]" : "[]") + "}"), null);
    }
    private JSONObject plan(RegisteredEntity requester, JSONObject runtime, List<RegisteredEntity> targets,
                            String params) {
        CommunicationPolicy policy = new CommunicationPolicy(new CommunicationPolicyTable()
                .setSessionCryptoSpec("AES-128-CBC:SHA256")
                .setContext("{\"PhysicalPresenceRequirements\":[\"PROXIMITY\"],"
                        + "\"PhysicalPresenceFreshnessMs\":{\"PROXIMITY\":10000}}"));
        PhysicalChallengeTable ble = new PhysicalChallengeTable().setCheckID("PROXIMITY").setTopology("MUTUAL")
                // Empty catalog requirements must not bypass the mutual capability checks.
                .setMethods("[{\"id\":\"BLE_RSSI\",\"requirements\":{},\"parameters\":" + params + "}]");
        return FeasibleChallengeMatcher.computeFeasibleChallenges(requester, runtime, targets, policy,
                Collections.singletonList(ble));
    }
    private Object selected(JSONObject plan) {
        return ((JSONObject)((JSONObject)plan.get("verificationPlan")).get("PROXIMITY")).get("selectedMethod");
    }

    @Test public void requiresBleAtBothEndsAndExactlyOneTarget() throws Exception {
        RegisteredEntity robot = entity("robot", true, true), locker = entity("locker", true, true);
        assertNotNull(selected(plan(robot, null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(entity("robot", false, true), null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(entity("robot", true, false), null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.singletonList(entity("locker", true, false)), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.singletonList(entity("locker", false, true)), PARAMS)));
        assertNull(selected(plan(robot, null, Arrays.asList(locker, entity("locker2", true, true)), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.emptyList(), PARAMS)));
        // Runtime resources that drop the radio make the requester ineligible.
        assertNull(selected(plan(robot, json("{\"sensors\":[],\"actuators\":[\"BLE\"]}"),
                Collections.singletonList(locker), PARAMS)));
    }

    @Test public void validatesRssiParameters() throws Exception {
        FeasibleChallengeMatcher.validateBleRssiParameters(json(PARAMS));
        FeasibleChallengeMatcher.validateBleRssiParameters(
                json("{\"min_rssi_dbm\":-127,\"samples\":1,\"timeout_ms\":1}"));
        FeasibleChallengeMatcher.validateBleRssiParameters(
                json("{\"min_rssi_dbm\":20,\"samples\":100,\"timeout_ms\":60000}"));
        String[] invalid = {
            // The connection-RSSI settings no longer describe the check.
            "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60.5,\"samples\":20,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":\"-60\",\"samples\":20,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-128,\"samples\":20,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":21,\"samples\":20,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-60,\"samples\":0,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-60,\"samples\":101,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-60,\"samples\":20,\"timeout_ms\":0}",
            "{\"min_rssi_dbm\":-60,\"samples\":20,\"timeout_ms\":60001}",
            "{\"samples\":20,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-60,\"timeout_ms\":10000}",
            "{\"min_rssi_dbm\":-60,\"samples\":20}"};
        for (String s : invalid) {
            try { FeasibleChallengeMatcher.validateBleRssiParameters(json(s)); fail(s); }
            catch (IllegalArgumentException expected) { /* no key should be issued */ }
        }
        try { FeasibleChallengeMatcher.validateBleRssiParameters(null); fail("null"); }
        catch (IllegalArgumentException expected) { }
    }

    // Same timing rules as WIFI_RSSI (see WifiRssiPlanTest.validatesTiming).
    @Test public void validatesTiming() throws Exception {
        String base = "{\"min_rssi_dbm\":-60,\"samples\":20,\"timeout_ms\":10000,\"timing\":";
        FeasibleChallengeMatcher.validateBleRssiParameters(json(base
                + "{\"mode\":\"enforce\",\"rounds\":20,\"recv_timeout_us\":2000000,\"deadline_us\":40000}}"));
        try {
            FeasibleChallengeMatcher.validateBleRssiParameters(json(base
                    + "{\"mode\":\"enforce\",\"rounds\":20,\"recv_timeout_us\":2000000}}"));
            fail("enforce without deadline_us");
        } catch (IllegalArgumentException expected) { }
    }
}
