package org.iot.auth.test;

import org.iot.auth.challenge.FeasibleChallengeMatcher;
import org.iot.auth.db.*;
import org.iot.auth.db.bean.*;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class WifiRssiPlanTest {
    private static final String PARAMS = "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100}";

    private JSONObject json(String s) throws Exception { return (JSONObject)new JSONParser().parse(s); }
    private RegisteredEntity entity(String name, boolean rx, boolean tx) {
        return new RegisteredEntity(new RegisteredEntityTable().setName(name)
                .setDistKeyValidityPeriod("1*hour").setDistCryptoSpec("AES-128-CBC:SHA256")
                .setResources("{\"sensors\":" + (rx ? "[\"WiFi\"]" : "[]")
                        + ",\"actuators\":" + (tx ? "[\"WiFi\"]" : "[]") + "}"), null);
    }
    private JSONObject plan(RegisteredEntity requester, JSONObject runtime, List<RegisteredEntity> targets,
                            String params) {
        CommunicationPolicy policy = new CommunicationPolicy(new CommunicationPolicyTable()
                .setSessionCryptoSpec("AES-128-CBC:SHA256")
                .setContext("{\"PhysicalPresenceRequirements\":[\"PROXIMITY\"],"
                        + "\"PhysicalPresenceFreshnessMs\":{\"PROXIMITY\":10000}}"));
        PhysicalChallengeTable wifi = new PhysicalChallengeTable().setCheckID("PROXIMITY").setTopology("MUTUAL")
                // Empty catalog requirements must not bypass the mutual capability checks.
                .setMethods("[{\"id\":\"WIFI_RSSI\",\"requirements\":{},\"parameters\":" + params + "}]");
        return FeasibleChallengeMatcher.computeFeasibleChallenges(requester, runtime, targets, policy,
                Collections.singletonList(wifi));
    }
    private Object selected(JSONObject plan) {
        return ((JSONObject)((JSONObject)plan.get("verificationPlan")).get("PROXIMITY")).get("selectedMethod");
    }

    @Test public void requiresWifiAtBothEndsAndExactlyOneTarget() throws Exception {
        RegisteredEntity robot = entity("robot", true, true), locker = entity("locker", true, true);
        assertNotNull(selected(plan(robot, null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(entity("robot", false, true), null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(entity("robot", true, false), null, Collections.singletonList(locker), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.singletonList(entity("locker", true, false)), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.singletonList(entity("locker", false, true)), PARAMS)));
        assertNull(selected(plan(robot, null, Arrays.asList(locker, entity("locker2", true, true)), PARAMS)));
        assertNull(selected(plan(robot, null, Collections.emptyList(), PARAMS)));
        // Runtime resources that drop the radio make the requester ineligible.
        assertNull(selected(plan(robot, json("{\"sensors\":[],\"actuators\":[\"WiFi\"]}"),
                Collections.singletonList(locker), PARAMS)));
    }

    @Test public void validatesRssiParameters() throws Exception {
        FeasibleChallengeMatcher.validateWifiRssiParameters(json(PARAMS));
        FeasibleChallengeMatcher.validateWifiRssiParameters(
                json("{\"min_rssi_dbm\":-127,\"samples\":1,\"interval_ms\":0}"));
        FeasibleChallengeMatcher.validateWifiRssiParameters(
                json("{\"min_rssi_dbm\":20,\"samples\":1000,\"interval_ms\":1000}"));
        String[] invalid = {
            "{\"min_rssi_dbm\":-60.5,\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":\"-60\",\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-128,\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":21,\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60,\"samples\":0,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60,\"samples\":1001,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":-1}",
            "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":1001}",
            "{\"samples\":20,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60,\"interval_ms\":100}",
            "{\"min_rssi_dbm\":-60,\"samples\":20}"};
        for (String s : invalid) {
            try { FeasibleChallengeMatcher.validateWifiRssiParameters(json(s)); fail(s); }
            catch (IllegalArgumentException expected) { /* no key should be issued */ }
        }
        try { FeasibleChallengeMatcher.validateWifiRssiParameters(null); fail("null"); }
        catch (IllegalArgumentException expected) { }
    }

    @Test public void carriesTimingToBothEndpoints() throws Exception {
        RegisteredEntity robot = entity("robot", true, true), locker = entity("locker", true, true);
        String timing = "{\"mode\":\"enforce\",\"rounds\":20,\"recv_timeout_us\":500000,\"deadline_us\":1100}";
        JSONObject method = (JSONObject) selected(plan(robot, null, Collections.singletonList(locker),
                "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100,\"timing\":" + timing + "}"));
        assertEquals(json(timing), ((JSONObject) method.get("parameters")).get("timing"));
    }

    @Test public void validatesTiming() throws Exception {
        String base = "{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100,\"timing\":";
        FeasibleChallengeMatcher.validateWifiRssiParameters(json(base
                + "{\"mode\":\"enforce\",\"rounds\":128,\"recv_timeout_us\":60000000,\"deadline_us\":60000000}}"));
        FeasibleChallengeMatcher.validateWifiRssiParameters(json(base
                + "{\"mode\":\"measure\",\"rounds\":1,\"recv_timeout_us\":1}}"));
        String[] invalid = {
            // Enforce without a deadline would reject every response.
            "{\"mode\":\"enforce\",\"rounds\":20,\"recv_timeout_us\":500000}",
            "{\"mode\":\"enforce\",\"rounds\":20,\"recv_timeout_us\":1000,\"deadline_us\":1001}",
            "{\"mode\":\"measure\",\"rounds\":20,\"recv_timeout_us\":500000,\"deadline_us\":0}",
            "{\"mode\":\"disabled\",\"rounds\":20,\"recv_timeout_us\":500000}",
            "{\"rounds\":20,\"recv_timeout_us\":500000}",
            "{\"mode\":\"measure\",\"rounds\":0,\"recv_timeout_us\":500000}",
            "{\"mode\":\"measure\",\"rounds\":129,\"recv_timeout_us\":500000}",
            "{\"mode\":\"measure\",\"rounds\":20}",
            "{\"mode\":\"measure\",\"rounds\":20,\"recv_timeout_us\":60000001}",
            "{\"mode\":\"measure\",\"rounds\":\"20\",\"recv_timeout_us\":500000}",
            "\"enforce\""};
        for (String s : invalid) {
            try { FeasibleChallengeMatcher.validateWifiRssiParameters(json(base + s + "}")); fail(s); }
            catch (IllegalArgumentException expected) { /* no key should be issued */ }
        }
    }
}
