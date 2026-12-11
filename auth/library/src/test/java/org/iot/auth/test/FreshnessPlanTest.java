package org.iot.auth.test;

import org.iot.auth.challenge.FeasibleChallengeMatcher;
import org.iot.auth.db.*;
import org.iot.auth.db.bean.*;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class FreshnessPlanTest {
    private JSONObject json(String s) throws Exception { return (JSONObject)new JSONParser().parse(s); }
    private RegisteredEntity entity(String name) {
        return new RegisteredEntity(new RegisteredEntityTable().setName(name)
                .setDistKeyValidityPeriod("1*hour").setDistCryptoSpec("AES-128-CBC:SHA256")
                .setResources("{\"sensors\":[\"WiFi\"],\"actuators\":[\"WiFi\"]}"), null);
    }
    private JSONObject plan(String context, JSONObject runtime) {
        CommunicationPolicy policy = new CommunicationPolicy(new CommunicationPolicyTable()
                .setSessionCryptoSpec("AES-128-CBC:SHA256").setContext(context));
        // A catalog entry trying to set its own freshness must not override the policy's bound.
        PhysicalChallengeTable wifi = new PhysicalChallengeTable().setCheckID("PROXIMITY").setTopology("MUTUAL")
                .setMethods("[{\"id\":\"WIFI_RSSI\",\"requirements\":{},\"freshness_ms\":600000,"
                        + "\"parameters\":{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100}}]");
        PhysicalChallengeTable human = new PhysicalChallengeTable().setCheckID("HUMAN_PRESENCE").setTopology("LOCAL")
                .setMethods("[{\"id\":\"DUMMY\",\"requirements\":{}}]");
        return FeasibleChallengeMatcher.computeFeasibleChallenges(entity("robot"), runtime,
                Collections.singletonList(entity("locker")), policy, Arrays.asList(wifi, human));
    }
    private JSONObject check(JSONObject plan, String id) {
        return (JSONObject)((JSONObject)plan.get("verificationPlan")).get(id);
    }
    private static String ctx(String checks, String bounds) {
        return "{\"PhysicalPresenceRequirements\":" + checks + ",\"PhysicalPresenceFreshnessMs\":" + bounds + "}";
    }
    private void rejected(String context) {
        try { plan(context, null); fail(context); }
        catch (IllegalArgumentException expected) { /* no key should be issued */ }
    }

    @Test public void carriesEachPolicyBoundUnchanged() throws Exception {
        JSONObject p = plan(ctx("[\"HUMAN_PRESENCE\",\"PROXIMITY\"]",
                "{\"HUMAN_PRESENCE\":1000,\"PROXIMITY\":10000}"), null);
        assertEquals(10000L, check(p, "PROXIMITY").get("freshness_ms"));
        assertEquals(1000L, check(p, "HUMAN_PRESENCE").get("freshness_ms"));
        // Outside the method's parameters, which stay as the catalog gave them.
        JSONObject params = (JSONObject)((JSONObject)check(p, "PROXIMITY").get("selectedMethod")).get("parameters");
        assertFalse(params.containsKey("freshness_ms"));
        // Both range limits are accepted.
        assertEquals(1L, check(plan(ctx("[\"PROXIMITY\"]", "{\"PROXIMITY\":1}"), null),
                "PROXIMITY").get("freshness_ms"));
        assertEquals(600000L, check(plan(ctx("[\"PROXIMITY\"]", "{\"PROXIMITY\":600000}"), null),
                "PROXIMITY").get("freshness_ms"));
    }

    @Test public void requesterInputCannotSetTheBound() throws Exception {
        JSONObject runtime = json("{\"sensors\":[\"WiFi\"],\"actuators\":[\"WiFi\"],\"freshness_ms\":600000,"
                + "\"PhysicalPresenceFreshnessMs\":{\"PROXIMITY\":600000}}");
        JSONObject p = plan(ctx("[\"PROXIMITY\"]", "{\"PROXIMITY\":5000}"), runtime);
        assertEquals(5000L, check(p, "PROXIMITY").get("freshness_ms"));
    }

    @Test public void rejectsMissingOrInvalidBounds() {
        String req = "[\"PROXIMITY\"]";
        rejected("{\"PhysicalPresenceRequirements\":" + req + "}");                // no map: no default
        rejected(ctx(req, "{}"));
        rejected(ctx(req, "{\"HUMAN_PRESENCE\":1000}"));                          // other check only
        rejected(ctx(req, "{\"PROXIMITY\":0}"));
        rejected(ctx(req, "{\"PROXIMITY\":-1}"));
        rejected(ctx(req, "{\"PROXIMITY\":600001}"));
        rejected(ctx(req, "{\"PROXIMITY\":1000.5}"));
        rejected(ctx(req, "{\"PROXIMITY\":\"1000\"}"));
        rejected(ctx(req, "{\"PROXIMITY\":null}"));
        rejected(ctx(req, "[1000]"));
        // Every required check needs its own bound.
        rejected(ctx("[\"HUMAN_PRESENCE\",\"PROXIMITY\"]", "{\"PROXIMITY\":1000}"));
    }

    @Test public void rejectsMalformedContextInsteadOfDroppingChecks() {
        rejected("{\"PhysicalPresenceRequirements\":[\"PROXIMITY\"]");          // truncated JSON
        rejected("[\"PROXIMITY\"]");                                             // not an object
        rejected(ctx("\"PROXIMITY\"", "{\"PROXIMITY\":1000}"));                 // not an array
        rejected(ctx("[\"PROXIMITY\",\"PROXIMITY\"]", "{\"PROXIMITY\":1000}"));
        rejected(ctx("[1]", "{\"1\":1000}"));
    }

    // Check IDs match exactly: a misspelled or unknown check must not get a plan that skips
    // the per-method validation and gating.
    @Test public void rejectsUnknownCheckIds() {
        rejected(ctx("[\"proximity\"]", "{\"proximity\":1000}"));
        rejected(ctx("[\"LIGHT_LEVEL\"]", "{\"LIGHT_LEVEL\":1000}"));
        rejected(ctx("[\"HANDSHAKE_TRANSPORT\"]", "{\"HANDSHAKE_TRANSPORT\":1000}"));
        rejected("{\"TargetLocalChecks\":[\"temperature_check\"],"
                + "\"PhysicalPresenceFreshnessMs\":{\"temperature_check\":1000}}");
        rejected("{\"RequesterLocalChecks\":[\"Human_Presence\"],"
                + "\"PhysicalPresenceFreshnessMs\":{\"Human_Presence\":1000}}");
    }

    // A catalog method the endpoints do not implement is never selected.
    @Test public void skipsUnknownCatalogMethods() throws Exception {
        CommunicationPolicy policy = new CommunicationPolicy(new CommunicationPolicyTable()
                .setSessionCryptoSpec("AES-128-CBC:SHA256")
                .setContext(ctx("[\"PROXIMITY\"]", "{\"PROXIMITY\":1000}")));
        PhysicalChallengeTable catalog = new PhysicalChallengeTable().setCheckID("PROXIMITY").setTopology("MUTUAL")
                .setMethods("[{\"id\":\"NFC\",\"requirements\":{}},"
                        + "{\"id\":\"ir\",\"requirements\":{}},"
                        + "{\"id\":\"WIFI_RSSI\",\"requirements\":{},"
                        + "\"parameters\":{\"min_rssi_dbm\":-60,\"samples\":20,\"interval_ms\":100}}]");
        JSONObject p = FeasibleChallengeMatcher.computeFeasibleChallenges(entity("robot"), null,
                Collections.singletonList(entity("locker")), policy, Collections.singletonList(catalog));
        assertEquals("WIFI_RSSI", ((JSONObject) check(p, "PROXIMITY").get("selectedMethod")).get("method"));
        // A catalog whose check ID differs in case does not match the policy's check.
        catalog.setCheckID("proximity");
        p = FeasibleChallengeMatcher.computeFeasibleChallenges(entity("robot"), null,
                Collections.singletonList(entity("locker")), policy, Collections.singletonList(catalog));
        assertNull(check(p, "PROXIMITY").get("selectedMethod"));
    }

    @Test public void conventionalPoliciesAreUnaffected() throws Exception {
        for (String context : new String[] {null, "", "{}", "{\"Location\":{\"Allowed\":[\"Lab\"]}}",
                "{\"PhysicalPresenceRequirements\":[]}"}) {
            JSONObject p = plan(context, null);
            assertTrue(context, ((JSONArray)p.get("requiredChecks")).isEmpty());
            assertTrue(context, ((JSONObject)p.get("verificationPlan")).isEmpty());
        }
    }

    @Test public void boundHelperMatchesEndpointRange() throws Exception {
        assertEquals(600000L, FeasibleChallengeMatcher.MAX_FRESHNESS_MS);
        assertEquals(7L, FeasibleChallengeMatcher.freshnessBoundMs(
                json("{\"PhysicalPresenceFreshnessMs\":{\"X\":7}}"), "X"));
        try { FeasibleChallengeMatcher.freshnessBoundMs(null, "X"); fail(); }
        catch (IllegalArgumentException expected) { }
    }
}
