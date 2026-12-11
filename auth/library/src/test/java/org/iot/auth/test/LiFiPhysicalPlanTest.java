package org.iot.auth.test;

import org.iot.auth.challenge.FeasibleChallengeMatcher;
import org.iot.auth.db.*;
import org.iot.auth.db.bean.*;
import org.json.simple.JSONObject;
import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

/** LIFI runs the same HK exchange as IR, so it gets the same parameter and duplex checks. */
public class LiFiPhysicalPlanTest {
    private RegisteredEntity entity(String name, boolean rx, boolean tx) {
        return new RegisteredEntity(new RegisteredEntityTable().setName(name)
                .setDistKeyValidityPeriod("1*hour").setDistCryptoSpec("AES-128-CBC:SHA256")
                .setResources("{\"sensors\":" + (rx ? "[\"LiFi\"]" : "[]")
                        + ",\"actuators\":" + (tx ? "[\"LiFi\"]" : "[]") + "}"), null);
    }
    private JSONObject plan(RegisteredEntity requester, List<RegisteredEntity> targets, String parameters) {
        CommunicationPolicy policy = new CommunicationPolicy(new CommunicationPolicyTable()
                .setSessionCryptoSpec("AES-128-CBC:SHA256")
                .setContext("{\"PhysicalPresenceRequirements\":[\"PROXIMITY\"],"
                        + "\"PhysicalPresenceFreshnessMs\":{\"PROXIMITY\":10000}}"));
        PhysicalChallengeTable lifi = new PhysicalChallengeTable().setCheckID("PROXIMITY").setTopology("MUTUAL")
                // Empty catalog requirements must not bypass the mutual LiFi capability checks.
                .setMethods("[{\"id\":\"LIFI\",\"requirements\":{},\"parameters\":" + parameters + "}]");
        return FeasibleChallengeMatcher.computeFeasibleChallenges(requester, null, targets, policy,
                Collections.singletonList(lifi));
    }
    private Object selected(JSONObject plan) {
        return ((JSONObject)((JSONObject)plan.get("verificationPlan")).get("PROXIMITY")).get("selectedMethod");
    }
    private static final String VALID = "{\"rounds\":128,\"success_threshold\":0.8,\"max_delay_us\":2000}";

    @Test public void requiresTransmitterAndReceiverAtEachEndpoint() {
        RegisteredEntity a = entity("robot", true, true), b = entity("locker", true, true);
        assertNotNull(selected(plan(a, Collections.singletonList(b), VALID)));
        assertNull(selected(plan(entity("robot", false, true), Collections.singletonList(b), VALID)));
        assertNull(selected(plan(entity("robot", true, false), Collections.singletonList(b), VALID)));
        assertNull(selected(plan(a, Collections.singletonList(entity("locker", true, false)), VALID)));
        assertNull(selected(plan(a, Collections.emptyList(), VALID)));
    }
    @Test(expected = IllegalArgumentException.class)
    public void rejectsInvalidParameters() {
        plan(entity("robot", true, true), Collections.singletonList(entity("locker", true, true)),
                "{\"rounds\":31,\"success_threshold\":0.8,\"max_delay_us\":2000}");
    }
}
