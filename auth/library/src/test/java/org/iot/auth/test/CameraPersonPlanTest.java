package org.iot.auth.test;

import org.iot.auth.challenge.FeasibleChallengeMatcher;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.Test;
import static org.junit.Assert.*;

public class CameraPersonPlanTest {
    private JSONObject json(String s) throws Exception { return (JSONObject)new JSONParser().parse(s); }

    @Test public void validatesCameraPersonParameters() throws Exception {
        // A JSON string or number in (0, 1].
        String[] valid = {
            "{\"min_confidence\":\"0.5\"}",
            "{\"min_confidence\":0.5}",
            "{\"min_confidence\":\"1\"}",
            "{\"min_confidence\":1}",
            "{\"min_confidence\":0.001}"};
        for (String s : valid) FeasibleChallengeMatcher.validateCameraPersonParameters(json(s));
        String[] invalid = {
            "{\"min_confidence\":\"0\"}",
            "{\"min_confidence\":0}",
            "{\"min_confidence\":0.0}",
            "{\"min_confidence\":-0.5}",
            "{\"min_confidence\":\"1.5\"}",
            "{\"min_confidence\":2}",
            "{\"min_confidence\":\"NaN\"}",
            "{\"min_confidence\":\"half\"}",
            "{\"min_confidence\":true}",
            "{\"min_confidence\":null}",
            "{}"};
        for (String s : invalid) {
            try { FeasibleChallengeMatcher.validateCameraPersonParameters(json(s)); fail(s); }
            catch (IllegalArgumentException expected) { /* no key should be issued */ }
        }
        try { FeasibleChallengeMatcher.validateCameraPersonParameters(null); fail("null"); }
        catch (IllegalArgumentException expected) { }
    }
}
