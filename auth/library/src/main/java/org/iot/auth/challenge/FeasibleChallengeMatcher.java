package org.iot.auth.challenge;

import org.iot.auth.db.CommunicationPolicy;
import org.iot.auth.db.bean.PhysicalChallengeTable;
import org.iot.auth.db.RegisteredEntity;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.SecureRandom;
import java.util.*;

/**
 * FeasibleChallengeMatcher computes the verification plan for a session key request.
 *
 * For each required physical presence check, it selects the highest-priority feasible
 * verification method (catalog order = priority) by intersecting four data dimensions:
 * 1. Requesting entity's registered capabilities in Auth DB vs. dynamic runtime resources (purpose.resources).
 * 2. Target entities' registered capabilities in Auth DB.
 * 3. Required physical presence checks defined in the communication policy (PhysicalPresenceRequirements).
 * 4. Challenge method definitions and requirement constraints stored in the physical_challenge table.
 *
 * @author Dongha Kim
 */
public class FeasibleChallengeMatcher {
    private static final Logger logger = LoggerFactory.getLogger(FeasibleChallengeMatcher.class);

    /**
     * The checks and, for each, the methods the endpoints implement. IDs match exactly (no case
     * folding). A policy naming another check is rejected, and a catalog method outside this
     * list is never selected, so no plan skips the per-method validation and gating below.
     * DUMMY is accepted for every physical check but is never evidence on the endpoints.
     */
    private static final Map<String, Set<String>> KNOWN_METHODS;
    static {
        Map<String, Set<String>> m = new HashMap<>();
        m.put("PROXIMITY", new HashSet<>(Arrays.asList(
                "IR", "LIFI", "ULTRASOUND", "BLE_RSSI", "UWB", "WIFI_RSSI", "QR", "DUMMY")));
        m.put("POSITION_IN_REGION", new HashSet<>(Arrays.asList("UWB_POSITION", "DUMMY")));
        m.put("SHARED_ACOUSTIC_ENVIRONMENT", new HashSet<>(Arrays.asList("AMBIENT_AUDIO", "DUMMY")));
        m.put("HUMAN_PRESENCE", new HashSet<>(Arrays.asList("CAMERA_PERSON", "DUMMY")));
        m.put("TEMPERATURE_CHECK", new HashSet<>(Arrays.asList("THERMOMETER", "DUMMY")));
        m.put("HUMIDITY_CHECK", new HashSet<>(Arrays.asList("HUMIDITY", "DUMMY")));
        m.put("HANDSHAKE_TRANSPORT", new HashSet<>(Collections.singletonList("TCP")));
        KNOWN_METHODS = Collections.unmodifiableMap(m);
    }

    /** Rejects a policy check ID the endpoints do not implement (e.g. "proximity"). */
    private static void requireKnownCheck(Object checkID) {
        if (!(checkID instanceof String) || "HANDSHAKE_TRANSPORT".equals(checkID)
                || !KNOWN_METHODS.containsKey(checkID))
            throw new IllegalArgumentException("Unknown physical presence check: " + checkID);
    }

    /**
     * Computes the verification plan JSON object for a session key request.
     *
     * @param requestingEntity    Registered entity object for requester retrieved from Auth DB.
     * @param requestResources   Runtime resources JSON object passed in purpose.resources.
     * @param targetEntities     List of target registered entities (e.g., entities belonging to the target group).
     * @param communicationPolicy Communication policy for the requesting entity and target group.
     * @param challengeDefinitions List of physical challenge definitions retrieved from Auth DB.
     * @return JSONObject containing requester name, effective capabilities, required checks, and the
     *         selected verification method (with parameters) per check, or null per check if none is feasible.
     */
    @SuppressWarnings("unchecked")
    public static JSONObject computeFeasibleChallenges(
            RegisteredEntity requestingEntity,
            JSONObject requestResources,
            List<RegisteredEntity> targetEntities,
            CommunicationPolicy communicationPolicy,
            List<PhysicalChallengeTable> challengeDefinitions) {

        JSONObject result = new JSONObject();
        result.put("requester", requestingEntity.getName());
        // Named by Auth so endpoints can bind physical checks (e.g. the ultrasound
        // echo's MAC) to both parties without trusting a peer's claim.
        JSONArray targetNames = new JSONArray();
        for (RegisteredEntity target : targetEntities) {
            targetNames.add(target.getName());
        }
        result.put("targets", targetNames);

        // Step 1: Calculate Requester Effective Capabilities (Registered Capabilities INTERSECT Dynamic Runtime Resources)
        Set<String> registeredReqSensors = parseResourcesFromEntity(requestingEntity, "sensors");
        Set<String> registeredReqActuators = parseResourcesFromEntity(requestingEntity, "actuators");

        Set<String> runtimeReqSensors = parseResourceSet(requestResources, "sensors");
        Set<String> runtimeReqActuators = parseResourceSet(requestResources, "actuators");

        // Retain only sensors that are both registered in DB and currently active in runtime
        Set<String> effectiveReqSensors = new LinkedHashSet<>(registeredReqSensors);
        if (requestResources != null && requestResources.containsKey("sensors")) {
            effectiveReqSensors.retainAll(runtimeReqSensors);
        }

        // Retain only actuators that are both registered in DB and currently active in runtime
        Set<String> effectiveReqActuators = new LinkedHashSet<>(registeredReqActuators);
        if (requestResources != null && requestResources.containsKey("actuators")) {
            effectiveReqActuators.retainAll(runtimeReqActuators);
        }

        JSONObject reqCapObj = new JSONObject();
        reqCapObj.put("sensors", new JSONArray() {{ addAll(effectiveReqSensors); }});
        reqCapObj.put("actuators", new JSONArray() {{ addAll(effectiveReqActuators); }});

        // Step 2: Calculate Union of Target Capabilities (Sensors & Actuators across all entities in target group)
        Set<String> targetSensorsUnion = new LinkedHashSet<>();
        Set<String> targetActuatorsUnion = new LinkedHashSet<>();
        for (RegisteredEntity target : targetEntities) {
            targetSensorsUnion.addAll(parseResourcesFromEntity(target, "sensors"));
            targetActuatorsUnion.addAll(parseResourcesFromEntity(target, "actuators"));
        }

        JSONObject targetCapObj = new JSONObject();
        targetCapObj.put("sensors", new JSONArray() {{ addAll(targetSensorsUnion); }});
        targetCapObj.put("actuators", new JSONArray() {{ addAll(targetActuatorsUnion); }});

        JSONObject effCapObj = new JSONObject();
        effCapObj.put("requester", reqCapObj);
        effCapObj.put("target", targetCapObj);
        result.put("effectiveCapabilities", effCapObj);

        // Step 3: Extract Required Physical Presence Checks from Communication Policy Context, and
        // each check's freshness bound. A context that cannot be read is rejected, never treated as
        // "no physical checks".
        List<String> requiredChecks = new ArrayList<>();
        JSONObject policyContext = null;
        if (communicationPolicy != null && communicationPolicy.getContext() != null
                && !communicationPolicy.getContext().trim().isEmpty()) {
            try {
                policyContext = (JSONObject) new JSONParser().parse(communicationPolicy.getContext());
            } catch (ParseException | ClassCastException e) {
                throw new IllegalArgumentException("Malformed policy context: " + e.getMessage());
            }
            if (policyContext.containsKey("PhysicalPresenceRequirements")) {
                Object reqObj = policyContext.get("PhysicalPresenceRequirements");
                if (!(reqObj instanceof JSONArray))
                    throw new IllegalArgumentException("PhysicalPresenceRequirements must be an array");
                for (Object item : (JSONArray) reqObj) {
                    if (!(item instanceof String) || requiredChecks.contains(item))
                        throw new IllegalArgumentException("Invalid or duplicate physical presence check: " + item);
                    requireKnownCheck(item);
                    requiredChecks.add((String) item);
                }
            }
        }
        result.put("requiredChecks", new JSONArray() {{ addAll(requiredChecks); }});

        // Step 4: For each required physical presence check, select the highest-priority feasible
        // method (m_i*) from the catalog. Priority is given by the method's position in the
        // catalog's "methods" array (earlier entries are higher priority). The check also carries
        // the policy's freshness bound, outside the method's parameters: it belongs to the action's
        // policy, not to the mechanism.
        JSONObject verificationPlan = new JSONObject();
        for (String checkID : requiredChecks) {
            long freshnessMs = freshnessBoundMs(policyContext, checkID);
            JSONObject checkObj = computeCheckResult(checkID, challengeDefinitions,
                    effectiveReqSensors, effectiveReqActuators, targetSensorsUnion, targetActuatorsUnion,
                    targetEntities);
            if (checkObj.get("selectedMethod") == null) {
                logger.warn("[FeasibleChallengeMatcher] No feasible mechanism found for check {} requested by {}",
                        checkID, requestingEntity.getName());
            }
            checkObj.put("freshness_ms", freshnessMs);
            verificationPlan.put(checkID, checkObj);
        }
        // Step 4b: Target-local checks. These are provisioned to the plan (so the
        // target endpoint can read the selected method and its parameters) but are
        // deliberately NOT added to requiredChecks: they are enforced locally by the
        // target that owns the sensor (e.g. a thermometer on the locker), so the
        // requester -- which may not have that sensor -- is not required to satisfy
        // them through the shared action gate.
        if (policyContext != null && policyContext.containsKey("TargetLocalChecks")) {
            Object tlcObj = policyContext.get("TargetLocalChecks");
            if (!(tlcObj instanceof JSONArray))
                throw new IllegalArgumentException("TargetLocalChecks must be an array");
            for (Object item : (JSONArray) tlcObj) {
                if (!(item instanceof String))
                    throw new IllegalArgumentException("Invalid TargetLocalChecks entry: " + item);
                requireKnownCheck(item);
                String checkID = (String) item;
                if (requiredChecks.contains(checkID))
                    throw new IllegalArgumentException(
                            "Check " + checkID + " cannot be both required and target-local");
                long freshnessMs = freshnessBoundMs(policyContext, checkID);
                JSONObject checkObj = computeCheckResult(checkID, challengeDefinitions,
                        effectiveReqSensors, effectiveReqActuators, targetSensorsUnion,
                        targetActuatorsUnion, targetEntities);
                if (checkObj.get("selectedMethod") == null) {
                    logger.warn("[FeasibleChallengeMatcher] No feasible method for target-local check {} requested by {}",
                            checkID, requestingEntity.getName());
                }
                checkObj.put("freshness_ms", freshnessMs);
                verificationPlan.put(checkID, checkObj);
            }
        }
        // Step 4c: Requester-local checks (mirror of 4b on the requester side).
        // Provisioned to the plan but NOT added to requiredChecks: the requester
        // enforces them against its own sensor (e.g. its camera for
        // HUMAN_PRESENCE) before the action, so the target -- which lacks that
        // sensor -- is not burdened through the shared action gate.
        if (policyContext != null && policyContext.containsKey("RequesterLocalChecks")) {
            Object rlcObj = policyContext.get("RequesterLocalChecks");
            if (!(rlcObj instanceof JSONArray))
                throw new IllegalArgumentException("RequesterLocalChecks must be an array");
            for (Object item : (JSONArray) rlcObj) {
                if (!(item instanceof String))
                    throw new IllegalArgumentException("Invalid RequesterLocalChecks entry: " + item);
                requireKnownCheck(item);
                String checkID = (String) item;
                if (requiredChecks.contains(checkID))
                    throw new IllegalArgumentException(
                            "Check " + checkID + " cannot be both required and requester-local");
                long freshnessMs = freshnessBoundMs(policyContext, checkID);
                JSONObject checkObj = computeCheckResult(checkID, challengeDefinitions,
                        effectiveReqSensors, effectiveReqActuators, targetSensorsUnion,
                        targetActuatorsUnion, targetEntities);
                if (checkObj.get("selectedMethod") == null) {
                    logger.warn("[FeasibleChallengeMatcher] No feasible method for requester-local check {} requested by {}",
                            checkID, requestingEntity.getName());
                }
                checkObj.put("freshness_ms", freshnessMs);
                verificationPlan.put(checkID, checkObj);
            }
        }

        result.put("verificationPlan", verificationPlan);

        // Step 5: Independently of the physical presence checks above, if this request targets one
        // or more entities, decide the transport that will actually carry the SST handshake
        // (SKEY_HANDSHAKE_1/2/3) with them -- e.g. plain TCP for now, or a physical channel like IR
        // or ultrasound once implemented. This is a separate decision from physical presence
        // verification (e.g. PROXIMITY): the two can select different methods, even though both
        // draw on the same requester/target capabilities.
        if (!targetEntities.isEmpty()) {
            JSONObject handshakeTransport = computeCheckResult("HANDSHAKE_TRANSPORT", challengeDefinitions,
                    effectiveReqSensors, effectiveReqActuators, targetSensorsUnion, targetActuatorsUnion,
                    targetEntities);
            if (handshakeTransport.get("selectedMethod") == null) {
                logger.warn("[FeasibleChallengeMatcher] No feasible handshake transport found requested by {}",
                        requestingEntity.getName());
            }
            result.put("handshakeTransport", handshakeTransport);
        }

        logger.info("[FeasibleChallengeMatcher] Computed Verification Plan for {}: {}",
                requestingEntity.getName(), redactSecrets(result.toJSONString()));

        return result;
    }

    /**
     * Selects the highest-priority feasible method (m_i*) for a single check from the catalog.
     * @param checkID Check to look up, e.g. "PROXIMITY" or "HANDSHAKE_TRANSPORT".
     * @param challengeDefinitions List of physical challenge definitions retrieved from Auth DB.
     * @param effectiveReqSensors Effective requester sensors (registered intersect runtime).
     * @param effectiveReqActuators Effective requester actuators (registered intersect runtime).
     * @param targetSensorsUnion Union of target entities' registered sensors.
     * @param targetActuatorsUnion Union of target entities' registered actuators.
     * @param targetEntities Resolved target entities, used to fill in a selected TCP method's
     * connection info (host/port), which isn't a static catalog parameter.
     * @return JSONObject with "topology" and "selectedMethod" (null if none is feasible).
     */
    @SuppressWarnings("unchecked")
    private static JSONObject computeCheckResult(
            String checkID,
            List<PhysicalChallengeTable> challengeDefinitions,
            Set<String> effectiveReqSensors,
            Set<String> effectiveReqActuators,
            Set<String> targetSensorsUnion,
            Set<String> targetActuatorsUnion,
            List<RegisteredEntity> targetEntities) {

        JSONObject checkObj = new JSONObject();
        PhysicalChallengeTable checkDef = findChallengeDefinition(challengeDefinitions, checkID);
        JSONObject selectedMethod = null;
        if (checkDef != null) {
            checkObj.put("topology", checkDef.getTopology());
            if (checkDef.getMethods() != null) {
                try {
                    JSONArray methodsArray = (JSONArray) new JSONParser().parse(checkDef.getMethods());
                    for (Object mObj : methodsArray) {
                        JSONObject method = (JSONObject) mObj;
                        String methodID = (String) method.get("id");
                        if (!KNOWN_METHODS.get(checkID).contains(methodID)) {
                            logger.warn("[FeasibleChallengeMatcher] Skipping unknown method {} for check {}",
                                    methodID, checkID);
                            continue;
                        }
                        JSONObject reqs = (JSONObject) method.get("requirements");

                        // IR and LiFi run the same mutual HK exchange (physical_com/hk.c on the
                        // endpoints), so they share its parameters; each endpoint needs both a
                        // transmitter and a receiver for the medium.
                        if ("PROXIMITY".equals(checkID) && ("IR".equals(methodID) || "LIFI".equals(methodID))) {
                            String medium = "IR".equals(methodID) ? "IR" : "LiFi";
                            validateIRParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains(medium) || !effectiveReqActuators.contains(medium)
                                    || targetEntities.isEmpty()) continue;
                            boolean allDuplex = true;
                            for (RegisteredEntity target : targetEntities) {
                                allDuplex &= parseResourcesFromEntity(target, "sensors").contains(medium)
                                        && parseResourcesFromEntity(target, "actuators").contains(medium);
                            }
                            if (!allDuplex) continue;
                        }
                        // The acoustic keyed echo is pairwise and mutual: exactly one
                        // target, and each endpoint both plays and records.
                        if ("PROXIMITY".equals(checkID) && "ULTRASOUND".equals(methodID)) {
                            validateUltrasoundEchoParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("UltraSound")
                                    || !effectiveReqActuators.contains("UltraSound")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("UltraSound")
                                    || !parseResourcesFromEntity(target, "actuators").contains("UltraSound"))
                                continue;
                        }
                        // Ambient-audio co-location is pairwise and mutual: exactly one
                        // target, and each endpoint records passively with its microphone
                        // (no emitter), so only a microphone sensor is required.
                        if ("SHARED_ACOUSTIC_ENVIRONMENT".equals(checkID) && "AMBIENT_AUDIO".equals(methodID)) {
                            validateAmbientAudioParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("Microphone")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("Microphone"))
                                continue;
                        }
                        // UWB ranging is pairwise and mutual: each endpoint initiates once
                        // and responds once, so both need a UWB radio.
                        if ("PROXIMITY".equals(checkID) && "UWB".equals(methodID)) {
                            validateUwbParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("UWB") || !effectiveReqActuators.contains("UWB")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("UWB")
                                    || !parseResourcesFromEntity(target, "actuators").contains("UWB"))
                                continue;
                        }
                        // UWB position is anchored, not mutual: the target carries fixed
                        // anchors and the requester carries one tag, ranging to each anchor
                        // to trilaterate its own position. Both still need a UWB radio.
                        if ("POSITION_IN_REGION".equals(checkID) && "UWB_POSITION".equals(methodID)) {
                            validateUwbPositionParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("UWB") || !effectiveReqActuators.contains("UWB")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("UWB")
                                    || !parseResourcesFromEntity(target, "actuators").contains("UWB"))
                                continue;
                        }
                        // Wi-Fi RSSI likewise: each endpoint samples the direct Wi-Fi link
                        // that carries the session, so both need a Wi-Fi radio.
                        if ("PROXIMITY".equals(checkID) && "WIFI_RSSI".equals(methodID)) {
                            validateWifiRssiParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("WiFi") || !effectiveReqActuators.contains("WiFi")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("WiFi")
                                    || !parseResourcesFromEntity(target, "actuators").contains("WiFi"))
                                continue;
                        }
                        // BLE RSSI is pairwise and mutual too: each endpoint samples the LE link
                        // that carries the session, so both need a BLE radio.
                        if ("PROXIMITY".equals(checkID) && "BLE_RSSI".equals(methodID)) {
                            validateBleRssiParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("BLE") || !effectiveReqActuators.contains("BLE")
                                    || targetEntities.size() != 1) continue;
                            RegisteredEntity target = targetEntities.get(0);
                            if (!parseResourcesFromEntity(target, "sensors").contains("BLE")
                                    || !parseResourcesFromEntity(target, "actuators").contains("BLE"))
                                continue;
                        }

                        // Camera person presence is requester-local: the requester checks
                        // its own camera, so only it needs a CAMERA sensor; the target is
                        // not involved.
                        if ("HUMAN_PRESENCE".equals(checkID) && "CAMERA_PERSON".equals(methodID)) {
                            validateCameraPersonParameters((JSONObject) method.get("parameters"));
                            if (!effectiveReqSensors.contains("CAMERA")) continue;
                        }

                        // Check if requester and target possess all required sensors/actuators for this method
                        if (isMethodFeasible(reqs, effectiveReqSensors, effectiveReqActuators, targetSensorsUnion, targetActuatorsUnion)) {
                            selectedMethod = new JSONObject();
                            selectedMethod.put("method", methodID);
                            // Copy the catalog parameters so per-request/per-execution injection
                            // (e.g. the fresh Wi-Fi credentials below) never mutates the shared
                            // catalog object.
                            JSONObject parameters = new JSONObject();
                            if (method.containsKey("parameters")) {
                                parameters.putAll((JSONObject) method.get("parameters"));
                            }
                            // For a TCP transport, the target's address isn't a static catalog
                            // parameter; look it up from the target entity Auth resolved for this
                            // request (e.g., the specific locker named at request time).
                            if ("TCP".equals(methodID)) {
                                for (RegisteredEntity target : targetEntities) {
                                    if (target.getHost() != null) {
                                        parameters.put("host", target.getHost());
                                        parameters.put("port", String.valueOf(target.getPort()));
                                        break;
                                    }
                                }
                            }
                            // Wi-Fi proximity runs on a dedicated measurement link, separate from
                            // the handshake transport. Auth provisions a fresh SSID/password per
                            // authorized execution here; this runs once when the requester's
                            // session key is created and is cached with the key, so the target's
                            // later lookup returns the same values. The password is kept out of
                            // logs (see EntityConnectionHandler's redaction).
                            if ("WIFI_RSSI".equals(methodID)) {
                                parameters.put("ssid", generateWifiSsid());
                                parameters.put("password", generateWifiPassword());
                            }
                            selectedMethod.put("parameters", parameters);
                            break;
                        }
                    }
                } catch (ParseException e) {
                    logger.error("Failed to parse methods for check {}: {}", checkID, e.getMessage());
                }
            }
        }
        checkObj.put("selectedMethod", selectedMethod);
        return checkObj;
    }

    /**
     * Ultrasound keyed echo settings: max_response_us (longest accepted challenge-to-decode
     * time, 1..60,000,000 us) and response_timeout_ms (when the verifier stops listening,
     * 1..60,000 ms, never shorter than the acceptance limit). Both must be JSON integers. The
     * old ULTRASOUND entry's rounds/max_delay_us are not echo settings and are rejected rather
     * than reinterpreted. Mirrors ultrasonic_echo_plan_config() on the endpoints.
     */
    public static void validateUltrasoundEchoParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing ultrasound echo parameters");
        for (String legacy : new String[]{"rounds", "max_delay_us", "success_threshold"}) {
            if (parameters.containsKey(legacy))
                throw new IllegalArgumentException("Ultrasound echo does not take " + legacy);
        }
        Object response = parameters.get("max_response_us");
        Object timeout = parameters.get("response_timeout_ms");
        if (!(response instanceof Long) || !(timeout instanceof Long))
            throw new IllegalArgumentException(
                    "Ultrasound echo needs integer max_response_us and response_timeout_ms");
        long responseUs = (Long) response, timeoutMs = (Long) timeout;
        if (responseUs < 1 || responseUs > 60_000_000L || timeoutMs < 1 || timeoutMs > 60_000L
                || timeoutMs * 1000 < responseUs)
            throw new IllegalArgumentException("Invalid ultrasound echo max_response_us or response_timeout_ms");
    }

    /**
     * Ambient-audio (Sound-Proof-inspired) settings: recording_ms (capture length per
     * endpoint, 1000..10000), similarity_threshold_milli (accept when the score*1000
     * exceeds this, 0..1000), max_lag_ms (alignment tolerance, 0..1000) and min_power_dbfs
     * (reject recordings quieter than this, -120..0). All must be JSON integers. Mirrors
     * ambient_audio_plan_config() on the endpoints.
     */
    public static void validateAmbientAudioParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing ambient audio parameters");
        Object rec = parameters.get("recording_ms");
        Object thr = parameters.get("similarity_threshold_milli");
        Object lag = parameters.get("max_lag_ms");
        Object pwr = parameters.get("min_power_dbfs");
        if (!(rec instanceof Long) || !(thr instanceof Long) || !(lag instanceof Long)
                || !(pwr instanceof Long))
            throw new IllegalArgumentException("Ambient audio needs integer recording_ms, "
                    + "similarity_threshold_milli, max_lag_ms and min_power_dbfs");
        long recMs = (Long) rec, thrMilli = (Long) thr, lagMs = (Long) lag, pwrDbfs = (Long) pwr;
        if (recMs < 1000 || recMs > 10000 || thrMilli < 0 || thrMilli > 1000
                || lagMs < 0 || lagMs > 1000 || pwrDbfs < -120 || pwrDbfs > 0)
            throw new IllegalArgumentException("Invalid ambient audio recording_ms, "
                    + "similarity_threshold_milli, max_lag_ms or min_power_dbfs");
    }

    /**
     * UWB ranging settings: max_distance_cm (PASS when an endpoint's median measured distance is at
     * most this, 1..10000), samples (successful ranges each endpoint needs, 1..100) and timeout_ms
     * (to collect them, 1..60000). All must be JSON integers. Mirrors uwb_range_plan_config() on
     * the endpoints.
     */
    public static void validateUwbParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing UWB parameters");
        Object distance = parameters.get("max_distance_cm");
        Object samples = parameters.get("samples");
        Object timeout = parameters.get("timeout_ms");
        if (!(distance instanceof Long) || !(samples instanceof Long) || !(timeout instanceof Long))
            throw new IllegalArgumentException("UWB needs integer max_distance_cm, samples and timeout_ms");
        long d = (Long) distance, n = (Long) samples, t = (Long) timeout;
        if (d < 1 || d > 10000 || n < 1 || n > 100 || t < 1 || t > 60000)
            throw new IllegalArgumentException("Invalid UWB max_distance_cm, samples or timeout_ms");
    }

    /**
     * UWB position (anchored localization) settings: anchors (3..4 fixed anchor coordinates, each an
     * object with integer x_cm and y_cm), expected (the point the requester should be at, integer
     * x_cm/y_cm), tolerance_cm (largest accepted distance from expected, 1..100000), samples
     * (successful ranges to each anchor, 1..100) and timeout_ms (to collect them per anchor,
     * 1..60000). Mirrors uwb_locate_plan_config() on the endpoints.
     */
    @SuppressWarnings("unchecked")
    public static void validateUwbPositionParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing UWB_POSITION parameters");
        Object anchorsObj = parameters.get("anchors");
        if (!(anchorsObj instanceof JSONArray))
            throw new IllegalArgumentException("UWB_POSITION needs an anchors array");
        JSONArray anchors = (JSONArray) anchorsObj;
        if (anchors.size() < 3 || anchors.size() > 4)
            throw new IllegalArgumentException("UWB_POSITION needs 3 or 4 anchors");
        for (Object a : anchors) validateCoordinate(a, "anchor");
        validateCoordinate(parameters.get("expected"), "expected");
        Object tol = parameters.get("tolerance_cm");
        Object samples = parameters.get("samples");
        Object timeout = parameters.get("timeout_ms");
        if (!(tol instanceof Long) || !(samples instanceof Long) || !(timeout instanceof Long))
            throw new IllegalArgumentException("UWB_POSITION needs integer tolerance_cm, samples and timeout_ms");
        long c = (Long) tol, n = (Long) samples, t = (Long) timeout;
        if (c < 1 || c > 100000 || n < 1 || n > 100 || t < 1 || t > 60000)
            throw new IllegalArgumentException("Invalid UWB_POSITION tolerance_cm, samples or timeout_ms");
    }

    /**
     * Camera person-presence settings: min_confidence, a decimal confidence in (0, 1] stored as a
     * string so the endpoint can pass it straight to the detector. Mirrors detect.py's
     * --min-confidence.
     */
    public static void validateCameraPersonParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing CAMERA_PERSON parameters");
        Object conf = parameters.get("min_confidence");
        if (!(conf instanceof String))
            throw new IllegalArgumentException("CAMERA_PERSON needs string min_confidence");
        double c;
        try {
            c = Double.parseDouble((String) conf);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("CAMERA_PERSON min_confidence is not a number");
        }
        if (!(c > 0.0 && c <= 1.0))
            throw new IllegalArgumentException("CAMERA_PERSON min_confidence must be in (0, 1]");
    }

    /** A coordinate object with integer x_cm and y_cm within +-100000. */
    private static void validateCoordinate(Object coordObj, String what) {
        if (!(coordObj instanceof JSONObject))
            throw new IllegalArgumentException("UWB_POSITION " + what + " must be an {x_cm, y_cm} object");
        JSONObject coord = (JSONObject) coordObj;
        Object x = coord.get("x_cm"), y = coord.get("y_cm");
        if (!(x instanceof Long) || !(y instanceof Long))
            throw new IllegalArgumentException("UWB_POSITION " + what + " needs integer x_cm and y_cm");
        if (Math.abs((Long) x) > 100000 || Math.abs((Long) y) > 100000)
            throw new IllegalArgumentException("UWB_POSITION " + what + " coordinates out of range");
    }

    /**
     * BLE RSSI settings, for RSSI taken from advertising packets that answer a fresh challenge:
     * min_rssi_dbm (PASS when an endpoint's median RSSI is at least this, -127..20 dBm), samples
     * (advertising reports per endpoint, 1..100) and timeout_ms (to collect them, 1..60000). All
     * must be JSON integers, plus the optional "timing" object (see validateRssiTiming). Mirrors
     * ble_adv_rssi_plan_config() and rssi_timing_plan_config() on the endpoints.
     */
    public static void validateBleRssiParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing BLE RSSI parameters");
        Object minRssi = parameters.get("min_rssi_dbm");
        Object samples = parameters.get("samples");
        Object timeout = parameters.get("timeout_ms");
        if (!(minRssi instanceof Long) || !(samples instanceof Long) || !(timeout instanceof Long))
            throw new IllegalArgumentException("BLE RSSI needs integer min_rssi_dbm, samples and timeout_ms");
        long m = (Long) minRssi, n = (Long) samples, t = (Long) timeout;
        if (m < -127 || m > 20 || n < 1 || n > 100 || t < 1 || t > 60000)
            throw new IllegalArgumentException("Invalid BLE RSSI min_rssi_dbm, samples or timeout_ms");
        validateRssiTiming(parameters.get("timing"), "BLE RSSI");
    }

    /**
     * Wi-Fi RSSI settings: min_rssi_dbm (-127..20 dBm), samples (RSSI reads per endpoint,
     * 1..1000) and interval_ms (between reads, 0..1000). All must be JSON integers, plus the
     * optional "timing" object (see validateRssiTiming). Mirrors rssi_plan_config() and
     * rssi_timing_plan_config() on the endpoints.
     */
    public static void validateWifiRssiParameters(JSONObject parameters) {
        validateRssiParameters(parameters, "Wi-Fi RSSI");
    }

    // Fresh per-execution credentials for the Wi-Fi measurement link. Generated
    // once when the requester's session key is created (cached with the key), so
    // the requester and the target read identical values.
    private static final SecureRandom WIFI_RANDOM = new SecureRandom();
    private static final char[] WIFI_SSID_ALPHABET =
            "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();
    // WPA2 passphrases are 8..63 printable ASCII; an unambiguous mixed-case set.
    private static final char[] WIFI_PW_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789".toCharArray();

    /** A fresh SSID (e.g. "iotauth-ab12cd34") for one authorized execution. */
    private static String generateWifiSsid() {
        StringBuilder sb = new StringBuilder("iotauth-");
        for (int i = 0; i < 8; i++) {
            sb.append(WIFI_SSID_ALPHABET[WIFI_RANDOM.nextInt(WIFI_SSID_ALPHABET.length)]);
        }
        return sb.toString();
    }

    /** A fresh 24-character WPA2 passphrase for one authorized execution. */
    private static String generateWifiPassword() {
        StringBuilder sb = new StringBuilder(24);
        for (int i = 0; i < 24; i++) {
            sb.append(WIFI_PW_ALPHABET[WIFI_RANDOM.nextInt(WIFI_PW_ALPHABET.length)]);
        }
        return sb.toString();
    }

    /** Replaces any "password" string value with "***" so the Wi-Fi measurement
     *  passphrase never reaches a log, even when the whole plan is logged. */
    public static String redactSecrets(String planJson) {
        if (planJson == null) return null;
        return planJson.replaceAll("(\"password\"\\s*:\\s*\")[^\"]*\"", "$1***\"");
    }

    private static void validateRssiParameters(JSONObject parameters, String name) {
        if (parameters == null) throw new IllegalArgumentException("Missing " + name + " parameters");
        Object minRssi = parameters.get("min_rssi_dbm");
        Object samples = parameters.get("samples");
        Object interval = parameters.get("interval_ms");
        if (!(minRssi instanceof Long) || !(samples instanceof Long) || !(interval instanceof Long))
            throw new IllegalArgumentException(name + " needs integer min_rssi_dbm, samples and interval_ms");
        long m = (Long) minRssi, n = (Long) samples, i = (Long) interval;
        if (m < -127 || m > 20 || n < 1 || n > 1000 || i < 0 || i > 1000)
            throw new IllegalArgumentException("Invalid " + name + " min_rssi_dbm, samples or interval_ms");
        validateRssiTiming(parameters.get("timing"), name);
    }

    /**
     * The optional "timing" object of WIFI_RSSI and BLE_RSSI: an authenticated response-time
     * check over the measurement link after the RSSI sampling. mode is "measure" or "enforce",
     * rounds 1..128, recv_timeout_us 1..60,000,000, and deadline_us 1..recv_timeout_us (required
     * for enforce, optional for measure). Without "timing" the method is RSSI only. Both
     * endpoints read these values from the plan, so they always run the same exchange.
     */
    private static void validateRssiTiming(Object timingObj, String name) {
        if (timingObj == null) return;
        if (!(timingObj instanceof JSONObject))
            throw new IllegalArgumentException(name + " timing must be an object");
        JSONObject timing = (JSONObject) timingObj;
        Object mode = timing.get("mode");
        if (!"measure".equals(mode) && !"enforce".equals(mode))
            throw new IllegalArgumentException(name + " timing mode must be measure or enforce");
        Object rounds = timing.get("rounds");
        Object timeout = timing.get("recv_timeout_us");
        Object deadline = timing.get("deadline_us");
        if (!(rounds instanceof Long) || !(timeout instanceof Long)
                || (deadline != null && !(deadline instanceof Long)))
            throw new IllegalArgumentException(
                    name + " timing needs integer rounds, recv_timeout_us and deadline_us");
        long r = (Long) rounds, t = (Long) timeout;
        if (r < 1 || r > 128 || t < 1 || t > 60_000_000L)
            throw new IllegalArgumentException("Invalid " + name + " timing rounds or recv_timeout_us");
        if (deadline == null) {
            if ("enforce".equals(mode))
                throw new IllegalArgumentException(name + " timing enforce needs deadline_us");
        } else if ((Long) deadline < 1 || (Long) deadline > t) {
            throw new IllegalArgumentException("Invalid " + name + " timing deadline_us");
        }
    }

    /** Largest freshness bound a policy may set; the endpoints apply the same limit. */
    public static final long MAX_FRESHNESS_MS = 600_000L;

    /**
     * The freshness bound (ms) the policy context sets for a required check, from its
     * PhysicalPresenceFreshnessMs map: the longest time allowed between the physical observation
     * that satisfied the check and the start of the protected action. Every required check needs
     * one, as a JSON integer in 1..MAX_FRESHNESS_MS; there is no default and no unlimited bound.
     */
    public static long freshnessBoundMs(JSONObject policyContext, String checkID) {
        Object mapObj = policyContext == null ? null : policyContext.get("PhysicalPresenceFreshnessMs");
        if (!(mapObj instanceof JSONObject))
            throw new IllegalArgumentException("Policy requires " + checkID
                    + " but has no PhysicalPresenceFreshnessMs map");
        Object bound = ((JSONObject) mapObj).get(checkID);
        if (!(bound instanceof Long))
            throw new IllegalArgumentException("Policy has no integer freshness bound for " + checkID);
        long ms = (Long) bound;
        if (ms < 1 || ms > MAX_FRESHNESS_MS)
            throw new IllegalArgumentException("Freshness bound for " + checkID + " out of range: " + ms);
        return ms;
    }

    /** Wire threshold is an integer in millionths; never silently round a policy down. */
    public static void validateIRParameters(JSONObject parameters) {
        if (parameters == null) throw new IllegalArgumentException("Missing IR parameters");
        try {
            int rounds = new java.math.BigDecimal(parameters.get("rounds").toString()).intValueExact();
            int delay = new java.math.BigDecimal(parameters.get("max_delay_us").toString()).intValueExact();
            int threshold = new java.math.BigDecimal(parameters.get("success_threshold").toString())
                    .movePointRight(6).intValueExact();
            if ((rounds != 32 && rounds != 64 && rounds != 128)
                    || delay <= 0 || delay > 1000000 || threshold <= 0 || threshold > 1000000)
                throw new IllegalArgumentException("Invalid IR rounds, delay, or success threshold");
            if (!(parameters.get("rounds") instanceof Number)
                    || !(parameters.get("max_delay_us") instanceof Number)
                    || !(parameters.get("success_threshold") instanceof Number))
                throw new IllegalArgumentException("IR parameters must be JSON numbers");
        } catch (NullPointerException | ArithmeticException e) {
            throw new IllegalArgumentException("IR needs rounds, max_delay_us and success_threshold (up to 6 decimals)", e);
        }
    }

    /**
     * Checks if a challenge method is feasible given the effective requester capabilities and target group capabilities.
     * 
     * @param requirements    Requirements JSON object for the method specifying needed requester/target sensors/actuators.
     * @param reqSensors      Effective requester sensors set.
     * @param reqActuators    Effective requester actuators set.
     * @param targetSensors   Target group sensors union set.
     * @param targetActuators Target group actuators union set.
     * @return true if all required sensors and actuators are available; false otherwise.
     */
    private static boolean isMethodFeasible(
            JSONObject requirements,
            Set<String> reqSensors,
            Set<String> reqActuators,
            Set<String> targetSensors,
            Set<String> targetActuators) {

        if (requirements == null) return true;

        // Verify requester requirements
        if (requirements.containsKey("requester")) {
            JSONObject reqObj = (JSONObject) requirements.get("requester");
            Set<String> neededSensors = parseResourceSet(reqObj, "sensors");
            if (!reqSensors.containsAll(neededSensors)) return false;

            Set<String> neededActuators = parseResourceSet(reqObj, "actuators");
            if (!reqActuators.containsAll(neededActuators)) return false;
        }

        // Verify target requirements
        if (requirements.containsKey("target")) {
            JSONObject tgtObj = (JSONObject) requirements.get("target");
            Set<String> neededSensors = parseResourceSet(tgtObj, "sensors");
            if (!targetSensors.containsAll(neededSensors)) return false;

            Set<String> neededActuators = parseResourceSet(tgtObj, "actuators");
            if (!targetActuators.containsAll(neededActuators)) return false;
        }

        return true;
    }

    /**
     * Helper method to lookup a physical challenge definition by check ID (exact match).
     */
    private static PhysicalChallengeTable findChallengeDefinition(List<PhysicalChallengeTable> defs, String checkID) {
        if (defs == null) return null;
        for (PhysicalChallengeTable def : defs) {
            if (checkID.equals(def.getCheckID())) {
                return def;
            }
        }
        return null;
    }

    /**
     * Helper method to parse registered resources from a RegisteredEntity database object.
     */
    private static Set<String> parseResourcesFromEntity(RegisteredEntity entity, String key) {
        if (entity == null || entity.getResources() == null) return new LinkedHashSet<>();
        try {
            JSONObject obj = (JSONObject) new JSONParser().parse(entity.getResources());
            return parseResourceSet(obj, key);
        } catch (ParseException e) {
            logger.error("Failed to parse entity resources for {}: {}", entity.getName(), e.getMessage());
            return new LinkedHashSet<>();
        }
    }

    /**
     * Helper method to parse a comma-separated string or JSONArray of resources into a LinkedHashSet.
     */
    private static Set<String> parseResourceSet(JSONObject resources, String key) {
        Set<String> result = new LinkedHashSet<>();
        if (resources == null || !resources.containsKey(key)) {
            return result;
        }
        Object val = resources.get(key);
        if (val instanceof JSONArray) {
            for (Object item : (JSONArray) val) {
                String s = item.toString().trim();
                if (!s.isEmpty()) result.add(s);
            }
        } else if (val instanceof String) {
            for (String s : ((String) val).split(",")) {
                String t = s.trim();
                if (!t.isEmpty()) result.add(t);
            }
        }
        return result;
    }
}
