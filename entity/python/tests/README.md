# Python Tests

This directory contains a focused set of tests for behavior that is not fully asserted by the Python client-server integration tests.

Run the tests from `entity/python`:

```bash
python -m unittest discover -s tests -v
```

## `test_auth_service.py`

- `test_public_key_request_mode_sends_public_key_encrypted_message` verifies that an entity without a distribution key sends the public-key-protected session-key request type.
- `test_session_keys_follow_auth_crypto_spec` verifies that each session key takes its cipher and MAC from Auth's cryptoSpec, including `"mac":"NONE"` for no HMAC.
- `test_unsupported_auth_crypto_spec_is_rejected` verifies that an unknown cipher or MAC in Auth's cryptoSpec rejects the keys.
- `test_session_key_response_adds_keys_to_cache` verifies that session keys returned by Auth are stored in the context cache.
- `test_response_with_distribution_key_updates_context` verifies that a distribution key returned by Auth is saved for future requests.
- `test_missing_or_expired_permanent_distribution_key_raises_credential_error` verifies that permanent-key mode rejects missing or expired distribution keys with `CredentialError`.

## `test_config.py`

- `test_loads_c_style_config` verifies that the Python API continues to parse the supported C-style properties configuration format.
- `test_loads_permanent_distribution_key_from_properties_config` verifies that permanent distribution-key paths and validity are parsed from a properties configuration.

## `test_context.py`

- `test_permanent_distribution_key_mode_loads_key` verifies that permanent distribution-key files are loaded without requiring RSA credentials and that their secrets are not exposed by the context representation.

## `test_crypto.py`

- `test_hmac_detects_tampering` verifies that authenticated symmetric decryption rejects a modified ciphertext.
- `test_gcm_envelope_matches_c_api` verifies that an AES-128-GCM envelope has the C API's layout (a 12-byte IV field, the ciphertext, a 12-byte tag) and that a modified tag is rejected.
- `test_signature_verification_detects_tampering` verifies that RSA signature validation rejects modified data.
- `test_encrypt_and_sign_envelope_round_trip` verifies that an Auth request envelope can be encrypted, signed, verified, and decrypted correctly.

## `test_handshake.py`

- `test_tampered_handshake_2_raises_integrity_error` verifies that the client rejects a modified second handshake message.

## `test_keys.py`

- `test_adds_and_retrieves_key_by_id` verifies basic session-key cache insertion and lookup.
- `test_session_key_repr_redacts_key_material` verifies that `SessionKey` representations do not reveal cipher or MAC keys.
- `test_distribution_key_repr_redacts_key_material` verifies that `DistributionKey` representations do not reveal cipher or MAC keys.

## `test_secure_channel.py`

- `test_recv_translates_timeout_and_restores_socket_state` verifies that receive timeouts become `AuthConnectionError` and that the previous socket timeout is restored.
- `test_recv_rejects_tampered_payload` verifies that a secure channel rejects modified encrypted messages.
