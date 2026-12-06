# Profile photo read operation (account ABI v2)

Additive JSON operation; no new exported C symbols or ABI layout changes:

```json
{"op":"persona_photo","persona_id":"<canonical UUID>","sha256":"<expected SHA-256 from persona metadata>"}
```

Result:

```json
{"sha256":"<verified hash>","mime":"image/png","data_base64":"<verified PNG>"}
```

Uses GET /v1/auth/personas/{id}/photo on the authenticated client's trusted origin, existing device bearer and persona scope. It neither activates a persona nor changes the active persona. No desktop account bearer exposure or additional login. Redirect policy is inherited from the account client. ETag must equal the expected quoted digest; MIME must be image/png; body is bounded to 2,097,152 bytes, hash verified, and PNG IHDR must describe nonzero dimensions no larger than 512 x 512, eight-bit RGBA. Applications still decode the PNG with bounds and fence async results against current account/session/persona metadata.

Persona list/detail/active typed records preserve photo_revision (default zero for older servers) and nullable photo_sha256. Applications use these photo fields, not the persona instruction revision. Cache hits require current authenticated metadata and a matching verified digest. Conditional HTTP downloads are unnecessary when the verified local cache matches the freshly advertised hash; this operation does not send If-None-Match.

Missing photo/accessibility returns the existing NotFound status 12; malformed content/integrity returns Protocol 3; transport and authentication retain their existing codes. Do not treat 404 as an account connection failure. A 4 MiB result-copy limit accommodates the maximum PNG encoded as base64. The operation does not return Windows user photos and has no upload/mutation counterpart.

Unit and disposable HTTPS ABI tests cover optional metadata, geometry, successful binary transfer, hash mismatch, altered bytes and missing photos.
