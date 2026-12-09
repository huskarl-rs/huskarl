# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.13...huskarl-resource-server-v0.12.0) - 2026-12-09

### Added

- [**breaking**] Standardize on metric_labels across crypto, JWKS, grants, and wrappers ([#410](https://github.com/huskarl-rs/huskarl/pull/410))
- *(core)* [**breaking**] Add RFC 9964 AKP JWK support ([#401](https://github.com/huskarl-rs/huskarl/pull/401))

### Other

- [**breaking**] Rename DPoP to Dpop, move DPoP validator code to core, tighten thumbprint signature ([#404](https://github.com/huskarl-rs/huskarl/pull/404))
- Update dependencies ([#400](https://github.com/huskarl-rs/huskarl/pull/400))

## [0.11.13](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.12...huskarl-resource-server-v0.11.13) - 2026-11-17

### Other

- *(docs)* Build docs against normal #[cfg(doc)] instead of docsrs. ([#388](https://github.com/huskarl-rs/huskarl/pull/388))
- Add minimal direct bounds checks, improve current minimal bounds ([#382](https://github.com/huskarl-rs/huskarl/pull/382))
- release ([#376](https://github.com/huskarl-rs/huskarl/pull/376))

## [0.11.12](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.11...huskarl-resource-server-v0.11.12) - 2026-10-24

### Other

- Require explicit huskarl-core versions to create a release. ([#375](https://github.com/huskarl-rs/huskarl/pull/375))

## [0.11.11](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.10...huskarl-resource-server-v0.11.11) - 2026-10-23

### Added

- Adds clock/timer abstraction, plumbs it through the codebase ([#371](https://github.com/huskarl-rs/huskarl/pull/371))

## [0.11.10](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.9...huskarl-resource-server-v0.11.10) - 2026-10-18

### Added

- Tracing ([#359](https://github.com/huskarl-rs/huskarl/pull/359))
- *(resource-server)* Add prefix routing validator ([#355](https://github.com/huskarl-rs/huskarl/pull/355))

## [0.11.9](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.8...huskarl-resource-server-v0.11.9) - 2026-10-09

### Added

- Support "any if present" option for JWT validator and introspection. ([#349](https://github.com/huskarl-rs/huskarl/pull/349))

## [0.11.8](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.7...huskarl-resource-server-v0.11.8) - 2026-10-07

### Fixed

- *(resource-server)* Distinguish invalid tokens when attempting to route by issuer. ([#345](https://github.com/huskarl-rs/huskarl/pull/345))

## [0.11.7](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.6...huskarl-resource-server-v0.11.7) - 2026-10-07

### Added

- *(resource-server)* Add resource request mappers ([#343](https://github.com/huskarl-rs/huskarl/pull/343))

## [0.11.6](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.5...huskarl-resource-server-v0.11.6) - 2026-10-07

### Added

- *(resource-server)* Add TryMapClaims for multi issuer router. ([#341](https://github.com/huskarl-rs/huskarl/pull/341))

## [0.11.5](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.4...huskarl-resource-server-v0.11.5) - 2026-10-06

### Other

- Update docs, add conformance info, fix nightly clippy. ([#337](https://github.com/huskarl-rs/huskarl/pull/337))

## [0.11.4](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.3...huskarl-resource-server-v0.11.4) - 2026-10-01

### Fixed

- Switch URLs in resource metadata to string ([#331](https://github.com/huskarl-rs/huskarl/pull/331))

## [0.11.3](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.2...huskarl-resource-server-v0.11.3) - 2026-09-28

### Added

- add public URL mapping and protected-resource registration ([#330](https://github.com/huskarl-rs/huskarl/pull/330))

## [0.11.2](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.1...huskarl-resource-server-v0.11.2) - 2026-09-26

### Added

- *(resource-server)* Allow more concrete values to be accepted in validator config, fix naming ([#320](https://github.com/huskarl-rs/huskarl/pull/320))
- Return an error when a verifier factory is configured without a platform. ([#319](https://github.com/huskarl-rs/huskarl/pull/319))
- Add a jwks_source helper that configures the default JwksSource ([#317](https://github.com/huskarl-rs/huskarl/pull/317))

### Fixed

- *(resource-server)* Normalize htu on both sides when validating DPoP ([#316](https://github.com/huskarl-rs/huskarl/pull/316))

### Other

- Improve documentation wording ([#325](https://github.com/huskarl-rs/huskarl/pull/325))
- Make JWKS setup docs clearer ([#321](https://github.com/huskarl-rs/huskarl/pull/321))

## [0.11.1](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.11.0...huskarl-resource-server-v0.11.1) - 2026-09-18

### Other

- *(resource-server)* Stop scraping example in docs ([#314](https://github.com/huskarl-rs/huskarl/pull/314))

## [0.11.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.10.1...huskarl-resource-server-v0.11.0) - 2026-08-24

### Added

- *(resource-server)* Classify the outcome of a challenge ([#299](https://github.com/huskarl-rs/huskarl/pull/299))
- [**breaking**] Make builder_from_metadata/etc. return Result instead of Option ([#282](https://github.com/huskarl-rs/huskarl/pull/282))

### Fixed

- Improve the panic story of the crate. ([#275](https://github.com/huskarl-rs/huskarl/pull/275))

### Other

- [**breaking**] Update dependencies and update crate descriptions. ([#304](https://github.com/huskarl-rs/huskarl/pull/304))
- Improve some documentation ([#302](https://github.com/huskarl-rs/huskarl/pull/302))
- Improve docs discovery ([#300](https://github.com/huskarl-rs/huskarl/pull/300))
- explain classified errors and recovery ([#297](https://github.com/huskarl-rs/huskarl/pull/297))
- [**breaking**] remove error migration compatibility ([#296](https://github.com/huskarl-rs/huskarl/pull/296))
- *(resource-server)* [**breaking**] adopt classified errors ([#295](https://github.com/huskarl-rs/huskarl/pull/295))

## [0.10.1](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.10.0...huskarl-resource-server-v0.10.1) - 2026-07-20

### Added

- Get local Cargo dev-deps by path reference. ([#251](https://github.com/huskarl-rs/huskarl/pull/251))

## [0.10.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.9.1...huskarl-resource-server-v0.10.0) - 2026-07-19

### Added

- *(core)* [**breaking**] Move server-side DPoP nonce checking into core ([#245](https://github.com/huskarl-rs/huskarl/pull/245))
- *(crypto)* [**breaking**] Add back kid (optional string) for seal kid matching. ([#241](https://github.com/huskarl-rs/huskarl/pull/241))
- *(crypto-native)* Add XChaCha20-Poly1305 AEAD cipher ([#238](https://github.com/huskarl-rs/huskarl/pull/238))
- *(resource-server)* [**breaking**] Make validator metrics a decorator. ([#232](https://github.com/huskarl-rs/huskarl/pull/232))
- *(crypto)* [**breaking**] Separate selectors from signers for JWS signers ([#229](https://github.com/huskarl-rs/huskarl/pull/229))
- *(crypto)* [**breaking**] Implement selector for AES-GCM key, split off sealing traits. ([#225](https://github.com/huskarl-rs/huskarl/pull/225))

### Other

- *(jwt)* [**breaking**] Unify claim naming on serialized name, builders and struct fields. ([#230](https://github.com/huskarl-rs/huskarl/pull/230))

## [0.9.1](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.9.0...huskarl-resource-server-v0.9.1) - 2026-07-10

### Fixed

- *(resource-server)* A JTI check error is not an invalid token. ([#215](https://github.com/huskarl-rs/huskarl/pull/215))

## [0.9.0](https://github.com/huskarl-rs/huskarl/compare/huskarl-resource-server-v0.8.0...huskarl-resource-server-v0.9.0) - 2026-07-08

### Added

- *(core)* Let ClaimCheck fields accept plain strings ([#178](https://github.com/huskarl-rs/huskarl/pull/178))
- *(resource-server)* [**breaking**] Derive the RFC 9728 document from validator metadata ([#175](https://github.com/huskarl-rs/huskarl/pull/175))
- *(core)* Add RFC 9728 protected resource metadata URL derivation ([#172](https://github.com/huskarl-rs/huskarl/pull/172))
- *(resource-server)* Point WWW-Authenticate challenges at RFC 9728 resource metadata ([#167](https://github.com/huskarl-rs/huskarl/pull/167))
- *(resource-server)* Advertise mTLS-bound token support in validator metadata ([#166](https://github.com/huskarl-rs/huskarl/pull/166))
- *(resource-server)* Carry the required scope on InsufficientScope ([#164](https://github.com/huskarl-rs/huskarl/pull/164))
- *(resource-server)* Let validators carry the challenge realm ([#163](https://github.com/huskarl-rs/huskarl/pull/163))
- *(resource-server)* Helper to turn resource server validation failures into a response ([#162](https://github.com/huskarl-rs/huskarl/pull/162))
- *(resource-server)* Require that DPoP htu is an absolute URL ([#157](https://github.com/huskarl-rs/huskarl/pull/157))
- *(resource-server)* Refuse to validate DPoP keys that have a private component. ([#155](https://github.com/huskarl-rs/huskarl/pull/155))
- *(resource-server)* Add clock-skew leeway to all temporal checks ([#147](https://github.com/huskarl-rs/huskarl/pull/147))
- [**breaking**] Make key selection async and split refresh into miss/TTL paths ([#130](https://github.com/huskarl-rs/huskarl/pull/130))

### Fixed

- *(resource-server)* Escape the DPoP algs challenge value ([#203](https://github.com/huskarl-rs/huskarl/pull/203))
- *(resource-server)* Reject requests carrying more than one DPoP header ([#199](https://github.com/huskarl-rs/huskarl/pull/199))
- *(resource-server)* Preserve the rotated DPoP nonce when a later binding check fails ([#197](https://github.com/huskarl-rs/huskarl/pull/197))
- *(resource-server)* Make sure introspection can't panic from timestamp in server response ([#190](https://github.com/huskarl-rs/huskarl/pull/190))
- *(resource-server)* [**breaking**] Advertise DPoP challenge when DPoP is accepted but unrestricted ([#135](https://github.com/huskarl-rs/huskarl/pull/135))

### Other

- Update documentation ([#206](https://github.com/huskarl-rs/huskarl/pull/206))
- Update documentation ([#195](https://github.com/huskarl-rs/huskarl/pull/195))
- Update documentation ([#193](https://github.com/huskarl-rs/huskarl/pull/193))
- *(crypto)* [**breaking**] Make PrivateJwk a sum type and route symmetric keys through the JWK funnel ([#188](https://github.com/huskarl-rs/huskarl/pull/188))
- [**breaking**] Normalize DPoP capitalization across types. ([#182](https://github.com/huskarl-rs/huskarl/pull/182))
- [**breaking**] Make authentication_params a builder struct, rename authentication_context ([#181](https://github.com/huskarl-rs/huskarl/pull/181))
- Align the preludes on a call-side-traits principle ([#173](https://github.com/huskarl-rs/huskarl/pull/173))
- Add DPoP and client authentication how-to guides ([#165](https://github.com/huskarl-rs/huskarl/pull/165))
- Update README
- Document crypto strategies, JWT verification config, and revocation TTL ([#131](https://github.com/huskarl-rs/huskarl/pull/131))
- Reduce version numbers to init release-plz without publishing.
- Update docs ([#124](https://github.com/huskarl-rs/huskarl/pull/124))
- Strip control chars from www-authenticate parameters ([#122](https://github.com/huskarl-rs/huskarl/pull/122))
- Add MultiIssuerValidator, box futures in AccessTokenValidator to make them dyn compatible. ([#121](https://github.com/huskarl-rs/huskarl/pull/121))
- Add non_exhaustive to more enums ([#107](https://github.com/huskarl-rs/huskarl/pull/107))
- Read allowed ID token signing algorithms from AS metadata. ([#104](https://github.com/huskarl-rs/huskarl/pull/104))
- Build the RFC 7662 introspection request via oauth_form ([#100](https://github.com/huskarl-rs/huskarl/pull/100))
- Add ability to refresh token cache ahead of expiry. ([#94](https://github.com/huskarl-rs/huskarl/pull/94))
- Split up some large files ([#93](https://github.com/huskarl-rs/huskarl/pull/93))
- Docs update ([#92](https://github.com/huskarl-rs/huskarl/pull/92))
- Simplify some code

 - Breaking: Make AccessTokenValidator dyn-compatible (with boxed futures).
 - Add MultiIssuerValidator which can route validator by iss value.
 - Add `non_exhaustive` to various error types.
 - Breaking: Add Debug bound to ToRfc6750Error.
 - Strip control chars from www-authenticate parameters.
 
## [0.8.0] - 2026-06-15

 - Breaking: ported to the dyn-first huskarl-core.
 - Check for audience with claims received from introspection.

## [0.7.0] - 2026-05-26

### Changes

- Breaking: Split out DPoP proof into a separate struct with its own errors
- Switch timestamp-based nonce to base64url encoding
- Bump huskarl-core to 0.6

## [0.6.1] - 2026-05-07

- Add Serialize impl for Rfc9068AccessTokenClaims

## [0.6.0] - 2026-05-06

### Changes

- Bump huskarl-core to 0.5

## [0.5.0] - 2026-04-28

### Improvements

- If custom claims from a JWT token fail to be parsed, there is a distinct error.
- Flatten configuration of custom resource server config to be more friendly.
- RFC 9728 resource identifer is no longer tied to the audience.

## Changes

- Bump huskarl-core to 0.4
- Breaking: some changes to the custom validator API.

## [0.4.0] - 2026-04-28

### Improvements

- Extra claims are no longer wrapped in an option.

### Changes

- Bump huskarl-core to 0.3
- Bump huskarl-crypto-native to 0.4
- Bump huskarl-crypto-webcrypto to 0.3 

## [0.3.0] - 2026-04-27

### Changes

- Make the DPoP nonce checker an optional field in validators (defaults to no check).

## [0.2.0] - 2026-04-06

### Additions

- Add JTI and DPoP nonce support.

### Changes

- Breaking: Update to huskarl-core 0.2.
- Improve the information used to generate www-authenticate headers

## [0.1.0] - 2026-03-24

- Initial implementation.
