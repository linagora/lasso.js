# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2027-01-01

### Added

- `server.signatureMethod`, and `signatureMethod` option of the Express
  middleware: algorithm used to sign messages and assertions
- `logout.nameId`, `logout.nameIdFormat` and `logout.sessionIndexes`: session
  ended by a received logout request

### Changed

- Messages and assertions are signed using RSA-SHA256 instead of RSA-SHA1. For a
  provider which only supports RSA-SHA1, set `signatureMethod` to
  `SignatureMethod.RSA_SHA1`. A server restored by `Server.fromDump()` keeps the
  algorithm of its dump: dumps made by previous versions still use RSA-SHA1

## [0.4.1] - 2027-01-01

### Fixed

- `shutdown()` made the crypto module of Node.js unusable when both use the same
  OpenSSL library, as in Debian, and calling `init()` again crashed the process.
  `shutdown()` no longer stops Lasso, which ends with the process

## [0.4.0] - 2027-01-01

### Security

All previous versions are affected:

- **Denial of service**: an invalid SAML message, like any other Lasso error,
  terminated the Node.js process. Errors are now thrown as JavaScript exceptions
- **Denial of service**: some XML elements made Lasso abort the process, without
  any signature. They are now refused
- **SSO**: assertions which are expired or intended for another provider
  (audience, recipient) are refused, as well as responses with several assertions
- **Express**: a response must match the request sent by the same session, and
  can't be replayed
- **Express**: `returnTo=/\evil.com` redirected to another site after login
- **Express**: a logout request must match the user of the session

### Changed

- `HttpMethod` and `SignatureMethod` have the same values as in Lasso.
  `HttpMethod.REDIRECT` selected HTTP-POST and `HttpMethod.SOAP` selected
  HTTP-Redirect
- Assertions expire after 5 minutes by default
- A Service Provider requires an audience in assertions. Their recipient must be
  one of the `AssertionConsumerService` URLs of its metadata
- **Express**: a session middleware is required, with a server-side store
- **Express**: `/logout` closes the local session before the redirection to the
  IdP. The `getSessionIndex` option is no longer used

### Fixed

- **SSO**: a Service Provider can register its Identity Provider:
  `addProvider()` and `addProviderFromBuffer()` take the role of the provider
  from its metadata
- **SSO**: `buildResponseMsg()` and `processResponseMsg()` build and read
  HTTP-POST responses instead of Artifact ones
- **SSO**: `setNameId()` and `setAttributes()` are no longer ignored
- **Session**: reading the session after a logout no longer fails
- **Express**: login with session regeneration, logout, HTTP-Redirect SLO,
  HTTP-POST binding, and the `forceAuthn`, `isPassive`, `nameIdFormat` and
  `authnContext` options
- **Example**: the IdP answers to the request it received

### Added

- `login.attributes`, `login.sessionIndex`, `logout.relayState`
- `login.dump()` and `new Login(server, dump)` to continue a login in another
  HTTP request
- `login.setAuthnRequestOptions()`
- Lifetime parameter of `login.buildAssertion()`
- End-to-end tests of SSO, SLO and of the Express middleware

## [0.3.0] - 2027-01-01

### Changed

- **Node.js**: require Node.js 22 or later (`engines.node` raised from
  `>=18.0.0` to `>=22.0.0`); tests now run on Node.js 22, 24 and 26 with vitest
- **Prebuilds**: `linux-x64` is now built in the same Debian 12 (bookworm)
  container as `linux-arm64`, so both Linux binaries target Lasso 2.8.1
  (previously Lasso 2.8.2 for x64)
- **Prebuilds**: each binary is checked to load before publishing and ships a
  `build-info.json` with the Lasso, libxml2, xmlsec1 and glib versions it was
  built against
- **Docs**: document the prebuilt binaries and the runtime-only dependencies

## [0.2.3] - 2026-06-20

- Update dependencies

## [0.2.2] - 2026-03-01

### Fixed

- **V8 Shutdown Stability**: Complete fix for crashes during Node.js shutdown

## [0.2.1] - 2026-03-01

### Fixed

- Don't call `server_ref_.Reset()` during V8 shutdown (prevents crash on exit)

### Changed

- Bump node-gyp from 10.0.0 to 12.1.0
- Update dependencies

## [0.2.0] - 2026-01-02

### Security

- **CSRF Protection**: Added nonce-based state validation with round-trip via RelayState
- **XSS Prevention**: HTML escaping in all POST binding forms (`escapeHtml()`)
- **Open Redirect Prevention**: URL validation blocks absolute URLs by default (`isValidRedirectUrl()`)
- **XXE Protection**: Disabled external entity loading in libxml2 (`xmlSubstituteEntitiesDefault(0)`)
- **Session Fixation**: Session regeneration after successful authentication
- **Path Traversal Prevention**: Improved validation using `path.relative()` and `isAbsolute()`
- **Memory Safety**: Use `explicit_bzero()` for secure erasure of private keys (POSIX/Windows)
- **Input Validation**: Metadata size limit (10 MB) to prevent DoS
- **Error Handling**: Throw errors on session/identity restoration failure instead of silent fallback

### Added

- Configuration options: `allowedRedirectHosts`, `stateMaxAge`, `regenerateSession`

### Fixed

- POST binding forms now use `msgUrl` instead of `responseUrl` for logout/SLO
- Proper `acceptSso()` call after processing SAML response

### Changed

- Prebuilds: Removed darwin-x64 (macos-13 unavailable in GitHub Actions)

## [0.1.1] - 2026-01-02

### Fixed

- CI/CD workflow for npm publishing
- ARM64 Dockerfile multi-stage build
- Prebuild generation for linux-arm64 via QEMU

## [0.1.0] - 2025-12-04

### Added

- Initial release
- Node.js N-API binding for Lasso SAML library
- Express middleware for SAML Service Provider (`createSamlSp`)
- Support for SAML 2.0 SSO and SLO
- Classes: `Server`, `Login`, `Logout`, `Identity`, `Session`
- Prebuilds for linux-x64, linux-arm64, darwin-arm64
