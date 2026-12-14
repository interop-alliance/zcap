# @interop/zcap ChangeLog

## 12.3.2 - 2026-12-14

### Changed

- Update to latest data-integrity-core and related deps.

## 12.3.1 - 2026-11-23

### Fixed

- `CapabilityExpiredError` for a capability in the delegation chain is now
  raised only after every delegation proof in the chain has verified. Before, a
  chain with an expired capability failed with the expiry error while the proofs
  of the later capabilities were still unverified.
- A chain that has an expired capability and also breaks another delegation rule
  now fails with that rule's error.
- An invocation of an expired capability by someone other than its controller
  now fails with the controller error. The expiry is reported after the
  controller check and base proof validation.
- Verifying a delegation now fails with `CapabilityExpiredError` when the
  delegated capability itself has expired.

## 12.3.0 - 2026-11-22

### Changed

- When a `dereferenceTarget` hook maps a DID URL capability target, the
  dereferenced target is compared with the proof target as a target of its own
  form would be. An https result now allows a path beneath it or an added query
  under `allowTargetAttenuation`, so a DID URL grant works on query-bearing
  requests.
- A `dereferenceTarget` result for a `did:` capability target must have no query
  or fragment, since the hook consumes the DID URL's selectors. A result with
  one is refused. This reverses the 12.2.0 behavior, where the DID URL path and
  selector rule was applied to the hook result. A hook that keeps the query no
  longer verifies.
- The dot segment check on a narrowed target now treats `\`, `%2f` and `%5c` as
  segment boundaries, so a target such as `photos/..%2fprivate` is refused.

### Removed

- `isValidDereferencedDidUrlTarget` (internal, never exported from the index).

## 12.2.0 - 2026-11-22

### Changed

- With `allowTargetAttenuation`, a DID URL target is attenuated by path and
  selectors separately. The child path extends the parent's at a `/` boundary,
  and the selectors after the first `?` or `#` must match exactly. Only the link
  directly beneath the root may introduce selectors. `isValidTarget` takes an
  optional `baseIsRoot` flag.
- DID URL chains and invocations that add or extend a query are now refused.
  This includes invoking a root zcap with an added query. The same rule applies
  to the target returned by a `dereferenceTarget` hook when the capability
  target is a DID URL.
- A narrowed target with a `.` or `..` path segment (or its `%2e` form) is
  refused, for DID URL and other targets.
- Delegating a zcap whose target is not at or beneath its parent's now throws
  when the parent is passed as an object.

### Fixed

- `isValidTarget` returns `false` for a non-string target.

## 12.1.0 - 2026-11-22

### Added

- Add optional async `dereferenceTarget` hook to `CapabilityInvocation`. It maps
  the invoked capability's `invocationTarget` before the proof target
  comparison. A chain in DID URL space can then be invoked at an https URL.
- The mapped target is passed to `inspectCapabilityChain` and the caveat
  handlers as `dereferencedTarget`. It is also set on the purpose result.

### Fixed

- A verify-mode constructor call without `expectedRootCapability` throws a
  `TypeError`, whichever verify option signals the mode. Previously some
  combinations constructed a purpose that could never verify.

## 12.0.0 - 2026-11-17

### Changed

- **BREAKING**: Verification fails when any capability in the chain carries a
  `caveat` that the verifier does not support. Previously the property was
  ignored and the capability verified as if unrestricted. The check covers the
  root and every delegated link, under both `CapabilityInvocation` and
  `CapabilityDelegation`. The error `name` is `UnsupportedCaveatError`.
- **BREAKING**: `checkCapability` rejects a capability (root or delegated) with
  a malformed `caveat`. A `caveat` value is one object or an array of objects,
  each with a non-empty string `type`.
- **BREAKING**: `checkCapability` and verification refuse a capability with a
  property name that contains `:` or starts with `@`, at any depth outside
  `proof`. They also refuse a delegated capability with a non-string `@context`
  entry. This stops the holder of a capability signed over its RDF form from
  moving `allowedAction` or `caveat` to an equivalent property name.
- **BREAKING**: Verification refuses a delegated capability that lists a
  `@context` URL other than the zcap context, the context of a `suite` passed to
  the purpose, or a URL in the new `allowedContexts` option.

### Added

- `supportedCaveats` verify option, a `Map` of caveat type to async handler
  `({caveat, capability, capabilityChain, proof, proofPurpose, capabilityAction, invocationTarget, date}) => ({valid, error?})`.
  Registering a handler marks its caveat type as supported. Handlers run after
  the chain is verified and `inspectCapabilityChain` has accepted it, once per
  caveat of their type. A chain with an unsupported caveat is refused before any
  delegation proof is verified. A `valid: false` answer fails the chain with the
  handler's `error`, or a `CaveatNotSatisfiedError` if none is given.
- `allowedContexts` verify option, the extra JSON-LD context URLs a delegated
  capability may list. `checkCapability` takes the same option.
- `maxCaveats` verify option, the maximum number of caveats across the whole
  chain. Defaults to `constants.MAX_CAVEATS` (100).
- `caveats` on the proof purpose result and on the `inspectCapabilityChain`
  details. It lists each caveat found with the capability that carries it, so a
  caller can enforce caveats a handler accepted but could not decide.
- Export `UnsupportedCaveatError` and `CaveatNotSatisfiedError`.

## 11.4.0 - 2026-10-24

### Added

- Export `isValidTarget` from the root entry. It reproduces only the
  invocation-target prefix matching, under the caller's own
  `allowTargetAttenuation` setting. A verifier's decision also depends on its
  own setting and on the parent target in the chain.

## 11.3.5 - 2026-10-12

### Changed

- Update to latest did-method-key dev dep.

## 11.3.4 - 2026-10-12

### Changed

- Update to latest di core and jsigs.

## 11.3.3 - 2026-10-06

### Changed

- Update to latest `@interop/jsonld-signatures@11.8.7`.

## 11.3.2 - 2026-09-25

### Fixed

- Compare `allowedAction` sets, not JSON types, when checking that a delegated
  capability is no less restrictive than its parent. A child `['write']` under a
  parent `'write'` is now accepted.
- Enforce the root capability's `allowedAction` against the first delegated link
  during chain verification. Previously only delegation-time validation checked
  it, so a verifier accepted a delegated zcap that widened the root's actions.

## 11.3.1 - 2026-09-16

### Fixed

- `checkCapability` now rejects a delegated capability whose delegation proof
  has a missing or empty `capabilityChain`. The first chain entry is the root
  capability ID that anchors the chain, so an empty chain anchors to nothing.

## 11.3.0 - 2026-09-14

### Added

- Export `checkCapability`, so a caller can validate a capability's data model
  (root or delegated) before storing it.

## 11.2.0 - 2026-09-09

### Added

- `CapabilityExpiredError`, thrown by the three expiry checks ("The invoked
  capability has expired.", "A capability in the delegation chain has expired.",
  and "Cannot delegate an expired capability."). It carries
  `name: 'CapabilityExpiredError'` so a caller can report expiry as its own
  cause without matching message text. Messages are unchanged.

## 11.1.0 - 2026-08-18

### Fixed

- `isValidTarget` now treats a base invocation target that already ends in its
  own separator as its own attenuation prefix: a base ending in `/` accepts its
  descendants (previously the appended `/` degenerated the prefix to `//` and
  matched nothing), and a query base ending in `?` or `&` accepts appended query
  variables. Boundary behavior is unchanged: a trailing-slash base still refuses
  its slashless parent URL, and `/space/abc` still never matches
  `/space/abc-evil`. This makes a subtree target (a URL with a trailing slash,
  covering everything below it while structurally excluding the parent URL
  itself) expressible. The change fails closed across mixed versions: a verifier
  without this fix refuses a trailing-slash target's descendants, so an unaware
  deployment denies rather than over-grants.

### Changed

- Update to `@interop/data-integrity-core@8.3.0` and related.

## 11.0.4 - 2026-06-28

### Changed

- Update to `@interop/data-integrity-core@8.1.0`, jsigs, http-client and
  related.

## 11.0.3 - 2026-06-13

### Changed

- Update to `@interop/data-integrity-core@8.0.0` and related.

## 11.0.2 - 2026-06-09

### Changed

- Update to `@interop/data-integrity-core@7.0.0` and related.

## 11.0.1 - 2026-06-02

### Fixed

- Fix `CapabilityDelegation.update()` throwing `Cannot use 'in' operator` when
  `parentCapability` is passed as a root zcap **ID string** (the documented form
  for delegating a root capability). A string parent is now treated as a root
  zcap (no `allowedAction`, `expires`, or delegation proof) instead of being
  cast to an object and probed with `in`.

## 11.0.0 - 2026-06-02

### Changed

- Convert the source from JavaScript (with JSDoc) to **TypeScript**
  (`src/*.ts`). The public runtime API is unchanged; full type declarations are
  emitted to `dist/` alongside the compiled JS, reusing the shared zcap
  interfaces from `@interop/data-integrity-core`.
- Replace the test/build tooling with the Interop isomorphic-lib stack: ESLint
  flat config + Prettier, Vitest (Node), and Playwright (browser), replacing the
  previous ESLint (eslintrc) + Mocha/Chai + Karma setup.
- Migrate the test suite to `test/` (`test/node/*.test.ts`,
  `test/browser/*.spec.ts`). The test document loader is now built on
  `@interop/security-document-loader`'s `securityLoader()`, and test suites/keys
  use the `@interop/ed25519-signature` and `@interop/ed25519-verification-key`
  forks. The former `did:v1` test actor is now a `did:key`.

## 10.1.0 - 2026-06-01

### Changed

- **BREAKING**: Migrate zcap type imports from `@digitalcredentials/ssi@5.5.0`
  to `@interop/data-integrity-core@6.1.0` (the renamed/refactored successor).
  The `ZCap` types (`IRootZcap`, `IDelegatedZcap`, `ICapabilityDelegationProof`,
  `IZcap`) now live at `@interop/data-integrity-core/zcap`; consumers must use
  `@interop/data-integrity-core` instead of `ssi`.

## 10.0.0-10.0.2 - 2026-05-31

### Changed

- **BREAKING**: Extract `ZCap` related types to `@digitalcredentials/ssi@5.5.0`.
  Do not re-export types from `@interop/zcap` -- consumers must use `ssi`
  instead.

## 9.0.3 - 2026-05-31

### Changed

- **BREAKING**: Forked from `@digitalbazaar/zcap@9.0.1` to `@interop/zcap`.
- Updated to use `@interop/jsonld-signatures` dep.

## 9.0.1 - 2024-03-29

### Fixed

- Ensure that when invoking a capability with a chain depth of 2, i.e., it is
  delegated directly from the root capability, that `expires` is properly
  checked against the current date or other `date` param.

## 9.0.0 - 2022-10-25

### Changed

- **BREAKING**: Use `jsonld-signatures@11` to get better safe mode protections
  when canonizing.

## 8.0.0 - 2022-06-06

### Changed

- **BREAKING**: Convert to module (ESM).
- **BREAKING**: Require Node.js >=14.
- Update dependencies.
- Lint module.

## 7.2.2 - 2022-02-23

### Fixed

- Ensure a zcap is not delegated after its parent (during delegation proof
  generation).

## 7.2.1 - 2022-02-22

### Fixed

- Ensure `maxClockSkew` is considered when checking `maxDelegationTtl` against
  current time.
- Use `karma@6.3.16` to address reported vulnerability with dev dependency
  `karma`.

## 7.2.0 - 2022-01-20

### Added

- Include `capability` and `verificationMethod` as details when a zcap
  invocation/delegation fails verification because the capability controller
  does not match the verification method (or its controller). If this
  information causes undesirable correlation, i.e., the controller of a root
  zcap is private in some way, do not include it when transmitting errors to a
  client. This information can be omitted by deleting `details` from the error
  or constructing a new error that omits `details`.

## 7.1.0 - 2022-01-14

### Added

- Include `dereferencedChain` in purpose result when verifying a capability
  invocation or delegation proof.

## 7.0.1 - 2022-01-11

### Changed

- Update dependencies.

## 7.0.0 - 2022-01-11

### Changed

- **BREAKING**: Rename package to `@digitalbazaar/zcap`.

## 6.0.0 - 2022-01-11

### Added

- Add `createRootCapability` helper function to construct root zcaps from a root
  invocation target and a root controller.
- Add local validation during delegation to prevent accidental delegation of
  zcaps that violate delegation rules that a verifier would always reject.
- Add `maxClockSkew` param that defaults to `300` seconds. This parameter
  defines the maximum clock skew that will be accepted when comparing capability
  expiration date-times against the current date (or other specified date) and
  when comparing a capability invocation proof against the capability's
  delegation proof.

### Changed

- **BREAKING**: Root zcaps MUST specify an `invocationTarget`. This eliminates
  optionality, simplifying implementations.
- **BREAKING**: Root zcaps MUST be passed by reference to their ID when invoking
  and they will be expressed by reference (just their ID) in a capability
  invocation proof. Delegated zcaps MUST be fully embedded (pass full object)
  when invoking and they will be fully embedded in a capability invocation
  proof.
- **BREAKING**: When creating a capability delegation proof, a new parameter
  `parentCapability` MUST be passed so that the chain can be auto-computed.
  Passing `capabilityChain` is no longer permitted.
- **BREAKING**: Require `capabilityAction` when creating capability invocation
  proofs and `expectedAction` when verifying proofs; removing previous
  optionality simplifies implementations.
- **BREAKING**: Changed default to check for chain date monotonicity and removed
  the option to do otherwise. This was an expected change for the next major
  breaking release.
- **BREAKING**: `expires` is not permitted on root capabilities and is required
  on delegated capabilities. Removing optionality here simplifies
  implementations and improves security by reducing surface and providing an
  "out" for zcaps that can not be easily revoked by causing them to always
  expire eventually.
- **BREAKING**: Combine `currentDate` and `date` parameters that were serving
  the same purpose. These params are only used for verification and the `date`
  parameter is used by the base class provided by jsonld-signatures, so the
  `currentDate` parameter has been removed; use `date` instead, it is only used
  for verification of proofs, not creation of proofs.
- **BREAKING**: `invocationTarget` MUST be specified in capability invocation
  proofs, it will not default to the `invocationTarget` specified in the
  capability. Removing this optionality removes complexity in implementations.
- **BREAKING**: `capabilityChain` and `capabilityChainMeta` that are passed to
  `inspectCapabilityChain` include entries for the root capability. The
  `verifyResult` is `null` for the root zcap.
- **BREAKING**: `allowTargetAttenuation=true` allows both path- or query-based
  invocation target attenuation. Turning this on means a verifier will allow
  accept delegations (and invocations) where a suffix has been added to the
  parent zcap's invocation target (invoked zcap's invocation target). The suffix
  must starts with `/` or `?` if the invocation target prefix has no `?` and `&`
  otherwise.

### Removed

- **BREAKING**: Removed support for using `invoker` and `delegator` properties.
  Only `controller` is now permitted and it is `required`, i.e., a ZCAP MUST
  have a `controller` property, the value of the ZCAP's `id` property is not
  considered a default controller value for the ZCAP. This change simplifies
  ZCAP implementations and better reflects the fact that a delegation cannot
  actually be restricted -- a system can only force users to use data model and
  protocol-external mechanisms to delegate. This change keeps all delegation
  within the data model/protocol for improved auditability.
- **BREAKING**: Removed support for vocab-modeled custom caveats. Custom caveats
  should instead be modeled a combination of capability actions and path- or
  query-based attenuation of invocation targets. This approach provides the
  flexibility required to model custom caveats without the overhead of building
  and maintaining custom contexts and vocabularies. The common case is that
  custom caveats are specific to particular APIs rather than shared commonly
  across many different standardized APIs -- so it is unnecessarily burdensome
  to require the creation ofLinked Data vocabularies and contexts to represent
  them when using localized API-specific capability actions and invocation
  target paths will suffice. Common caveats such as expiration dates are
  provided as a part of the core model -- and should any other common caveats
  become evident, they can be added to the core model over time.
- **BREAKING**: Removed support for allowing the last delegated zcap in a
  capability chain to be expressed by reference. Instead, if the last zcap in
  the chain is delegated, it MUST be fully embedded. All other zcaps MUST be
  expressed via reference to their ID. Therefore, a capability chain MUST always
  consist of: the root zcap ID, any non-last delegated zcap IDs, and, for chains
  longer than 1 (excluding the final zcap or 2 if inclusive), the fully embedded
  last delegated zcap. This simplifies implementations, removes any concerns
  around mutability in dereferenced zcaps, and guarantees that all zcaps in a
  chain are available in an invocation. It does require that the invoker send
  the entire chain, however, this considered the best trade off.
- **BREAKING**: Removed ability to expire a root capability. There is no use
  case for this, so the complexity has been removed.
- **BREAKING**: Removed support for zcaps expressed using contexts other than
  the zcap-ld v1 context. The zcap spec will be updated to describe zcaps as
  JSON in a way that JSON-LD compatible, eliminating the need for supporting and
  JSON-LD context transformations beyond those used to create and verify proofs.
  This approach will not prohibit the future use of CBOR-LD to represent zcaps
  over the wire to greatly reduce size.

## 5.2.0 - 2021-12-20

### Added

- Add optional `maxDelegationTtl` to enable checking that all zcaps in a
  delegation chain have a time-to-live that is not greater than a certain value.
  This check will have a default value shorter than `Infinity` in a future
  breaking version.
- Add optional `requireChainDateMonotonicity` to enable checking that all zcaps
  in a delegation chain have delegation proofs that were created using dates
  that monotonically increase (i.e., no delegated zcap was delegated any later
  than its parent). This check will be required in a future breaking version.

## 5.1.3 - 2021-11-15

### Fixed

- Ensure `invocationTarget` from an invocation proof is checked against the
  capability used and the `expectedTarget`. The `invocationTarget` from the
  proof must both be in the `expectedTarget` list (or a direct match if a string
  value is used for `expectedTarget` vs. an array) and it must also match the
  `invocationTarget` in the capability used (if `allowTargetAttenuation=true`
  then the capability's `invocationTarget` may be a path prefix for the
  `invocationTarget` from the proof).

## 5.1.2 - 2021-07-21

### Fixed

- Enable zcap context to appear anywhere in a context array when checking proof
  context because it is a protected context.

## 5.1.1 - 2021-07-21

### Fixed

- Ensure `proof` uses an expected context during proof validation.

## 5.1.0 - 2021-07-11

### Changed

- Updated jsonld-signatures to 9.3.x. This brings in an optimization for
  controller documents that are JSON-LD DID documents.

## 5.0.0 - 2021-07-02

### Added

- Expose `ZCAP_CONTEXT` in `constants` as a convenience.
- Add `documentLoader` to expose a convenience document loader that will load
  `ZCAP_CONTEXT`.
- Add `extendDocumentLoader` for adding a custom document loader that extend
  `documentLoader` to load other documents.

### Changed

- **BREAKING**: LD capability invocation proofs now require `invocationTarget`
  to be set in order for `match()` to find proofs based on `expectedTarget`.
  This helps ensure that the proof creator's intended `invocationTarget` is
  declared (important for systems that support RESTful attenuation) and it
  enables more efficient proof verification when documents include multiple
  capability invocation proofs that may have different invocation targets.

### Fixed

- Ensure `expectedAction` is checked when looking for a matching proof, not
  `capabilityAction`.

## 4.0.0 - 2021-04-26

### Fixed

- **BREAKING**: Use
  [`zcap-context@1.1.0`](https://github.com/digitalbazaar/zcap-context/blob/main/CHANGELOG.md)
  and refactor `fetchInSecurityContext` API.
- Use
  [`@digitalbazaar/security-context@1.0.0`](https://github.com/digitalbazaar/security-context/blob/main/CHANGELOG.md).

## 3.1.1 - 2021-04-15

### Fixed

- Use `jsonld-signatures@9`.
- Update test dependencies and fix tests.

## 3.1.0 - 2021-04-08

### Added

- Skip `jsonld.compact` step when a JSON-LD document has specific contexts. This
  is a temporary measure until a zcap context is created.

## 3.0.0 - 2021-03-19

### Changed

- **BREAKING**: Changed package name from `ocapld` to `@digitalbazaar/zcapld`.
- **BREAKING**: Only support Node.js >=12.
- Update dependencies.
- Use new `@digitalbazaar/ed25519-signature-2018` and
  `@digitalbazaar/ed25519-verification-key-2018` dependencies for testing.

### Removed

- **BREAKING**: Remove `bitcore-message` dependency. It's for a specialized use
  case.
- **BREAKING**: Remove browser bundles.

## 2.0.0 - 2020-04-02

### Changed

- **BREAKING**: An `invocationTarget` must be specified in all delegations.
- Improve test coverage.

### Fixed

- Properly validate `allowedAction` in capabilities.

### Added

- Add verification of `expires` as a core feature.
- Add the ability to specificy a `maxChainLength` when verifying capability
  delegations.
- Add an optional `allowTargetAttenuation` flag which allows the
  `invocationTarget` of a delegation chain to be increasingly restrictive based
  on a hierarchical RESTful URL structure.

## 1.8.0 - 2020-02-14

### Changed

- Use jsonld-signatures@5.

## 1.7.0 - 2020-02-07

### Added

- Implement validation for embedded capabilities in `capabilityChain`.

## 1.6.1 - 2020-01-30

### Fixed

- Adjust the parameters to `inspectCapabilityChain` to support more general use
  cases. See in-line documentation for parameter details.

## 1.6.0 - 2020-01-29

### Added

- Add an optional `inspectCapabilityChain` parameter to `CapabilityDelegation`
  and `CapabilityInvocation`. `inspectCapabilityChain` must be an async function
  used to check the capability chain. It can, for instance, be used to find
  revocations related to any of the capabilities in the chain.

## 1.5.1 - 2020-01-29

### Fixed

- Address issues in `verifyCapabilityChain` helper that resulted in some proofs
  not being properly verified.

## 1.5.0 - 2020-01-09

### Added

- Support multiple values for `expectedTarget` and `expectedRootCapability` for
  use cases such as where capabilities are given for reading/writing any item in
  a collection instead of only individual items.

## 1.4.0 - 2019-10-08

### Changed

- Use jsonld-signatures@4.4.0 Use with support for Node 12 native Ed25519
  crypto.

## 1.3.1 - 2019-08-11

### Fixed

- Handle case where a capability lists list multiple
  controllers/invokers/delegators.

## 1.3.0 - 2019-07-17

### Added

- Add `expectedRootCapability` to allow a root capability to specify an
  `invocationTarget` different from its `id`. This allows zcaps to be used to
  manage authority for resources that cannot express their own zcap authority
  information such as binary files or resources that use JSON or JSON-LD but,
  for whatever reason, cannot express `controller`, `invoker`, `delegator`, or
  key information.

## 1.2.1 - 2019-06-29

### Fixed

- Check `allowedAction` against expected `capabilityAction`.
- Fix expected action check.
- Fix capability chain check.
- Ensure root caps are dereferenced and have a valid target.
- Handle case where `invocationTarget` is an object.

## 1.2.0 - 2019-05-17

### Added

- Support `controller` on capabilities as `delegator` and `invoker`.

### Changed

- Update webpack and babel.
- Switch to eslint.

## 1.1.0 - 2019-03-27

### Changed

- Upgrade jsonld-signatures to version 4.

## 1.0.2 - 2019-01-03

### Fixed

- Change jsonld-signatures to a regular dependency.

## 1.0.1 - 2019-01-03

### Fixed

- Distribute webpack built dist files.

## 1.0.0 - 2019-01-03

### Changed

- Use webpack 'externals' for jsonld and jsonld-signatures.

## 0.1.0 - 2019-01-02

- Initial release.
- See git history for changes.
