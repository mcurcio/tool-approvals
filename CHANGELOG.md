## [0.11.0](https://github.com/mcurcio/tool-approvals/compare/v0.10.1...v0.11.0) (2026-12-24)

### Features

* **desk:** age a sign-in by when its level was proved ([f481e99](https://github.com/mcurcio/tool-approvals/commit/f481e99a22aaa2de76db33c332ddcf6a4b21de98))

## [0.10.1](https://github.com/mcurcio/tool-approvals/compare/v0.10.0...v0.10.1) (2026-12-23)

### Bug Fixes

* **push:** stop notifying approvers when an approval is resolved ([5b51307](https://github.com/mcurcio/tool-approvals/commit/5b51307a198363bf6e7b4f781b181f6597bf824e))

## [0.10.0](https://github.com/mcurcio/tool-approvals/compare/v0.9.1...v0.10.0) (2026-12-23)

### Features

* **desk:** put Approve and Refuse at the top of the review ([b37028c](https://github.com/mcurcio/tool-approvals/commit/b37028c2dc95a00622b53cf8e5def38699bfced0))

### Bug Fixes

* **desk:** keep each sign-in under way apart from the others ([80051d9](https://github.com/mcurcio/tool-approvals/commit/80051d98199dd368227933ee3f4eabfbe3784a67))
* **desk:** keep long and blank text from hiding part of a call ([3927b80](https://github.com/mcurcio/tool-approvals/commit/3927b80d45594bb4705135810b39db7a7356a2f2))
* **desk:** step up with one prompt instead of two ([24c6e3d](https://github.com/mcurcio/tool-approvals/commit/24c6e3da6d967ba1cf8dc3f13dd61e3aa958925b))

## [0.9.1](https://github.com/mcurcio/tool-approvals/compare/v0.9.0...v0.9.1) (2026-12-22)

### Dependencies

* **deps:** bump authlib from 1.9.8 to 1.9.11 ([3b01f27](https://github.com/mcurcio/tool-approvals/commit/3b01f27ce66190058476ea674aca4db12944251a))
* **deps:** bump the grpc packages and xds-protos ([f0c2e8f](https://github.com/mcurcio/tool-approvals/commit/f0c2e8f31d63bc32125586e7d9aca52450a97fd4)), references [#16](https://github.com/mcurcio/tool-approvals/issues/16) [#18](https://github.com/mcurcio/tool-approvals/issues/18) [#19](https://github.com/mcurcio/tool-approvals/issues/19) [#20](https://github.com/mcurcio/tool-approvals/issues/20)

## [0.9.0](https://github.com/mcurcio/tool-approvals/compare/v0.8.1...v0.9.0) (2026-12-14)

### ⚠ BREAKING CHANGES

* call fingerprints cover a fifth field, so a yes not yet spent
when the gate is upgraded is asked for again. REASON_TASK_REQUESTED is no
longer sent. Agents are told to repeat a call "with the same parameters"; the
Claude Code plugin must be updated together with the gate to recognise it.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
* Check API field 4 (gateway_attributes) is removed, its
number and name reserved; a JSON body sending gatewayAttributes is 400.
Config keys gate.policy.rules[].principal, rules[].attributes,
gate.ext_mcp.attributes and gate.ext_authz.attributes are refused as
unknown. A method that resembles tools/call is no longer refused. CI lets
this one release through buf breaking with a one-time exception.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Features

* **gate:** cut a Tasks declaration out of a gated call instead of refusing it ([29e3696](https://github.com/mcurcio/tool-approvals/commit/29e36966799dd6a3eb757f8977ad510f6ab023dc))
* pass every params field inside the approval and filter capabilities only when configured ([7865bdc](https://github.com/mcurcio/tool-approvals/commit/7865bdca27d8b571b28ddbb9db19517f543f9911))
* **policy:** exempt exact argument sets from a rule's approval with no_approval_when ([19a0c25](https://github.com/mcurcio/tool-approvals/commit/19a0c259d6ca21cbccd9d052810947a1b605883b))
* **policy:** make exempting rules agent-neutral and refuse Tasks id lookalikes ([e0e32da](https://github.com/mcurcio/tool-approvals/commit/e0e32da89f542f71cb5f6f4c7e7d84cba5bef88f))
* rules target tools; rebuild client capabilities by exact keys ([1808b53](https://github.com/mcurcio/tool-approvals/commit/1808b5326e524521614ced9bcb51d15956e9b896))

### Bug Fixes

* **config:** read character classes as RE2 does so no (?i) hides behind a range ([b2c0475](https://github.com/mcurcio/tool-approvals/commit/b2c0475e8bd35d56210b9efc3673f3d3c5e265a4))
* **gate:** refuse a NUL or lone surrogate on the Tasks declaration path ([2ddfd9b](https://github.com/mcurcio/tool-approvals/commit/2ddfd9b19e2305794e4973b089f247a2691d2427))
* **gate:** refuse name, arguments and _meta in another letter case; keep the Pending text whole ([1e6a7d8](https://github.com/mcurcio/tool-approvals/commit/1e6a7d81459af8dda2f4d4cf5c694498d7f943bc))
* **plugin:** wait on a pending refusal that names exempt call forms ([f1987fd](https://github.com/mcurcio/tool-approvals/commit/f1987fdc091e15cbbea879f8a135547eba94c0e2))

## [0.8.1](https://github.com/mcurcio/tool-approvals/compare/v0.8.0...v0.8.1) (2026-12-01)

### Bug Fixes

* **gate:** say every call that declares Tasks is refused, and test it on every adapter ([548bfd7](https://github.com/mcurcio/tool-approvals/commit/548bfd72c97fe7954666db69fac37723e1864d33))

## [0.8.0](https://github.com/mcurcio/tool-approvals/compare/v0.7.0...v0.8.0) (2026-11-30)

### Features

* **desk:** one home page with notices, navigation on every page, green Approve and red Refuse ([5b700f4](https://github.com/mcurcio/tool-approvals/commit/5b700f438503b9c5af654067317e8a117026f61a)), closes [approvals#notices](https://github.com/mcurcio/approvals/issues/notices)
* **plugin:** wait on a refused call and wake the agent when it is approved ([df83133](https://github.com/mcurcio/tool-approvals/commit/df8313335f93fffce3a1a39152e7914e47279c55))

### Bug Fixes

* **desk:** send nosniff on every response and test agent text on the scripted list ([bf038bc](https://github.com/mcurcio/tool-approvals/commit/bf038bc983037a445774c9219c71137fcb907ad0))
* **plugin:** keep every waiter failure an outcome and the hook's input the gate's own ([f6357e2](https://github.com/mcurcio/tool-approvals/commit/f6357e2ea1b521128795ee78863d43cf5116d7cb))

## [0.7.0](https://github.com/mcurcio/tool-approvals/compare/v0.6.0...v0.7.0) (2026-11-29)

### Features

* **desk:** give the web app an id, an apple-touch-icon and an install hint ([41c0eb5](https://github.com/mcurcio/tool-approvals/commit/41c0eb589790deefbaf24192f6e7452d0ae1b45b)), closes [#13](https://github.com/mcurcio/tool-approvals/issues/13)
* **desk:** serve a web app manifest so the desk can be installed for Web Push ([775c168](https://github.com/mcurcio/tool-approvals/commit/775c168e3472d772bca9c44fa02c0a7e5ad86d33)), closes [#13](https://github.com/mcurcio/tool-approvals/issues/13)

## [0.6.0](https://github.com/mcurcio/tool-approvals/compare/v0.5.0...v0.6.0) (2026-11-24)

### Features

* **chart:** pin the image by digest and take the version label from appVersion ([e2f59df](https://github.com/mcurcio/tool-approvals/commit/e2f59df2be011ea8457213915574e66ca488656a))
* **chart:** refuse a malformed image repository or digest, and name the image in the notes ([706d312](https://github.com/mcurcio/tool-approvals/commit/706d312ed39a2d56b71264fec6bda00d68805768))

## [0.5.0](https://github.com/mcurcio/tool-approvals/compare/v0.4.0...v0.5.0) (2026-11-20)

### Features

* **approvals:** add the milestone 3 interfaces ([d59821b](https://github.com/mcurcio/tool-approvals/commit/d59821b73120ecbc47c669b8f6b8ef9c5d7ef1a4))
* **approvals:** deliver approval events to channels and serve the audit report ([a9c2519](https://github.com/mcurcio/tool-approvals/commit/a9c2519b08304f82b648e382feac7f03e670167b))
* **approvals:** serve the Answers API v1 for integrated surfaces ([4f89bbb](https://github.com/mcurcio/tool-approvals/commit/4f89bbb13ecd691575deed9f48ac8b72b5a41c61))
* **chart:** add the Helm chart and compose file, released with the image ([0c0cc5c](https://github.com/mcurcio/tool-approvals/commit/0c0cc5cf894d5345d1edc819c40820e77e7990bd))
* **desk:** list the Approvals waiting for the signed-in approver and register browsers for push ([f6952b8](https://github.com/mcurcio/tool-approvals/commit/f6952b86b2a4a3a040e202cd08b169ea29005b2a))

### Bug Fixes

* **approvals:** write the desk surface as the via of push subscription changes ([1b059c2](https://github.com/mcurcio/tool-approvals/commit/1b059c29a33eaf40678a641560924589a5504fa9))
* **chart:** render the NetworkPolicies by default ([3a8cbd1](https://github.com/mcurcio/tool-approvals/commit/3a8cbd174bf699b09ebcee47e80f9c6ac6ae410d))
* **compose:** publish the ports on loopback unless TOOL_APPROVALS_BIND says otherwise ([ad2a657](https://github.com/mcurcio/tool-approvals/commit/ad2a65759597f9d00967e571d23befd9cf226ec0))
* **delivery:** count the give-up horizon from the first failure, and give each push subscription its own outcome ([05b0256](https://github.com/mcurcio/tool-approvals/commit/05b0256c27301c29bbf0b75a8a896e1bd62d3c19))
* **desk:** allow first-party script only on the push page ([900206a](https://github.com/mcurcio/tool-approvals/commit/900206abaa22a5173c23981b3c0baeccac362f4f))
* **desk:** scope the push worker, renew on visit, keep a stepped-up sign-in ([9559a35](https://github.com/mcurcio/tool-approvals/commit/9559a35780dc44dde6dde4bf67b485b98846c6cd))
* **push:** stop routing a subscription past its max age ([84c2dea](https://github.com/mcurcio/tool-approvals/commit/84c2dea0cc488b0b454bca47383963ddbc1754a1))
* **store:** bind routed_to's groups through the column's GroupsJson type ([d26528e](https://github.com/mcurcio/tool-approvals/commit/d26528e53c8875263088c99094c39f4f5d478b1d))

## [0.4.0](https://github.com/mcurcio/tool-approvals/compare/v0.3.0...v0.4.0) (2026-11-19)

### ⚠ BREAKING CHANGES

* **wait:** AwaitOutcomeRequest gains principal, and Approvals answers
a read without it as an unknown wait. agentgateway deployments must add the
wait target's request transformation, and Check API gateways must set the
principal header on every message to the wait route, or agents cannot read
their own Wait Tasks.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>

### Features

* **gate:** one message rule for every gateway; tasks/* pass behind Envoy ([2b703f7](https://github.com/mcurcio/tool-approvals/commit/2b703f7445bc1fee87992c74811b6a4fae461edb))
* **gate:** one wait-route rule for every adapter; Envoy passes every MCP method but tools/call ([86ccd14](https://github.com/mcurcio/tool-approvals/commit/86ccd14a5e3a4b923066717d036974fa478558b2))

### Bug Fixes

* **gate:** answer every refused notification with HTTP 400 and no id ([792b2c2](https://github.com/mcurcio/tool-approvals/commit/792b2c257886bb1241cce5d77ed4a44b6c244b46))
* **gate:** refuse a method that only reads as tools/call ([7416c31](https://github.com/mcurcio/tool-approvals/commit/7416c313f781b70e75c3c59e15ae415c9cd3de9a))
* **gate:** refuse an Envoy notification with HTTP 400 and no id ([3d9a205](https://github.com/mcurcio/tool-approvals/commit/3d9a205ae450459cc842a8c8898ed129bdc717d1))
* **wait:** bind every wait to the principal that opened it ([1369219](https://github.com/mcurcio/tool-approvals/commit/1369219ff6e0f09f1ae5e3ccc4f3240f4cb63e5f))
* **wait:** fail closed mid-upgrade and answer another's ticket as unknown ([304e5b8](https://github.com/mcurcio/tool-approvals/commit/304e5b8de4198befb456ddf993a3b5358672c308))
* **wait:** read the principal header by the gate's own principal rule ([81b3ec8](https://github.com/mcurcio/tool-approvals/commit/81b3ec81997d6cbb1136c04a16343b1725ae7f4c))

## [0.3.0](https://github.com/mcurcio/tool-approvals/compare/v0.2.1...v0.3.0) (2026-11-18)

### Features

* **approvals:** re-check the answer's moment at claim ([7a80133](https://github.com/mcurcio/tool-approvals/commit/7a8013352e67ed01eb2d5205f2800dc4d8735b70))
* **auth:** accept mTLS as a registry credential beside the bearer ([c502548](https://github.com/mcurcio/tool-approvals/commit/c50254839a7e66deea6b9754142988bd7c2c2a62))
* **gate:** classify ext_authz requests as a pure function; one conformance suite for every adapter ([d30e367](https://github.com/mcurcio/tool-approvals/commit/d30e367aeef1957267f71d0a4a8eff6aa7f1c806))
* **gate:** declare the gateway port (GatewayContext, Checker) and import contract C9 ([98a65e5](https://github.com/mcurcio/tool-approvals/commit/98a65e5be1682b50d09a376e537ad3a2d29aa15e))
* **gate:** every adapter maps into GatewayContext; gateway-context policy and inbound deadlines ([a2d6964](https://github.com/mcurcio/tool-approvals/commit/a2d696437a6311aada88175264489ae29b8dd075))

### Bug Fixes

* **approvals:** enforce R1's sign-in rule at claim from one kernel predicate ([2f33064](https://github.com/mcurcio/tool-approvals/commit/2f3306461b843083c0260513f8a8424d56b3a5b3))
* **e2e:** publish every port the harness dials from one list ([839287c](https://github.com/mcurcio/tool-approvals/commit/839287c95cde10e916d9638ef9276b849cb1c51f))
* **gate:** make Envoy's types an optional envoy extra, loaded only for gate.ext_authz ([6ab3219](https://github.com/mcurcio/tool-approvals/commit/6ab32195d0a881a9cf8604a6f3f18f6f59c2020a))
* **serving:** serve HTTP only, so no WebSocket scope misses the TLS extension ([b140143](https://github.com/mcurcio/tool-approvals/commit/b140143c85831fe3a4f1b4e9ec467f84fc429661))
