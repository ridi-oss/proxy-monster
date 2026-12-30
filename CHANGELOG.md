# Changelog

## [0.1.48](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.47...server-v0.1.48) (2026-12-30)


### Bug Fixes

* **cpgo:** join the tailnet before opening the public ports ([760ef7f](https://github.com/ridi-oss/proxy-monster/commit/760ef7f06b7f4242e56cfc35a3a38059702f31a2))


### Build & Dependencies

* **deps:** Bump actions/create-github-app-token from 3.3.0 to 3.4.0 ([#731](https://github.com/ridi-oss/proxy-monster/issues/731)) ([d5987de](https://github.com/ridi-oss/proxy-monster/commit/d5987dec224b152459223fba0f0c98653d1588b9))
* **deps:** Bump actions/create-github-app-token from 3.4.0 to 3.5.0 ([#753](https://github.com/ridi-oss/proxy-monster/issues/753)) ([082549a](https://github.com/ridi-oss/proxy-monster/commit/082549af0a91c6d52435e2d3a1f990e1e4df643c))
* **deps:** Bump aws-actions/amazon-ecr-login from 2.1.7 to 2.2.1 ([#744](https://github.com/ridi-oss/proxy-monster/issues/744)) ([7ab9f21](https://github.com/ridi-oss/proxy-monster/commit/7ab9f2179ce6e5dda53cfb9d72b17242a1d27c69))
* **deps:** Bump aws-actions/configure-aws-credentials ([#741](https://github.com/ridi-oss/proxy-monster/issues/741)) ([c5da4b3](https://github.com/ridi-oss/proxy-monster/commit/c5da4b38739e96225214b37eb8891752a2199b98))
* **deps:** Bump aws-actions/configure-aws-credentials ([#752](https://github.com/ridi-oss/proxy-monster/issues/752)) ([bf5c107](https://github.com/ridi-oss/proxy-monster/commit/bf5c1076befa426f1b2376f3bdae83f5f8c8b264))
* **deps:** Bump the go group across 3 directories with 15 updates ([7555e43](https://github.com/ridi-oss/proxy-monster/commit/7555e430157cfb56eba3abe5c747b1caa0d90fd3))
* **deps:** Bump the jvm group across 1 directory with 32 updates ([#745](https://github.com/ridi-oss/proxy-monster/issues/745)) ([36e2ee8](https://github.com/ridi-oss/proxy-monster/commit/36e2ee82955ee828c81cb4b7c19c9033554a9c6d))
* **deps:** Bump the jvm group with 23 updates ([#754](https://github.com/ridi-oss/proxy-monster/issues/754)) ([85881d0](https://github.com/ridi-oss/proxy-monster/commit/85881d07e07788d9dad2e8ed2d45881a31153078))
* **deps:** Bump the web group across 1 directory with 16 updates ([#742](https://github.com/ridi-oss/proxy-monster/issues/742)) ([480e39e](https://github.com/ridi-oss/proxy-monster/commit/480e39e171285c8c3c7a9f79201839b4854f040a))
* **deps:** Bump the web group in /web with 11 updates ([#755](https://github.com/ridi-oss/proxy-monster/issues/755)) ([8f3cce2](https://github.com/ridi-oss/proxy-monster/commit/8f3cce2abfc3f9750cc0f307a85fd937f7afe4ec))
* **deps:** Bump vitest from 4.1.11 to 5.1.1 in /web ([#735](https://github.com/ridi-oss/proxy-monster/issues/735)) ([15c6313](https://github.com/ridi-oss/proxy-monster/commit/15c6313dcd7fe12021b95385a4c68d2512de478b))
* use Go 1.27.5 for the server and workspace ([89321a6](https://github.com/ridi-oss/proxy-monster/commit/89321a69ebfa025ee7d6209125d8511c2d8d7e73))

## [0.1.47](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.46...server-v0.1.47) (2026-11-23)


### Features

* **goproxy:** add edge mode to route datasources by TLS SNI ([#649](https://github.com/ridi-oss/proxy-monster/issues/649)) ([bbdd9ff](https://github.com/ridi-oss/proxy-monster/commit/bbdd9ff4e4de3eca84a569ec7533a2198bf13cab))


### Bug Fixes

* **analyzer:** classify SET autocommit as transaction control ([832a189](https://github.com/ridi-oss/proxy-monster/commit/832a189c5d6ef9b7d359145cdf26f54f1e814a02))
* **analyzer:** match only the session autocommit variable ([3c6a7b7](https://github.com/ridi-oss/proxy-monster/commit/3c6a7b7e23fd820be788dd909f9a00e72e6bc977))
* **analyzer:** match only the session sql_log_bin variable ([2deeb62](https://github.com/ridi-oss/proxy-monster/commit/2deeb622ba485faa7a374f1ee5d68d51297e4251))
* **auditmon:** ask the signer again on every full verify ([0c06dd4](https://github.com/ridi-oss/proxy-monster/commit/0c06dd4442f8a2d63bdde87d638a21b6e44b2477))
* **auditmon:** read and verify each anchor once, not on every poll ([e150884](https://github.com/ridi-oss/proxy-monster/commit/e150884bbd0ec15d9b6fbc679bd8fd549c312cc4))
* **web:** keep a dialog and its actions inside the viewport ([625f11d](https://github.com/ridi-oss/proxy-monster/commit/625f11db442883a059cac5476731936f3ca3c077))


### Refactoring

* **auditmon:** fetch objects outside the reader lock and keep partial reads ([a4cebe7](https://github.com/ridi-oss/proxy-monster/commit/a4cebe70a7d8027082681be0d2bf392285c1120d))


### Documentation

* name set_transaction for the SET autocommit drivers send ([f5128fc](https://github.com/ridi-oss/proxy-monster/commit/f5128fcb7fb6381216feb3963189c682f6f9c8c8))
* note that an admin SET item outranks autocommit ([a5ea40b](https://github.com/ridi-oss/proxy-monster/commit/a5ea40bc2d810e22191cc418861246cb337635ef))
* state that a workflow denies SET autocommit ([19527f8](https://github.com/ridi-oss/proxy-monster/commit/19527f8678da575695326450cacdb967bd7bb5a1))

## [0.1.46](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.45...server-v0.1.46) (2026-11-19)


### Bug Fixes

* **goproxy:** federate BigQuery credentials from the AWS SDK chain ([4276cbf](https://github.com/ridi-oss/proxy-monster/commit/4276cbf516a8c05f5e57ca011d04c34dcb67405b))

## [0.1.45](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.44...server-v0.1.45) (2026-11-19)


### Features

* **goproxy:** BigQuery Storage Read API for query results ([40cff83](https://github.com/ridi-oss/proxy-monster/commit/40cff83f8248cf93b96a3e98ab360c2b4c657429))
* **goproxy:** mask BigQuery Arrow record batches ([246c2ee](https://github.com/ridi-oss/proxy-monster/commit/246c2ee831d465f31b6ad2e934c2bc620e104d0f))
* **goproxy:** serve gRPC beside an HTTP-API engine's REST calls ([6c8ae4a](https://github.com/ridi-oss/proxy-monster/commit/6c8ae4ad992491cf5ede5e6547cb4191c2f26aa3))
* **goproxy:** trust a PEM bundle for the BigQuery endpoint ([f1cc686](https://github.com/ridi-oss/proxy-monster/commit/f1cc6866a5e446cf6110c43a88928f9021e79a43))


### Bug Fixes

* **cp-go:** admit the bq CLI's continuous=false on a query job ([7684910](https://github.com/ridi-oss/proxy-monster/commit/76849108cf66b84a30ff9b5e95c04ce6c97a416c))
* **goproxy:** accept projection on BigQuery jobs.get ([5f26bc6](https://github.com/ridi-oss/proxy-monster/commit/5f26bc6b408f5f5c8a6df3a4946048809ebffd0c))
* **goproxy:** give BigQuery errors the errors[].reason bq reads ([e6f3c64](https://github.com/ridi-oss/proxy-monster/commit/e6f3c64d5f6bd19f4f20309d743661719cf2a8bc))
* **goproxy:** reflect BigQuery datasets through their own INFORMATION_SCHEMA ([f2658fa](https://github.com/ridi-oss/proxy-monster/commit/f2658fa77cab5d471f3fa6f670c669cd0aaef161))
* **goproxy:** show BigQuery RECORD and REPEATED cells as plain JSON ([80dfaab](https://github.com/ridi-oss/proxy-monster/commit/80dfaab260c13e61abbe7924dc4c72435a4e3e6f))
* **web:** backtick-quote BigQuery names in the editor ([7687688](https://github.com/ridi-oss/proxy-monster/commit/7687688fe269cad9beca315617102ae8ce10b851))


### Build & Dependencies

* **deps:** Bump actions/create-github-app-token from 3.2.0 to 3.3.0 ([#598](https://github.com/ridi-oss/proxy-monster/issues/598)) ([720db18](https://github.com/ridi-oss/proxy-monster/commit/720db1876733b0387761af62f060c30b09449dfa))
* **deps:** Bump aws-actions/configure-aws-credentials ([#331](https://github.com/ridi-oss/proxy-monster/issues/331)) ([6e8c91d](https://github.com/ridi-oss/proxy-monster/commit/6e8c91d26926d9876b3305fa41503603de942751))
* **deps:** Bump the go group across 3 directories with 21 updates ([9ec40e6](https://github.com/ridi-oss/proxy-monster/commit/9ec40e687c9d0ec56ee12a8e9ce914fdd8d41088))
* **deps:** Bump the jvm group across 1 directory with 39 updates ([#680](https://github.com/ridi-oss/proxy-monster/issues/680)) ([fe2c8cb](https://github.com/ridi-oss/proxy-monster/commit/fe2c8cb546220ffd0f414759a696bdb9a4b2425f))
* **deps:** Bump the web group across 1 directory with 27 updates ([7fa51b5](https://github.com/ridi-oss/proxy-monster/commit/7fa51b5b5833deda7ce39d9d049a827376cc097c))
* **deps:** tidy cpgo and pmon/tray for the go group bump ([b04f43b](https://github.com/ridi-oss/proxy-monster/commit/b04f43b9dfdbd819c2b34ba22496b606a7dfc80a))


### Documentation

* BigQuery forwarding proxy ([1272edc](https://github.com/ridi-oss/proxy-monster/commit/1272edc51850638452386e2bf61e58278d4cfc70))
* BigQuery Storage Read API through the proxy ([2e46e27](https://github.com/ridi-oss/proxy-monster/commit/2e46e27dfb815a024b32573c6c0eb757644f646c))

## [0.1.44](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.43...server-v0.1.44) (2026-11-16)


### Features

* **analyzer:** BigQuery engine ([690c905](https://github.com/ridi-oss/proxy-monster/commit/690c905b343f6d6a59c3c241f86871bfd92693a5))
* **analyzer:** engine hooks BigQuery needs, on sqlglot-go v0.39.0 ([955a4df](https://github.com/ridi-oss/proxy-monster/commit/955a4df11fb4b9bf235845f800b9acdbf39b18ae))
* BigQuery request authorization in the control plane ([71875f4](https://github.com/ridi-oss/proxy-monster/commit/71875f4e9381908a69c93676f2b2814bc79bba01))
* **control-plane:** register BigQuery, with AI calls critical ([b41edf9](https://github.com/ridi-oss/proxy-monster/commit/b41edf9fa4ce484e4dba0f1c0c66cd154c13c9f1))
* **goproxy:** BigQuery editor sessions ([bc4b38e](https://github.com/ridi-oss/proxy-monster/commit/bc4b38e623c96be9232d8ec3105f6640c9e04f8c))
* **goproxy:** BigQuery REST forwarder ([b92f50a](https://github.com/ridi-oss/proxy-monster/commit/b92f50a99b7fb08fc770f5cb9c82c6481e59e1db))
* **goproxy:** BigQuery target with Google credentials ([c322c51](https://github.com/ridi-oss/proxy-monster/commit/c322c51466bc35e1143181c76638b359bea31eaf))
* **goproxy:** httpdb masks rows a submission returns ([cfd094a](https://github.com/ridi-oss/proxy-monster/commit/cfd094a7a2971d66bc2a091ade315675712ccd0a))
* **proto:** BigQuery engine and SQL context ([ce74021](https://github.com/ridi-oss/proxy-monster/commit/ce74021d623509c071329eef1b4f5cabd49e1fbf))


### Bug Fixes

* **control-plane:** cap the Java heap at half the container's memory ([e79cf12](https://github.com/ridi-oss/proxy-monster/commit/e79cf129d35f2f006c06d1de9c03023a4bf06d29))
* **control-plane:** format the workflow session forbid and pin the new posture ([6790ccd](https://github.com/ridi-oss/proxy-monster/commit/6790ccd64a38253a7161f0a660d946edae29f202))
* **control-plane:** let a workflow run a session variable SET ([d8b7540](https://github.com/ridi-oss/proxy-monster/commit/d8b7540d046b0c96c82b1adb9f3468906799a9c2))


### Refactoring

* **analyzer:** share SQL parameter-value parsing ([5fc6bd0](https://github.com/ridi-oss/proxy-monster/commit/5fc6bd0b719f8e1590f699a3c577d70507ebbbc8))
* Athena submits rewritten SQL without the client's parameters ([f7707f2](https://github.com/ridi-oss/proxy-monster/commit/f7707f2da59785e7f0609d715ea33fafc5bf3264))
* **goproxy:** share the enforcement-context cache in httpdb ([b660723](https://github.com/ridi-oss/proxy-monster/commit/b6607237229fe9a955981bc6e329d975b803fb35))
* **goproxy:** the editor session in httpdb ([f1e226e](https://github.com/ridi-oss/proxy-monster/commit/f1e226e5c776057d0871ea69d69dd6a22100395d))
* **goproxy:** the HTTP-API proxy lifecycle in httpdb ([0b10258](https://github.com/ridi-oss/proxy-monster/commit/0b1025834f9becebc9ce83237468dde59d515bce))
* one request descriptor for the HTTP-API engines ([1a2a99d](https://github.com/ridi-oss/proxy-monster/commit/1a2a99dfd6a7426340f0e5bf59c21480d075b750))
* one SQL context for the HTTP-API engines ([e4dd1a2](https://github.com/ridi-oss/proxy-monster/commit/e4dd1a2921f467a1ba92fd74e2247c230c69f50d))
* **proto:** HTTP-API engine messages in httpdb.proto ([42613c5](https://github.com/ridi-oss/proxy-monster/commit/42613c54a549f1e61ccfe0fb5ce01d907e249ef7))


### Documentation

* **backlog:** a system:egress tag ([f423805](https://github.com/ridi-oss/proxy-monster/commit/f423805876e89d40ddf68f3e35f39dd991ec7e90))
* state which session statements a workflow may run ([3999aa2](https://github.com/ridi-oss/proxy-monster/commit/3999aa22d2a580df3e6f26d9d970e81cec4e60cb))

## [0.1.43](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.42...server-v0.1.43) (2026-11-15)


### Features

* **control-plane:** store whether a request is private ([2ea37fe](https://github.com/ridi-oss/proxy-monster/commit/2ea37fe07ca17e8f760b793729b81c54328d547e))
* **cp-go:** make a request private ([293f084](https://github.com/ridi-oss/proxy-monster/commit/293f0846d88a1a4e5d7cd4f730b053c06269ede2))
* **notify:** send no Slack message about a private request ([79af3fa](https://github.com/ridi-oss/proxy-monster/commit/79af3fa2de91775b8288e2b9f90fbc1631ecc57b))
* **web:** file a request private, or make it private later ([695b85c](https://github.com/ridi-oss/proxy-monster/commit/695b85cba7f2f2218f7cd5df23cbabdf9cccbfee))


### Bug Fixes

* **control-plane:** tag a qualified function as a builtin only in a builtin schema ([edf0e58](https://github.com/ridi-oss/proxy-monster/commit/edf0e58a8934f7f1bde956ccd5e1640387dceae6))
* **cp-go:** judge a pmon MCP mint on the database's clock ([4aec8aa](https://github.com/ridi-oss/proxy-monster/commit/4aec8aaefb2eaeda1a4c349e659ade4bfd9909ad))
* **goproxy:** refuse to start until the catalog push lands ([615424e](https://github.com/ridi-oss/proxy-monster/commit/615424ee15c3434d29b0370be9836153c9ec2ee3))
* **web:** bump next to 16.4.5 and pin Node 24.22.2 ([a9b52a4](https://github.com/ridi-oss/proxy-monster/commit/a9b52a49ba7f4161d596bfc80a062236624ff803))


### Refactoring

* an editor connection's requester IP rides its EditorQuery ([7adb4dc](https://github.com/ridi-oss/proxy-monster/commit/7adb4dc0640e78546e173eec14f317bfba9d2304))
* call inspecting the target's catalog an inspection, not a measurement ([9ba804b](https://github.com/ridi-oss/proxy-monster/commit/9ba804b0c0d38b8cb532de0444be6222c12ac2d9))
* check that a connection id is present, not its length ([6e9c4ba](https://github.com/ridi-oss/proxy-monster/commit/6e9c4bacb14d4e4e6c64bad2129daf692e17bf5e))
* **control-plane:** a catalog push replaces what the control plane holds ([b85c018](https://github.com/ridi-oss/proxy-monster/commit/b85c0185d2590d1a7b8bda71614cf105ded23b1b))
* **control-plane:** an editor connection's catalog opens with the datasource's schemas ([4e06aa4](https://github.com/ridi-oss/proxy-monster/commit/4e06aa455f1c485eb167ea18135346b56984f25a))
* **control-plane:** name the editor session, not a run ([e656f94](https://github.com/ridi-oss/proxy-monster/commit/e656f94fd495639458ef3df8ab1282fb815b327a))
* **control-plane:** normalize grant SQL by the datasource's target ([ef45fb4](https://github.com/ridi-oss/proxy-monster/commit/ef45fb40051133496e3894d9d5d971c054f976aa))
* goproxy admits an editor connection like a wire client's ([e2ea44f](https://github.com/ridi-oss/proxy-monster/commit/e2ea44f695b74a9505670bfb53d4605618f2f9c5))
* **goproxy:** Athena settings from kong ([95ff44a](https://github.com/ridi-oss/proxy-monster/commit/95ff44a97a93f108e161025eebc8bc2437ea806c))
* **goproxy:** Authorizer.Close logs its own failure ([e336212](https://github.com/ridi-oss/proxy-monster/commit/e33621264fbc9c4c26001bd641c16cb89bb97790))
* **goproxy:** each engine owns its target settings ([e5d3f1d](https://github.com/ridi-oss/proxy-monster/commit/e5d3f1dd0e96cc308d689cc4f94d2c9db949d2d7))
* **goproxy:** one command runner for sqldb and Athena ([ad4aca7](https://github.com/ridi-oss/proxy-monster/commit/ad4aca7cdbb6762c1ed871e16dd5eb0a0c5106d2))
* **goproxy:** one MySQL open for wire and editor connections ([d151061](https://github.com/ridi-oss/proxy-monster/commit/d151061f86e0bca626afabba33a64d512ee4bc92))
* **goproxy:** one Postgres open for wire and editor connections ([3c680f7](https://github.com/ridi-oss/proxy-monster/commit/3c680f742b022cb85654caf03f84f6bf654a419b))
* only the proxy's Register creates a datasource ([23765ec](https://github.com/ridi-oss/proxy-monster/commit/23765ec973522d332bab9c0ab28eee28362952e4))
* **pmon:** read the database from connection info ([bba4329](https://github.com/ridi-oss/proxy-monster/commit/bba43297aca5b46752210792abffb493af94a550))
* register the proxy's target info, not a host and port ([db0391e](https://github.com/ridi-oss/proxy-monster/commit/db0391e7d5341dc2506928649734a473c9d94fb5))
* rename the run channel to the editor session ([34ae13e](https://github.com/ridi-oss/proxy-monster/commit/34ae13e763ef9d3b6e9855333c1c844fbba2cfe0))
* rename ValidateToken to OpenConnection ([8fa43de](https://github.com/ridi-oss/proxy-monster/commit/8fa43de22cf5a7169eaa6eabed624a06fae20e72))
* the proxy publishes its database in connection info ([a993cdd](https://github.com/ridi-oss/proxy-monster/commit/a993cdd3e848da88f83c070db512a3d42d517cac))


### Documentation

* **backlog:** delete the table-detail channel ([ccc8513](https://github.com/ridi-oss/proxy-monster/commit/ccc8513bc4f9aba163aa1e04faf85de13215e863))
* **backlog:** make the editor session's row ceiling configurable ([910bcf9](https://github.com/ridi-oss/proxy-monster/commit/910bcf9e74a93e5e1e1585e8a83bc8c3ce219823))
* **backlog:** retire advertise_addr and the registered-database traits ([e13ba63](https://github.com/ridi-oss/proxy-monster/commit/e13ba63bfe7ccfbaea495c3ff507f88320e2c6d0))
* **backlog:** share the MySQL and PostgreSQL connection driving ([376b7f2](https://github.com/ridi-oss/proxy-monster/commit/376b7f234f67ef8de2f11f309f1a2f8e5e31d090))
* **notifications:** describe private requests ([3794d3f](https://github.com/ridi-oss/proxy-monster/commit/3794d3ff3b36b552d7295809d66bb8e39b92eea3))

## [0.1.42](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.41...server-v0.1.42) (2026-10-27)


### Features

* **control-plane:** file a pull request's SQL only once it is ready for review ([a8f7c2c](https://github.com/ridi-oss/proxy-monster/commit/a8f7c2cbe3f0065f74fc962d57b93baa6a2293b6))
* **control-plane:** show a pull request's code reviews on its Slack messages ([fd2d72b](https://github.com/ridi-oss/proxy-monster/commit/fd2d72beeac17253cd26cef2673cd47a969b90e8))
* **cpgo:** serve the approval inbox, detail, approve, reject and unapprove in Go ([653a29f](https://github.com/ridi-oss/proxy-monster/commit/653a29f74e5a2c2b8d77ab3f6513b423a9eb5d25))
* **cpgo:** serve the AuthorizeRequest RPC in Go ([988607c](https://github.com/ridi-oss/proxy-monster/commit/988607c96a7d27b0091173693926c48e95a9dd5a))
* **cpgo:** serve the workload token exchange in Go ([e7ef269](https://github.com/ridi-oss/proxy-monster/commit/e7ef2692c6413387b85cb1803d60b5d62d0270c8))


### Bug Fixes

* **control-plane:** decide a stored result's view from what it stored ([836c9bf](https://github.com/ridi-oss/proxy-monster/commit/836c9bfd02e08e735344b80bd72861165701627f))


### Refactoring

* **goproxy:** the runner takes OpenRunChannel itself ([0d5df44](https://github.com/ridi-oss/proxy-monster/commit/0d5df4486639d771c9c1a0082d9f4119de43ce90))

## [0.1.41](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.40...server-v0.1.41) (2026-10-23)


### Features

* **analyzer:** EngineCall, the control plane's questions answered by the Go engine ([7ed007f](https://github.com/ridi-oss/proxy-monster/commit/7ed007f7dffa5c8989bd7066f2dbd54ec2e0b9e9))
* **control-plane:** keep a request's CC list on every Slack message ([598fdf1](https://github.com/ridi-oss/proxy-monster/commit/598fdf1bc252508de6b8cca5692b9c1119f3e9e7))
* **control-plane:** name people in a request's Slack thread by mention ([a110da0](https://github.com/ridi-oss/proxy-monster/commit/a110da0c27a607836d662d43b9126471ee024344))
* **control-plane:** open a request's Slack message with its title ([10870c4](https://github.com/ridi-oss/proxy-monster/commit/10870c4e47fea3ebc3cd79ed2a34b71ec0250a44))
* **control-plane:** post a long query into its Slack thread ([c5a38c2](https://github.com/ridi-oss/proxy-monster/commit/c5a38c2437ed9181c85e7af59d88112433c1662a))
* **control-plane:** say a request's Slack message as a sentence, then its SQL ([b824f01](https://github.com/ridi-oss/proxy-monster/commit/b824f01664643d73d1cb9524f9611a7fff523b2c))
* **cpgo:** serve the policy schema in Go ([ff98644](https://github.com/ridi-oss/proxy-monster/commit/ff9864456635a01fe21f3d80f985d754800f8626))
* credit a pull request's SQL edit to whoever wrote the commit ([0290e5b](https://github.com/ridi-oss/proxy-monster/commit/0290e5b6a99a26097dc3fcd0e7ecf960cd952769))


### Bug Fixes

* **analyzer:** fold call names, EXCLUDED and the search path by the dialect ([bc1f02a](https://github.com/ridi-oss/proxy-monster/commit/bc1f02aa4bdd8d3bedef06ddf974aab639a608aa))
* **analyzer:** Postgres routine names are the exact proname ([400b259](https://github.com/ridi-oss/proxy-monster/commit/400b2598c8989634e5b39d7022ad39d73fa5a0bb))
* **control-plane:** compare already-canonical catalog names exactly ([dbd3400](https://github.com/ridi-oss/proxy-monster/commit/dbd3400378b077302274376df274f7418fbd82e2))
* **goproxy:** Athena names fold once, as the analyzer keys them ([049b39c](https://github.com/ridi-oss/proxy-monster/commit/049b39c28f1dcf9a20d3e2da5259adbb203f712d))
* **goproxy:** MySQL lower_case_table_names=2 fragments fold by utf8mb3_general_ci ([d24053f](https://github.com/ridi-oss/proxy-monster/commit/d24053f3caab7a704dd05b49a2b83ca32e8d8218))
* **goproxy:** one engine session per target connection ([4fa384b](https://github.com/ridi-oss/proxy-monster/commit/4fa384b028752a9f189405201287af9ab752a4a7))
* **goproxy:** table detail returns names in canonical spelling ([eb7f76d](https://github.com/ridi-oss/proxy-monster/commit/eb7f76dd31907e63bf0644dfabdca8a0f1c9ee50))
* **l10n:** call a rejected request 반려 in Korean ([78d86f3](https://github.com/ridi-oss/proxy-monster/commit/78d86f3f6cd6131a7c5cfac213586e6d2fcf6680))
* read classification names as SQL identifiers ([c16f9da](https://github.com/ridi-oss/proxy-monster/commit/c16f9dafdebe7c720c59ea686369ff3824ffa536))


### Refactoring

* **analyzer:** an Engine keeps what it is and how its target behaves in Traits ([12b9a20](https://github.com/ridi-oss/proxy-monster/commit/12b9a2075712a84dc790fe0eef72004865f2c61c))
* **analyzer:** engine code sits in the file it belongs to ([ff46d17](https://github.com/ridi-oss/proxy-monster/commit/ff46d171d036c3f2bc9d32024abeeb39afdb0991))
* **analyzer:** engine files are named for what they hold ([732c24e](https://github.com/ridi-oss/proxy-monster/commit/732c24e60f09e566e3756f30dd21c26a5935fda1))
* **analyzer:** engine hooks and traits replace the per-statement session ([260c801](https://github.com/ridi-oss/proxy-monster/commit/260c801bd4586ee0bf32ea69e6bc8a88fb21f8b0))
* **analyzer:** engines.Datasource and the session settings become one Session ([5f2936f](https://github.com/ridi-oss/proxy-monster/commit/5f2936f3165b8c89facc4a39af5cfa0103bf73cb))
* **analyzer:** the catalog-row trait is catalogColumnNames ([eab462e](https://github.com/ridi-oss/proxy-monster/commit/eab462ebca53756617df94b2fe92d1becfb5205d))
* **control-plane:** EngineDefinition wraps the Go engine ([316d389](https://github.com/ridi-oss/proxy-monster/commit/316d389f5fd665e3e740bcde39f15f84ae9bcf57))
* **control-plane:** engines read requests, one authorizer asks Cedar ([db5528a](https://github.com/ridi-oss/proxy-monster/commit/db5528a5055e7c6e59bc6745b733ff5c7613f6df))
* **goproxy:** a run's session is a connection ([0af5004](https://github.com/ridi-oss/proxy-monster/commit/0af5004d2ee309c0a5066fe8264e788c81488e5b))
* **goproxy:** a wire client and a run share one connection type ([8b53038](https://github.com/ridi-oss/proxy-monster/commit/8b53038f53692c0d1a528e24dc2a004faaa16c35))
* **goproxy:** command runner files are named for what they hold ([9a9b43e](https://github.com/ridi-oss/proxy-monster/commit/9a9b43e5145bbd1f9787c6a37834eb2cd828496e))
* **goproxy:** one ProxyCommandRunner per connection ([baa2b1b](https://github.com/ridi-oss/proxy-monster/commit/baa2b1b1f087b06f12e09a5ce30b84b3597dfb0b))
* **goproxy:** the Authorizer holds the SessionSnapshot ([bc57fa1](https://github.com/ridi-oss/proxy-monster/commit/bc57fa1b1e8e2eba27679132d3e4be2e31e2d660))
* **goproxy:** the wire client's file is wire_client.go ([8bb0abf](https://github.com/ridi-oss/proxy-monster/commit/8bb0abfe179092d6e4b54744943bde02e24f560e))
* name catalog column names alike, read engines from the Go engine ([0591994](https://github.com/ridi-oss/proxy-monster/commit/0591994a786700d9bf6151e8b3bcec97429b2319))
* the analyzer's JVM binding is named for the analyzer ([61c89b4](https://github.com/ridi-oss/proxy-monster/commit/61c89b476db8c33db3f2cf3bcd3346dd58b15f99))

## [0.1.40](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.39...server-v0.1.40) (2026-10-21)


### Features

* **control-plane:** name the query executed check after the instance ([888e33d](https://github.com/ridi-oss/proxy-monster/commit/888e33d3bc101c61a4776b61f8de6467e419de80))
* **control-plane:** run a pull request's SQL that merged before it ran ([0f182de](https://github.com/ridi-oss/proxy-monster/commit/0f182debd1180cd8881d95e41c374bf5f1f05d46))
* **cpgo:** serve request threads in Go ([d8e0654](https://github.com/ridi-oss/proxy-monster/commit/d8e065499bf9d41d158f1aa5fe660fcb1c0567c6))
* **cpgo:** serve the MCP OAuth authorization server in Go ([1c1a68a](https://github.com/ridi-oss/proxy-monster/commit/1c1a68a27cda5b712327f301262ce23d5b907783))
* **sql-action:** post the skipped check from the workflow ([ddd8a7f](https://github.com/ridi-oss/proxy-monster/commit/ddd8a7f04f91c3bf076f155fd2111bcbe2343d8c))


### Refactoring

* **analyzer:** rename EngineDatasource to TargetSettings ([ed1e149](https://github.com/ridi-oss/proxy-monster/commit/ed1e14995708779112fdeb30f914e5260e814666))


### Build & Dependencies

* check TypeScript formatting with Prettier ([fbddbc9](https://github.com/ridi-oss/proxy-monster/commit/fbddbc9a179caf8ec85219b512de71f548f257d6))

## [0.1.39](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.38...server-v0.1.39) (2026-10-21)


### Features

* **web:** link URLs in request comments, opening in a new tab ([b14e58c](https://github.com/ridi-oss/proxy-monster/commit/b14e58c5fc8575be522a2a01a9f826776b745ac8))
* **web:** show the MCP OAuth consent page in the web console ([0b8f693](https://github.com/ridi-oss/proxy-monster/commit/0b8f6931857f670d57cf40b40a31d659142c36cd))
* **web:** show the role a query request runs as ([974f86f](https://github.com/ridi-oss/proxy-monster/commit/974f86f266b1936a46a28ec796ee61f249344d8b))


### Bug Fixes

* **cpgo:** honor PM_BIND_HOST on the public listeners ([84d0bfc](https://github.com/ridi-oss/proxy-monster/commit/84d0bfccc460b31b8636c10d27f626f189a21d8b))
* **notify:** show Slack replies as plain text, with mentions as usernames ([7f9cf38](https://github.com/ridi-oss/proxy-monster/commit/7f9cf383c4a784073f6f6b197d617bf7b8866aeb))


### Refactoring

* **analyzer:** read keywords from sqlglot-go's token flags in SqlNormalize ([cc9021c](https://github.com/ridi-oss/proxy-monster/commit/cc9021ca00b9050e03b0efc2e43602e7785fc41b))
* **notify:** one Slack mrkdwn escape ([74bb84e](https://github.com/ridi-oss/proxy-monster/commit/74bb84eff724f3cdd8a22bddcb1bd0c8dee2c6fe))
* **web:** read the control plane's URL at run time as PM_CP_URL ([446fcd0](https://github.com/ridi-oss/proxy-monster/commit/446fcd00801d431ceb45dbe000ad9b7ed8d2e3ea))


### Build & Dependencies

* build every Go binary with Go 1.26.10 ([5e4abb9](https://github.com/ridi-oss/proxy-monster/commit/5e4abb986f4a5966cf4833ff651f7c4baf56f507))
* stop trusting emSign ECC Root CA - G3 in the control plane and web images ([4a11548](https://github.com/ridi-oss/proxy-monster/commit/4a115489a80067256c495ecfd28823df08b96ebd))

## [0.1.38](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.37...server-v0.1.38) (2026-10-20)


### Bug Fixes

* **control-plane:** run a PR's SQL only when GitHub would merge it ([4666ee4](https://github.com/ridi-oss/proxy-monster/commit/4666ee462422ac96734f479d5906a6c4585a3d3a))
* **control-plane:** wait for running checks and drafts before running a PR's SQL ([7333ec0](https://github.com/ridi-oss/proxy-monster/commit/7333ec0760eda14160f190b655b806391556a1d9))


### Refactoring

* **cpgo:** check every setting before run starts anything ([1cb0342](https://github.com/ridi-oss/proxy-monster/commit/1cb0342f68212c7df6b59eddf5c16141b33773d5))
* **goproxy:** give mysql and postgres their own Provider and target ([da9867f](https://github.com/ridi-oss/proxy-monster/commit/da9867f03f0e0943fa8b7623c678859baddf9a74))
* **goproxy:** replace the relay.Db interface with the sqldb.Queries struct ([2e91deb](https://github.com/ridi-oss/proxy-monster/commit/2e91debcd9b02a83e59fa96ffa7f64c79d4065b7))
* **goproxy:** the mysql and postgres Server and RunSession hold their target ([7b77160](https://github.com/ridi-oss/proxy-monster/commit/7b77160a9944816181d86bc298c89729dfbaf51d))
* **goproxy:** update package docs, docs and comments for the new paths ([a8c7988](https://github.com/ridi-oss/proxy-monster/commit/a8c7988f5b7c08cbd1086de4805e26efe023e86e))

## [0.1.37](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.36...server-v0.1.37) (2026-10-20)


### Features

* **cpgo:** serve the ReportCompletion RPC in Go ([6da3bff](https://github.com/ridi-oss/proxy-monster/commit/6da3bffd57aa7ea13035fd1e32636b5ef1350054))
* **web:** link URLs in request comments, opening in a new tab ([f289b57](https://github.com/ridi-oss/proxy-monster/commit/f289b57932d6a39e939edb74491c9896505bcce8))


### Bug Fixes

* **goproxy:** catalog Athena views and untyped Glue tables like tables ([2cc9db2](https://github.com/ridi-oss/proxy-monster/commit/2cc9db251593f91c8fc9baee8d428e44fd93cdd3))
* **notify:** show Slack replies as plain text, with mentions as usernames ([3e2e541](https://github.com/ridi-oss/proxy-monster/commit/3e2e541dd34e12cafea4d2c0b2809d4c75065ef3))


### Refactoring

* **cpgo:** parse the settings shared with the Kotlin child with kong ([0a8821c](https://github.com/ridi-oss/proxy-monster/commit/0a8821c259007502b8869f73545735884503a288))
* **cpgo:** read the tailnet name and GitHub App key settings in main ([6cc84d0](https://github.com/ridi-oss/proxy-monster/commit/6cc84d0fd0d3a670806b5e85a88ae959b9724588))
* **goproxy:** move dialects/athena to goproxy/athena ([835e294](https://github.com/ridi-oss/proxy-monster/commit/835e2943380bb21dfa83df057f41527f57073645))
* **goproxy:** move introspect into a new sqldb package ([08de54f](https://github.com/ridi-oss/proxy-monster/commit/08de54f4a0ca5c8aafe2e9692c177c2a634ee5ab))
* **goproxy:** move MySQL's introspection open and namespace probe into goproxy/mysql ([0b5b580](https://github.com/ridi-oss/proxy-monster/commit/0b5b58042a22fa4f379f354d42fd17ecc84ff401))
* **goproxy:** move MySQL's SQL text and its tests into goproxy/mysql ([02c4493](https://github.com/ridi-oss/proxy-monster/commit/02c4493fde03e0cf79d58e342e33833eed9c0e75))
* **goproxy:** move MySQL's table detail into goproxy/mysql ([5c0394a](https://github.com/ridi-oss/proxy-monster/commit/5c0394a629e47b0f67185b244b3ce3dae33d6f5e))
* **goproxy:** move PostgreSQL's introspection open and namespace probe into goproxy/postgres ([c111195](https://github.com/ridi-oss/proxy-monster/commit/c1111958999a0f941e483fbe4103fc6f98116675))
* **goproxy:** move PostgreSQL's SQL text and its tests into goproxy/postgres ([6f3ba23](https://github.com/ridi-oss/proxy-monster/commit/6f3ba233444a6e963b23f4ce1f8dbc5501dd97df))
* **goproxy:** move PostgreSQL's table detail into goproxy/postgres ([3ce8255](https://github.com/ridi-oss/proxy-monster/commit/3ce825516b5b98e559221702372754020b4ba648))
* **goproxy:** move QueryEngine from relay into spi ([251ddc9](https://github.com/ridi-oss/proxy-monster/commit/251ddc9c70b66b9bc262ee9c6cc7ac43c15c2ffa))
* **goproxy:** move the decision contract types from relay into spi ([1dc64d5](https://github.com/ridi-oss/proxy-monster/commit/1dc64d553d768498410dc2dcada22bafe5914f43))
* **goproxy:** move the schema-fragment refetcher into sqldb ([a6928af](https://github.com/ridi-oss/proxy-monster/commit/a6928af37df9d58c71ad2960a66d766d4e6f9a0c))
* **goproxy:** move the shared table-detail helpers into sqldb ([2982227](https://github.com/ridi-oss/proxy-monster/commit/2982227662ae643e5c1217c1c07456cf7d044fd1))
* **goproxy:** name the levels Target, TargetConfig and Session in spi ([a112b6c](https://github.com/ridi-oss/proxy-monster/commit/a112b6c091b2b31fd37b9b348806361a24e6ee4d))
* **goproxy:** name variables after the types they hold ([d6fbaab](https://github.com/ridi-oss/proxy-monster/commit/d6fbaab2b8d2f0b0010bbb89fbb4bc9ae1b1912f))
* **goproxy:** one control-plane client per proxy ([aa64375](https://github.com/ridi-oss/proxy-monster/commit/aa643757e667643bd82fb3db0756ab5d5eda8ca8))
* **goproxy:** one ControlPlane interface for the control-plane client ([06ee0cb](https://github.com/ridi-oss/proxy-monster/commit/06ee0cb1c535151c5a052b65346ca041cd914207))
* **goproxy:** one Runner joins the target and the control-plane client ([3aebb87](https://github.com/ridi-oss/proxy-monster/commit/3aebb87bc55db9676a08952b70556dc2f1408f99))
* **goproxy:** one spi.Authorizer per connection, built by whoever opens it ([fce2259](https://github.com/ridi-oss/proxy-monster/commit/fce2259620589edc44e28cff1ef2c60db2db598b))
* **goproxy:** rename package engine to relay ([d81db55](https://github.com/ridi-oss/proxy-monster/commit/d81db558459daca9dd29af8c9a75bd1aef73d480))
* **goproxy:** rename package mysqlproxy to mysql ([044ccfa](https://github.com/ridi-oss/proxy-monster/commit/044ccfae767b78c037b283562fb128eb6dbda2d9))
* **goproxy:** rename package pgproxy to postgres ([84edf61](https://github.com/ridi-oss/proxy-monster/commit/84edf616b8c5a9a51a7bcff113938ee62fffe068))
* **goproxy:** rename spi.QueryEngine to spi.Authorizer ([71932e4](https://github.com/ridi-oss/proxy-monster/commit/71932e4b6f87fa3036eff6e0476f156e7f731c92))
* **notify:** one Slack mrkdwn escape ([f0a9985](https://github.com/ridi-oss/proxy-monster/commit/f0a9985c59413bb8d06f9807501241fa758236f2))


### Build & Dependencies

* give verify its own test database servers ([393297d](https://github.com/ridi-oss/proxy-monster/commit/393297d76032358789984c5f6b3f8da7e82b50fc))
* run verify's static, JVM and Go parts concurrently and size test forks from Docker ([088b5cd](https://github.com/ridi-oss/proxy-monster/commit/088b5cd93ea1b548cea9c42fcaba0669efa1c75f))
* stop verify's parts on interrupt and remove its test containers' volumes ([2ae8279](https://github.com/ridi-oss/proxy-monster/commit/2ae827931ad1a2ec74e4a7573aa4adfb3e760f58))


### Documentation

* backlog retiring cp-go's Kotlin bridges once Kotlin is gone ([ecabda4](https://github.com/ridi-oss/proxy-monster/commit/ecabda4c8fed404b38ff6bbb26edacca68594b07))

## [0.1.36](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.35...server-v0.1.36) (2026-10-19)


### Bug Fixes

* **control-plane:** read a datasource's catalog once, not once per classification ([8673b25](https://github.com/ridi-oss/proxy-monster/commit/8673b25234cb75c58e5bdff969ca4cf5e99fcf72))

## [0.1.35](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.34...server-v0.1.35) (2026-10-19)


### Features

* add pmon-auto-approver-agent, an LLM review of a rate reset ([236ef9e](https://github.com/ridi-oss/proxy-monster/commit/236ef9e9e468a41dd6f82f6f69a3e248294b808f))
* **analyzer:** one Engine per target and one canonical-name API ([6de539e](https://github.com/ridi-oss/proxy-monster/commit/6de539ef66fe875fabe1977d5374a68194ec248e))
* **analyzer:** redact literals in SQL ([3cc985a](https://github.com/ridi-oss/proxy-monster/commit/3cc985a3e71e9b53deb711e82d7794bde7622b2a))
* **cpgo:** append to the audit chain from Go ([393ee7a](https://github.com/ridi-oss/proxy-monster/commit/393ee7ad7781a1991df1c5edaff666a38a34cf60))
* **cpgo:** decide Cedar in Go with cedar-go ([b5ceb99](https://github.com/ridi-oss/proxy-monster/commit/b5ceb99491d2a2e8702f97c206ded91e924a9fce))
* **cpgo:** serve datasource create, edit and delete in Go ([13a4a79](https://github.com/ridi-oss/proxy-monster/commit/13a4a793968d61a1d8563dbb8c346bccb76a6fe4))
* **cpgo:** serve JIT access request writes in Go ([e718670](https://github.com/ridi-oss/proxy-monster/commit/e7186704ca332b4ee5ac26fc00325a87236d4725))
* **cpgo:** serve OIDC login and the IdP recheck in Go ([e6115c2](https://github.com/ridi-oss/proxy-monster/commit/e6115c2bf6d5c2ff90e0c174eaa923996904e695))
* **cpgo:** serve pmon's device login and daemon session in Go ([3089a94](https://github.com/ridi-oss/proxy-monster/commit/3089a94ebe437606ae04c48670168c85d93c835c))
* **cpgo:** serve role, assignment and mask function writes in Go ([8bfcd03](https://github.com/ridi-oss/proxy-monster/commit/8bfcd03c1bb0993d4f5f3f5aff23aeb98e746bdc))
* **cpgo:** serve the access request and grant lists in Go ([871126e](https://github.com/ridi-oss/proxy-monster/commit/871126ea7edf764d45a0391a213b4835f546bc56))
* **cpgo:** serve the admin list and permission routes in Go ([3214512](https://github.com/ridi-oss/proxy-monster/commit/3214512fc28246b33d17afa8b2701fe07dc69d05))
* **cpgo:** serve the caller's own approval list in Go ([0fa90f6](https://github.com/ridi-oss/proxy-monster/commit/0fa90f6b362f14d5d2941e146cf6754e64eca7d3))
* **cpgo:** serve the Cedar policy writes in Go ([5e4556d](https://github.com/ridi-oss/proxy-monster/commit/5e4556da9aa8ed0eb4c51b91e2db3e8321b9e17d))
* **cpgo:** serve the datasource list in Go ([d7dc012](https://github.com/ridi-oss/proxy-monster/commit/d7dc012ed1d177c55f98d01c1eb4fb89188b2a25))
* **cpgo:** serve the datasource row and its wire cert in Go ([522fb0d](https://github.com/ridi-oss/proxy-monster/commit/522fb0d996e4c9afefc9e35cd3dcd7765387d55b))
* **cpgo:** serve the web-session routes in Go ([6e65558](https://github.com/ridi-oss/proxy-monster/commit/6e655580fb5affa9fc57d3301318b0a2e733e4fe))
* **cpgo:** serve the wire-token routes in Go ([e7ac3a7](https://github.com/ridi-oss/proxy-monster/commit/e7ac3a722a70c2733349f98ab7fa8ef2633085d4))
* **cpgo:** serve user and group admin in Go ([ca5bca9](https://github.com/ridi-oss/proxy-monster/commit/ca5bca937b7fc911e012ae7e2319c34c96c9b46b))
* **pmon/tray:** Reconnect a remote from the menu and Settings ([604a07e](https://github.com/ridi-oss/proxy-monster/commit/604a07eef58b02d7192d2f88b0871a9459c988d6))
* **pmon:** reconnect a remote now, and never cut off a pending ssh ([c30e342](https://github.com/ridi-oss/proxy-monster/commit/c30e342d2834df7f28db0d5021c5bcf2a561a6aa))
* raise a spent rate with a boost role ([64a6a6c](https://github.com/ridi-oss/proxy-monster/commit/64a6a6c81248d5833d641b24d3b6e7b1b143567f))
* remove rate resets ([4050bc5](https://github.com/ridi-oss/proxy-monster/commit/4050bc5ad882fd114493b29b2e5978260b1b8261))


### Bug Fixes

* **cpgo:** deliver the policies-changed signal even if the client leaves ([83e22d9](https://github.com/ridi-oss/proxy-monster/commit/83e22d96f69e6de38d71e161ebd6f74afe37f416))
* **cpgo:** reject trailing body data and keep error params unescaped ([ad81efd](https://github.com/ridi-oss/proxy-monster/commit/ad81efdad6a19dae638b72a86d50d5232a79e3cf))
* **cpgo:** take write bodies only as application/json ([c3a1d2c](https://github.com/ridi-oss/proxy-monster/commit/c3a1d2c48c61ba69921eeb55a6c9d466b5dae7a9))


### Refactoring

* **analyzer:** call the per-statement analyzer an analyzer ([a64d5cc](https://github.com/ridi-oss/proxy-monster/commit/a64d5cc708f46cba53698f6c41d3e516d74ec421))
* **analyzer:** move the probe into analyzer/engines ([a026312](https://github.com/ridi-oss/proxy-monster/commit/a026312f65dc31a00b992e47e9c71a3acaa6f040))
* **analyzer:** one file per engine ([d57e7ec](https://github.com/ridi-oss/proxy-monster/commit/d57e7ecaad15107ee3b427d8ae205f350cd7d313))
* **control-plane:** send the reported datasource and let the analyzer refuse ([8d71586](https://github.com/ridi-oss/proxy-monster/commit/8d715860d59341d60103101ab2c7e8d9ab0916a6))
* **cpgo:** answer every route error one way, with a named code ([0091743](https://github.com/ridi-oss/proxy-monster/commit/00917436bfa69f01fc786bce8be4a9af3badd41c))
* **cpgo:** give each route area its own package ([2bacac3](https://github.com/ridi-oss/proxy-monster/commit/2bacac3b26fd239584e007db5cdadc1170d7b77c))
* **goproxy:** hold *engines.Engine instead of its own Dialect ([4911860](https://github.com/ridi-oss/proxy-monster/commit/4911860759df74024b67e7abb9f176c71440034d))


### Build & Dependencies

* **cpgo:** generate cp-go's store queries with sqlc ([c331e7d](https://github.com/ridi-oss/proxy-monster/commit/c331e7d6df0f7e74d9efcc1f54ceee4eb85ce6b4))


### Documentation

* bump the Homebrew tap after a pmon release ([d7b77fa](https://github.com/ridi-oss/proxy-monster/commit/d7b77fac4cbb94105a6db24c1ac3e7adec9a9a6d))
* **cpgo:** say why WriteJSON matches Kotlin's bytes ([26407f1](https://github.com/ridi-oss/proxy-monster/commit/26407f16f828814faa7f94d4c5739c7e2e3db890))
* point the HTTP gate map at the routes cp-go serves ([5b0a4dc](https://github.com/ridi-oss/proxy-monster/commit/5b0a4dce79cf3a854d4c183919f0e58ee5ee9924))
* the first PM_SLACK_CHANNELS entry a datasource matches picks the channel ([1e436ba](https://github.com/ridi-oss/proxy-monster/commit/1e436baac7ff0a40a159a7f42de4b9933c5254a5))

## [0.1.34](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.33...server-v0.1.34) (2026-10-15)


### Features

* a participant's @-mention in a Slack thread adds a CC ([e011ad4](https://github.com/ridi-oss/proxy-monster/commit/e011ad492dcdfab3b893522b7f593dde79708744))
* comments, CCs, timeline and close for role and rate-reset requests ([1e61bac](https://github.com/ridi-oss/proxy-monster/commit/1e61bac5a097f95314ae020ae73e598c10dc186c))
* comments, LGTM, CCs and a timeline on query requests ([3f0a14b](https://github.com/ridi-oss/proxy-monster/commit/3f0a14bd5be775634702639144ae442deea7648d))
* **cpgo:** act as the GitHub App in Go ([7b959a3](https://github.com/ridi-oss/proxy-monster/commit/7b959a3b863a7b746ce0f20de1779c20fa47ae4c))
* **cpgo:** let Kotlin call Go over a loopback gRPC bridge ([fa6e082](https://github.com/ridi-oss/proxy-monster/commit/fa6e082fa7c1f137a1632ee2f61dabbff2160187))
* list query requests the caller took part in ([10d5978](https://github.com/ridi-oss/proxy-monster/commit/10d59784bffa179a3be22d2bb2a62cde4697f719))
* post query requests to Slack channels, with a per-user Review modal ([7e424c1](https://github.com/ridi-oss/proxy-monster/commit/7e424c14b48a4ca6b52140d762f2a06c6d6b0198))
* separate approve from run, and let the requester run ([ae4b287](https://github.com/ridi-oss/proxy-monster/commit/ae4b28774f8408212f7f919d99f0145364b1dc47))
* Slack notifications for role and rate-reset requests ([c3c84e8](https://github.com/ridi-oss/proxy-monster/commit/c3c84e8db2f8f9716929e9509b059671f25e9085))
* Slack thread replies become comments, and the timeline reaches every thread ([f2fe559](https://github.com/ridi-oss/proxy-monster/commit/f2fe559e024f84cfdcb8da73eec34b9e126835ba))


### Bug Fixes

* **web:** show a query request that is not in the workflows list ([5e7baf9](https://github.com/ridi-oss/proxy-monster/commit/5e7baf9b401ab61134699658370007428f9d7d40))


### Refactoring

* **control-plane:** reach the GitHub App through the Go bridge ([9129579](https://github.com/ridi-oss/proxy-monster/commit/912957999cc0240d085ec10748ec92314b3e1ab9))


### Documentation

* write new control-plane code in Go, and reach Go from Kotlin over gRPC ([68ec648](https://github.com/ridi-oss/proxy-monster/commit/68ec648b5b653a812610fca6162b9a4d6b040832))

## [0.1.33](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.32...server-v0.1.33) (2026-10-14)


### Features

* **control-plane:** ask the proxy to check target syntax before an unanalyzable deny ([7934ca1](https://github.com/ridi-oss/proxy-monster/commit/7934ca1b69a8f8206af389482da45baba2882576))
* **control-plane:** copy declared id_token claims onto the Cedar User ([a96ca9e](https://github.com/ridi-oss/proxy-monster/commit/a96ca9e9c510e5eb7a6283cb59c5d0bbacbcda84))
* **cpgo:** join the tailnet with tsnet ([fd91878](https://github.com/ridi-oss/proxy-monster/commit/fd9187873145d6d0bf710921a3ee7bf879f62682))
* **cpgo:** send the console's web paths to web when PM_WEB_URL is set ([0435678](https://github.com/ridi-oss/proxy-monster/commit/043567816d654606fb3c77606b0a574c8d0a4154))
* **cpgo:** serve the console on the tailnet ([bec822c](https://github.com/ridi-oss/proxy-monster/commit/bec822c10db2da574f8b4975926644d147caf7b3))
* **goproxy:** accept relayed clients on an optional PROXY protocol port ([610f750](https://github.com/ridi-oss/proxy-monster/commit/610f750a93272050652000c3f5227cea6ac9991b))
* **goproxy:** forward a target syntax error in place of an unanalyzable deny ([eb83951](https://github.com/ridi-oss/proxy-monster/commit/eb83951ddab61b31119e79582f696a582c9f98e6))
* **pmon:** reach a remote daemon without pmon on the remote's PATH ([346c862](https://github.com/ridi-oss/proxy-monster/commit/346c86295115b5907e4be021254ac446d864481a))
* **proto:** add Verdict.check_target_syntax ([d8b0433](https://github.com/ridi-oss/proxy-monster/commit/d8b04339c6ddb38cf421c57a29f6e3a5fc534ff7))
* record a target-rejected unanalyzable statement as an errored ALLOW ([0f3ff43](https://github.com/ridi-oss/proxy-monster/commit/0f3ff43b2b3dd42acdb9334ead97393251057357))
* **tray:** manage remotes in Settings, and notify when one drops ([5e95341](https://github.com/ridi-oss/proxy-monster/commit/5e95341ab0f18c049fb6940433194a575781d590))


### Bug Fixes

* **analyzer:** relay a sourceless SELECT whose column cannot be resolved ([aadcd72](https://github.com/ridi-oss/proxy-monster/commit/aadcd72872e829f1f71c85b32d9c1f04482c5276))
* **control-plane:** raise the container heap cap and exit on OOM ([b697438](https://github.com/ridi-oss/proxy-monster/commit/b697438c436fe6328d14662a87872f3f63f549d9))
* **goproxy:** keep the OK packet's info field length-prefixed for MySQL clients ([b9976a4](https://github.com/ridi-oss/proxy-monster/commit/b9976a41ba5d876dce7a51744c992c5be55e9a80))
* **goproxy:** send a target syntax error unredacted ([4f49ad6](https://github.com/ridi-oss/proxy-monster/commit/4f49ad67cc23baad7ee5069a9f947501764a9cf7))
* **pmon:** read a stopped default daemon beside others as not running ([f84d9d4](https://github.com/ridi-oss/proxy-monster/commit/f84d9d428c7d193cc382917378dddc9cd6d3f764))


### Reverts

* **analyzer:** drop the sourceless SELECT relay rule ([e837677](https://github.com/ridi-oss/proxy-monster/commit/e8376779a21c3835d5facdfe798ee3f37f775e19))


### Build & Dependencies

* **control-plane:** set JVM defaults through JDK_JAVA_OPTIONS ([ddaa4e0](https://github.com/ridi-oss/proxy-monster/commit/ddaa4e063cb67220f6f9e7fc14f4f459dddc69cb))


### Documentation

* describe the target syntax check on an unanalyzable deny ([cb54104](https://github.com/ridi-oss/proxy-monster/commit/cb54104f5f306e243746fe48bd9c7b0209c13792))
* **pmon:** remotes and --remote ([bebc6f2](https://github.com/ridi-oss/proxy-monster/commit/bebc6f264ae24cee136266f66a39161b1284084b))
* put the console on a tailnet with cp-go ([8db4e5b](https://github.com/ridi-oss/proxy-monster/commit/8db4e5bdb2985b741ea2b94ac81c256db4438f57))
* state what a target syntax error can carry ([892a06a](https://github.com/ridi-oss/proxy-monster/commit/892a06ad356927c479e094b7d042d3aecf9d4a2b))

## [0.1.32](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.31...server-v0.1.32) (2026-10-13)


### Features

* **control-plane:** add a GitHub source adapter ([98fa818](https://github.com/ridi-oss/proxy-monster/commit/98fa81844a516a0ba2a9c9e6fb742e8e390f8424))
* **control-plane:** exchange CI OIDC tokens for a workload principal ([82afcd8](https://github.com/ridi-oss/proxy-monster/commit/82afcd8a4cfa0aeeab7c0b9a3b8aa79c3c6611bb))
* **control-plane:** give users their groups in Cedar ([69d3030](https://github.com/ridi-oss/proxy-monster/commit/69d303023e53d2d82c321c12479b4fb71c7c68a9))
* **control-plane:** let a requester edit a query request before it runs ([08f1082](https://github.com/ridi-oss/proxy-monster/commit/08f1082a1863246dd255f62cb3391efc84502b2c))
* **control-plane:** let an admin force a GitHub request past the scope checks ([7239100](https://github.com/ridi-oss/proxy-monster/commit/7239100ad58741d0fb550c2b098e5acde07ef120))
* **control-plane:** run reviewed SQL from GitHub pull requests ([09f1cbe](https://github.com/ridi-oss/proxy-monster/commit/09f1cbe2690f7148b090922cab06ed5f0d965b9c))
* **control-plane:** serialize requests by scope ([474c16a](https://github.com/ridi-oss/proxy-monster/commit/474c16abbcaf1a37585065d452b60456c2649195))
* **proxy:** open a run's target connection in its default schema ([31b2f54](https://github.com/ridi-oss/proxy-monster/commit/31b2f548739b0eb7bb0f74dd5ff9eee26dc12e75))
* **sql-action:** file SQL requests from GitHub Actions ([158ef65](https://github.com/ridi-oss/proxy-monster/commit/158ef650ba9c3fc3f401202927e4b3bad1df1457))
* **web:** show GitHub requests and approve them without running ([bb1cfeb](https://github.com/ridi-oss/proxy-monster/commit/bb1cfebd1715320a320b3b1c934ad9b11d06a123))


### Bug Fixes

* **analyzer:** bump sqlglot-go to v0.37.4 ([ae83ff4](https://github.com/ridi-oss/proxy-monster/commit/ae83ff4697089d13370418710668927d604a57fc))
* **pmon:** report the release's version ([3185266](https://github.com/ridi-oss/proxy-monster/commit/3185266fc2e93092f0ce6f5a0e80e2d972e299f8))


### Refactoring

* **control-plane:** name the query request DTOs after the query request ([3aa4013](https://github.com/ridi-oss/proxy-monster/commit/3aa401347b9fdb0ab94dbfe3369b100d641a1bd5))


### Documentation

* **guides:** recover a failed SQL run from GitHub ([768202a](https://github.com/ridi-oss/proxy-monster/commit/768202a38751d9224f24c9b06622d9f360f73d6c))
* propose driving a remote pmon daemon over SSH ([cc83518](https://github.com/ridi-oss/proxy-monster/commit/cc83518af84afd7b42e5595f997a5c6494010e0e))
* propose running reviewed SQL files from GitHub ([fe5a7b6](https://github.com/ridi-oss/proxy-monster/commit/fe5a7b69b3f46880e02d086b5724a390fa4b8523))

## [0.1.31](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.30...server-v0.1.31) (2026-10-12)


### Features

* **control-plane:** add PM_BIND_HOST for the HTTP and gRPC listeners ([cbc31dd](https://github.com/ridi-oss/proxy-monster/commit/cbc31dd57ab3e39d74c88206473f3eeabe809096))
* **control-plane:** publish the instance name and version ([c1efd96](https://github.com/ridi-oss/proxy-monster/commit/c1efd96dc7dc0f5bd32a29dd502e60e0c47a854e))
* **control-plane:** tell agents the server version ([1ddf632](https://github.com/ridi-oss/proxy-monster/commit/1ddf632e4cdf8d983c773cbb65d67539193c2561))
* **cpgo:** add the control-plane front door ([4d2dced](https://github.com/ridi-oss/proxy-monster/commit/4d2dced033ac81cce63408b05babf242990863c6))
* **cpgo:** serve the audit routes in Go through a Kotlin authz bridge ([aba688d](https://github.com/ridi-oss/proxy-monster/commit/aba688dc998336f7166b2b02894b565a983f068a))
* **cpgo:** serve the locale and query-history routes in Go ([06b2163](https://github.com/ridi-oss/proxy-monster/commit/06b2163d8d1572370d5934abf6e92e9044a10c74))
* **pmon:** choose the default server ([033c27a](https://github.com/ridi-oss/proxy-monster/commit/033c27aa8f9aad87834c08dabd7ae10d78ad2548))
* **pmon:** name a server after its instance ([1b4385c](https://github.com/ridi-oss/proxy-monster/commit/1b4385c454b2816c1c94bcf3612663802cc32e78))
* **pmon:** pmon mcp --install and --uninstall ([1dc5c5c](https://github.com/ridi-oss/proxy-monster/commit/1dc5c5ccf2d96a5dae5ffd5c068e5af8af597429))
* **pmon:** replace a server's https MCP entry with pmon's relay ([c65b8e7](https://github.com/ridi-oss/proxy-monster/commit/c65b8e7d14fd267bf87319afd5aee3458d7cb39e))
* **proxy:** pass schema names through in database errors ([31bd3d7](https://github.com/ridi-oss/proxy-monster/commit/31bd3d7ced3d16233965e9cda24d3c59e7c6ca88))


### Bug Fixes

* **analyzer:** bump sqlglot-go to v0.37.3 ([8221cfd](https://github.com/ridi-oss/proxy-monster/commit/8221cfd3a3e8455d346482170846feac11d169be))
* **analyzer:** classify PostgreSQL COMMENT ON as the matching ALTER ([7c11a1b](https://github.com/ridi-oss/proxy-monster/commit/7c11a1b18592f5b7df14350d352ae941ea32a084))
* **devenv:** grant the sample MySQL user mysql.func, as the smoke stack does ([ccf17b7](https://github.com/ridi-oss/proxy-monster/commit/ccf17b79556c706cc78f72a7c3c7c91fcdf51595))
* **proxy:** strip the MySQL routine-comment error ([06f55d5](https://github.com/ridi-oss/proxy-monster/commit/06f55d5acf15f472cb2140095f2ccd5049f31007))


### Build & Dependencies

* **control-plane:** run the control plane behind cp-go ([cb0907b](https://github.com/ridi-oss/proxy-monster/commit/cb0907b4abbb4792c56e3f20b8d8914de389bb8c))
* parallel test forks, test sharding, explicit heaps, no cached tests in CI ([9c9354c](https://github.com/ridi-oss/proxy-monster/commit/9c9354c586250a76c628734413c5b408a6716438))
* **tray:** per-user MSI for Windows ([e80f419](https://github.com/ridi-oss/proxy-monster/commit/e80f419f51e5b25ff0dad5ece595735acf90b8fe))


### Documentation

* add the control-plane Go migration plan ([c993c81](https://github.com/ridi-oss/proxy-monster/commit/c993c815c31f4aea92be6da1abce8ae22cad3b06))
* mark cp-go phase 0 done ([b9d42fc](https://github.com/ridi-oss/proxy-monster/commit/b9d42fc8fa1ac6ac1d0b6e8c4b571a0b81c02f23))
* mark cp-go phase 2 done ([ff9a369](https://github.com/ridi-oss/proxy-monster/commit/ff9a369708189818eb041c9a6b5319a606e3bdd0))
* reorder cp-go phases so login follows admin CRUD ([c03e0ac](https://github.com/ridi-oss/proxy-monster/commit/c03e0ac5ef87eeffd53de90173f55d39736d4075))

## [0.1.30](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.29...server-v0.1.30) (2026-10-08)


### Features

* **analyzer:** mark a batch statement that follows an empty one ([bf5c8bd](https://github.com/ridi-oss/proxy-monster/commit/bf5c8bdb0096309fb4744f58093f18720ef795cb))
* **analyzer:** mark statements that may control the transaction in a batch ([fea8461](https://github.com/ridi-oss/proxy-monster/commit/fea8461b6ac8f314767b74dbe5df3fdcb9f96fb1))
* **mysqlproxy:** run a multi-statement query statement by statement ([eb1deb2](https://github.com/ridi-oss/proxy-monster/commit/eb1deb2cca49968695a02105f3e4bb5482420434))
* **pgproxy:** run a multi-statement simple query statement by statement ([7d386eb](https://github.com/ridi-oss/proxy-monster/commit/7d386eb9a7413e7255351d26daef24ca9b01391f))
* **web:** download Proxy Monster Desktop's current installer ([e3e3bc5](https://github.com/ridi-oss/proxy-monster/commit/e3e3bc58889bbeb54a431b0d75e34954303a16d9))
* **web:** open Proxy Monster Desktop from the Connect page ([20c4cd6](https://github.com/ridi-oss/proxy-monster/commit/20c4cd6d3ca303d5a7aa52809bcdceae0b32cb0e))

## [0.1.29](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.28...server-v0.1.29) (2026-10-07)


### Features

* **auth:** pmon device logins carry scopes, extra ones for a limited window ([d65af7a](https://github.com/ridi-oss/proxy-monster/commit/d65af7a728647fbd3b694caa7a1e663876f92267))
* **auth:** trade a pmon session for a short-lived MCP token ([8b7397c](https://github.com/ridi-oss/proxy-monster/commit/8b7397cce013dc016526f9c3790906a0d1ec8ce3))
* **control-plane:** flag system-schema columns in the catalog browse ([d09d4df](https://github.com/ridi-oss/proxy-monster/commit/d09d4df307a4a5522e3274a6d19192ea5b2124b9))
* **editor:** report and set each editor session's namespace ([2c3430f](https://github.com/ridi-oss/proxy-monster/commit/2c3430f2776af529d529dd9b7dd13f33f6e8ad06))
* end a pmon login on the server at logout and at re-login ([91c14d8](https://github.com/ridi-oss/proxy-monster/commit/91c14d8a5a756ac2832e261ecb58085339e7eaad))
* get_pmon_guide and the connect page's pmon block ([3057674](https://github.com/ridi-oss/proxy-monster/commit/3057674dde6cef4231f277511ba7cf19a948e400))
* **mcp:** get_usage_guide and get_admin_guide serve docs/guides ([f5473f9](https://github.com/ridi-oss/proxy-monster/commit/f5473f98607e09031b4513b4833692623f0f03c5))
* **pmon:** `pmon login --scopes` and granted scopes in `pmon status` ([2a8b467](https://github.com/ridi-oss/proxy-monster/commit/2a8b4676963aba7730e9f885f96894bd1b8202f2))
* **pmon:** `pmon mcp`, a stdio MCP bridge over the pmon login ([ec17a79](https://github.com/ridi-oss/proxy-monster/commit/ec17a798a3bb874865704aa9e33cf9db46b12aa6))
* **web:** a column in the tree opens its table on the column, flashed ([b806d8c](https://github.com/ridi-oss/proxy-monster/commit/b806d8cddc8571683bc28159aba7739e2e4216b1))
* **web:** mark the session's search path in the schema tree and switch it ([e339ce7](https://github.com/ridi-oss/proxy-monster/commit/e339ce75b69f205edf05abee0d28baf7b5f157d5))
* **web:** name tree objects as SQL writes them ([84cfe44](https://github.com/ridi-oss/proxy-monster/commit/84cfe444a238d2fde92763a37ac7d374938322ff))
* **web:** rebuild the editor's schema explorer as a tree ([1d9afbf](https://github.com/ridi-oss/proxy-monster/commit/1d9afbf175764fed5f0546ed495d0df9ab32b544))
* **web:** show the datasource catalog's tables in the schema tree ([08f9d90](https://github.com/ridi-oss/proxy-monster/commit/08f9d90b58d179b65f730a46e32001ea903567bb))


### Bug Fixes

* **classification:** open PostgreSQL current_setting like SHOW &lt;guc&gt; ([e94bade](https://github.com/ridi-oss/proxy-monster/commit/e94bade9f3766479a4c93e7c93ce21ed22cf55f1))
* **mcp:** return the target DB error text from a failed run_query ([a9bdfd8](https://github.com/ridi-oss/proxy-monster/commit/a9bdfd8fa04cfbcac4144687103dfef0b35d5a84))
* **web:** clip long column types in the datasource catalog ([34269f4](https://github.com/ridi-oss/proxy-monster/commit/34269f4de70735b55ce99c1a0e328e8ddf52d837))
* **web:** keep the editor's datasource when navigating back to it ([0b14c40](https://github.com/ridi-oss/proxy-monster/commit/0b14c40647506dc1bd31fcdd33c76320b8a329d5))


### Refactoring

* **mcp:** serve tool descriptions in English only ([c856a8d](https://github.com/ridi-oss/proxy-monster/commit/c856a8d2cba066b2802665542757985d8c3310ca))
* **pmon:** move the CLI and other pmon-only packages under internal/ ([4e82d86](https://github.com/ridi-oss/proxy-monster/commit/4e82d86ca2e51a6221f20be3bc911f629ce459b8))
* **pmon:** move the menu-bar app into pmon/tray ([427357f](https://github.com/ridi-oss/proxy-monster/commit/427357f8003b62c65be6d998ea7337c6185aef1f))


### Build & Dependencies

* **pmontray:** build a signed universal app, notarized zip and pkg ([ee3f0ca](https://github.com/ridi-oss/proxy-monster/commit/ee3f0caf2159cef61c86fa1e9cc8192680fc4098))
* **release:** fence the empty Release-As commit out of every train ([6dfe10f](https://github.com/ridi-oss/proxy-monster/commit/6dfe10fe32c9f1e6e5e7bac409fd5b93447b0341))


### Documentation

* add onboarding guides for developers and admins ([32b60e4](https://github.com/ridi-oss/proxy-monster/commit/32b60e4c8bb795d07699786098c3bd98b03a131e))

## [0.1.28](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.27...server-v0.1.28) (2026-10-01)


### Features

* **analyzer:** add the Athena engine and SQL submission ([7cfcf7d](https://github.com/ridi-oss/proxy-monster/commit/7cfcf7d698e7d0f87e9be9f32178da939df0887e))
* **analyzer:** emit catalog-qualified namespace candidates ([551f2eb](https://github.com/ridi-oss/proxy-monster/commit/551f2ebb9977195e64c234424e091e0b5fe69bb3))
* **analyzer:** resolve function calls against the catalog and fail closed ([7c19aeb](https://github.com/ridi-oss/proxy-monster/commit/7c19aeb13424adfbde126cfb6641cf64d38ec75e))
* **analyzer:** resolve PostgreSQL system columns as implicit catalog columns ([c171dcf](https://github.com/ridi-oss/proxy-monster/commit/c171dcfdca7eef72e9d1545df113b1eabf505040))
* authorize a metadata request without a SQL session ([cf5f9bd](https://github.com/ridi-oss/proxy-monster/commit/cf5f9bd998d5f1aec06e376874749fbbf562f13e))
* **catalog:** carry routines in the schema fragment ([e6a2db6](https://github.com/ridi-oss/proxy-monster/commit/e6a2db6036a1efcd160b0e71dd13eef1274763b3))
* **control-plane:** authorize provider-native requests with instructions ([a2fa18f](https://github.com/ridi-oss/proxy-monster/commit/a2fa18fb51fe4265211573741b4619925bfbd164))
* **control-plane:** count a rate per datasource ([b792be6](https://github.com/ridi-oss/proxy-monster/commit/b792be64c2094b3b06abb8b4c928e00c0676d2a2))
* **control-plane:** forward the function catalog ([9ad23c6](https://github.com/ridi-oss/proxy-monster/commit/9ad23c6601bb1c114f088634450b9e94c45e3c66))
* **control-plane:** GET /api/mcp/connect for the connect page ([8d653b9](https://github.com/ridi-oss/proxy-monster/commit/8d653b92c8850a794c92d7f4f3c0361112472ab9))
* **control-plane:** key the catalog by (catalog, schema), not schema alone ([0e93a9c](https://github.com/ridi-oss/proxy-monster/commit/0e93a9c8926d45bd453d97f429598b111eb4ff0b))
* **control-plane:** MCP access-request, grant, audit, history and self tools ([e2a849b](https://github.com/ridi-oss/proxy-monster/commit/e2a849b276ab2e75212d137c990241624968f17d))
* **control-plane:** MCP admin tools for groups, rates and datasources ([850974f](https://github.com/ridi-oss/proxy-monster/commit/850974fa72d9adce22c7806e144951e7e8887f06))
* **control-plane:** MCP initialize instructions name the instance ([7c45b4d](https://github.com/ridi-oss/proxy-monster/commit/7c45b4d51214e0a840daa429bb040220876474a2))
* **control-plane:** MCP query and approval tools ([fcfff3d](https://github.com/ridi-oss/proxy-monster/commit/fcfff3d9a2d9867cd7fa2e118012c4e54258e45d))
* **control-plane:** MCP token tools and the mcp:tokens scope ([91afbc1](https://github.com/ridi-oss/proxy-monster/commit/91afbc1d046ddeadf18cbd1ef0b3fd5adbb2c332))
* **control-plane:** page stored result views ([b832a5e](https://github.com/ridi-oss/proxy-monster/commit/b832a5e4d62e78a15fb02f079296f11a650408a7))
* **control-plane:** PM_INSTANCE_NAME and PM_INSTANCE_DESCRIPTION ([b0904cc](https://github.com/ridi-oss/proxy-monster/commit/b0904cc1019bc4db91180026e4ea44b4b6afcc50))
* **control-plane:** refresh the config catalog after DDL ([c10166f](https://github.com/ridi-oss/proxy-monster/commit/c10166fb4cc225096bf21485454b58a1d059dfce))
* **control-plane:** register the Athena engine and its request authorizer ([2d7dea2](https://github.com/ridi-oss/proxy-monster/commit/2d7dea2292830e6c384ce5c56e7e6e687e3c0c40))
* **control-plane:** report the server release as the MCP server version ([a5be660](https://github.com/ridi-oss/proxy-monster/commit/a5be66059e7388e502c7594635bb1c1d8905454f))
* decide Athena SQL through the control plane ([62c8c4e](https://github.com/ridi-oss/proxy-monster/commit/62c8c4e5c04eb3b76159d9c380c6383b33c7b876))
* **goproxy:** add the Athena enforcement-context cache ([5273f6a](https://github.com/ridi-oss/proxy-monster/commit/5273f6ab2ba1951cf8974f3dfea52e5857821d6e))
* **goproxy:** add the Athena JSON envelope, forwarder, and result masking ([7aa0728](https://github.com/ridi-oss/proxy-monster/commit/7aa0728acf56bb23a0c7259eada0199c0b3925f1))
* **goproxy:** carry the connection's catalog through every catalog fact ([a83b04f](https://github.com/ridi-oss/proxy-monster/commit/a83b04f28b9d0931fa365872aecf49f559b2b09d))
* **goproxy:** configure an Athena target and read its catalog ([9e1e555](https://github.com/ridi-oss/proxy-monster/commit/9e1e555421c1109d12b2c13320abf2dd2755fbdd))
* **goproxy:** decide and submit Athena SQL, natively and from the editor ([fbd9caa](https://github.com/ridi-oss/proxy-monster/commit/fbd9caaa2b9728df1ccdd1b4bdfa4298fb1e2838))
* **goproxy:** serve the Athena API through the forwarding provider ([6035769](https://github.com/ridi-oss/proxy-monster/commit/6035769fb17e975ef578596f6f774b945e705abb))
* **goproxy:** TLS to the target DB ([dcc71cd](https://github.com/ridi-oss/proxy-monster/commit/dcc71cd247b0cbfb63c737dae88704ec21580321))
* let a proxy publish nonsecret connection metadata at Register ([c59a78e](https://github.com/ridi-oss/proxy-monster/commit/c59a78e1a5e4e1f988328f9a8f7007e90e003a98))
* PM_DATASOURCE_DESCRIPTION reaches the control plane ([9666832](https://github.com/ridi-oss/proxy-monster/commit/9666832d517c3d67a3f397e315a281de77d0955e))
* **pmon:** add server commands and a server argument to the CLI ([145c0c3](https://github.com/ridi-oss/proxy-monster/commit/145c0c38b46c37ae92bea33aa17f32869c9a5f5d))
* **pmon:** broker PostgreSQL connections ([d9303df](https://github.com/ridi-oss/proxy-monster/commit/d9303df11e8d4101d0e1368a860ae532a6f0fd23))
* require the catalog on every catalog fact on the wire ([590cdc0](https://github.com/ridi-oss/proxy-monster/commit/590cdc0a6eb40924642f3cbc93b7e2dea22d57b9))
* **smoke:** drive the console in a real browser ([34b3e09](https://github.com/ridi-oss/proxy-monster/commit/34b3e09294656d4280b3ce0f6c9627a34bc9ca5b))
* **smoke:** end-to-end smoke harness (mise run smoke) ([b2c826a](https://github.com/ridi-oss/proxy-monster/commit/b2c826ac3c57da483423349e08faf84acd5df1c8))
* **web:** Connect an agent page ([ce66763](https://github.com/ridi-oss/proxy-monster/commit/ce66763c1e35e1989e326a129a86f734af688a9f))
* **web:** show the catalog on every table identity ([df1ea16](https://github.com/ridi-oss/proxy-monster/commit/df1ea168c26d50376c9146016380543babde27f3))


### Bug Fixes

* **control-plane:** never save a result without its execution decision ([1208f8a](https://github.com/ridi-oss/proxy-monster/commit/1208f8a438de1276e84a10c187429227c4e99204))
* **control-plane:** refuse an approval result view with no execution decision to charge ([3b8170c](https://github.com/ridi-oss/proxy-monster/commit/3b8170c5303ddbff392f1046b8f5645ba790163d))
* **control-plane:** view an editor result against its open session's catalog ([6de3c40](https://github.com/ridi-oss/proxy-monster/commit/6de3c40fc2ac9aecc9265991842e029a85eb4e1c))
* **postgres:** classify exact system columns ([d86bb42](https://github.com/ridi-oss/proxy-monster/commit/d86bb42f1fef1f04626fb63654077211daf90fb6))
* **postgres:** redact catalog option columns ([fb02adb](https://github.com/ridi-oss/proxy-monster/commit/fb02adb43f2ba2e78f18b813d48de92d59b8ee43))
* **postgres:** trust an xid cast only when it resolves to pg_catalog.xid ([e076747](https://github.com/ridi-oss/proxy-monster/commit/e0767474ec6eee95254734311caa4b8b62a43da5))
* **smoke:** send the required catalog on the seed classification ([48297c2](https://github.com/ridi-oss/proxy-monster/commit/48297c271e165def74e5ec96c2abb905c9b58035))


### Refactoring

* **analyzer:** let an engine own its namespace and catalog rules ([1f1c814](https://github.com/ridi-oss/proxy-monster/commit/1f1c8144460e51a0d061be44f47f1124adfcbfec))
* **control-plane:** describe each engine in one EngineDefinition ([dd40e69](https://github.com/ridi-oss/proxy-monster/commit/dd40e693ff2de56de48ab71f1f1e07cd000aa243))
* **control-plane:** extract AccessService ([b143bae](https://github.com/ridi-oss/proxy-monster/commit/b143baed27c477c52f2c31e8679b863e6d3e4697))
* **control-plane:** extract ApprovalService from the approval routes ([de450a6](https://github.com/ridi-oss/proxy-monster/commit/de450a6fa431fc0cc28378705b50d3f628c097a3))
* **control-plane:** extract AuditService ([286f89c](https://github.com/ridi-oss/proxy-monster/commit/286f89cb068759f3cbba32e50d5e65b8d1e98287))
* **control-plane:** extract EditorTaskService from the editor routes ([ae75ce4](https://github.com/ridi-oss/proxy-monster/commit/ae75ce42e5c0c59626ece184e886792352488373))
* **control-plane:** extract TokenService ([be29e3f](https://github.com/ridi-oss/proxy-monster/commit/be29e3fed0c3cc98dd9b710c2158480e52f8ccc5))
* **control-plane:** move datasource admin logic into DatasourceManagementService ([daaf614](https://github.com/ridi-oss/proxy-monster/commit/daaf6140d6c74d0003545e1c4e8696ccddbe4d0a))
* **goproxy:** a Provider opens a Db that owns its target ([ae984e6](https://github.com/ridi-oss/proxy-monster/commit/ae984e63410a05921c9b8ad3c759c909279d9ae0))
* **goproxy:** QueryEngine decides from callbacks alone, without a Db ([40ffb92](https://github.com/ridi-oss/proxy-monster/commit/40ffb9296c951d99049a3995e5af455ce3dcde04))
* **proto:** name every catalog object with one ObjectRef ([22b3c84](https://github.com/ridi-oss/proxy-monster/commit/22b3c8482efa446f1250db23393628e4c8dc1c31))


### Build & Dependencies

* **analyzer:** adopt sqlglot-go v0.37.2 ([666c998](https://github.com/ridi-oss/proxy-monster/commit/666c998f7ef821852f5d7b757e4d5803a9044fe0))
* **proto:** add catalog identity and metadata authorization to the wire contract ([494063c](https://github.com/ridi-oss/proxy-monster/commit/494063c82306abf5f5794debc41acd2b1a6e0ef5))
* **proto:** add the Athena analyzer contract ([2de3784](https://github.com/ridi-oss/proxy-monster/commit/2de3784fdfb9cb5bcc05a6588908004c76ab72a2))


### Documentation

* **agents:** never force a release with an empty Release-As commit ([d24f7af](https://github.com/ridi-oss/proxy-monster/commit/d24f7af04cd62f2e494c107b2000664e0b37f3b5))
* instance identity, datasource descriptions, and the connect page ([6c5d8f5](https://github.com/ridi-oss/proxy-monster/commit/6c5d8f50906d29bae59a4b14937ff42d93be455c))
* MCP console-parity tools ([cd59232](https://github.com/ridi-oss/proxy-monster/commit/cd592325909f1f56cb9c066f0008c950f9bfb12a))
* MCP query and approval tools ([9846ccb](https://github.com/ridi-oss/proxy-monster/commit/9846ccb37954ca610eeb834d7e6efd829f955125))
* record the Athena limitations and follow-ups ([cae1546](https://github.com/ridi-oss/proxy-monster/commit/cae15462e677389443af96dda3a5e14bf210cdb0))

## [0.1.27](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.26...server-v0.1.27) (2026-09-18)


### Features

* **web:** file a rate-reset request from the Workflows page ([3b4034e](https://github.com/ridi-oss/proxy-monster/commit/3b4034e9c48e3488407226e5209fc1af12a0fde0))


### Bug Fixes

* **web:** a rate denial's result header offers the reset, not approval or access ([fe91c08](https://github.com/ridi-oss/proxy-monster/commit/fe91c08a23f624d73638996681127178e66024f3))

## [0.1.26](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.25...server-v0.1.26) (2026-09-16)


### Features

* **analyzer:** emit the columns a statement returns ([92fca9a](https://github.com/ridi-oss/proxy-monster/commit/92fca9afba2f2931f4a940f0acf2571d9ea26064))
* **catalog:** introspect and store the function inventory ([#309](https://github.com/ridi-oss/proxy-monster/issues/309)) ([6dfac30](https://github.com/ridi-oss/proxy-monster/commit/6dfac304b7463c81cd6c57c589c8c02f42eb5c47))
* **control-plane:** a stored result view applies the viewer's own caps ([d0fb77d](https://github.com/ridi-oss/proxy-monster/commit/d0fb77d2ba0624af1a1773c9e218d85f9276f165))
* **control-plane:** deny a read whose [@cap](https://github.com/cap) rate window is spent ([6729a3c](https://github.com/ridi-oss/proxy-monster/commit/6729a3cc549f66c90aa1bc36d7839c23989347e3))
* **control-plane:** reset a principal's spent rate by admin or approval ([e8d6bf0](https://github.com/ridi-oss/proxy-monster/commit/e8d6bf0f7b37f6ed0355f66b22131d51b512e283))
* **goproxy:** observe PostgreSQL function and type visibility at Bind ([#312](https://github.com/ridi-oss/proxy-monster/issues/312)) ([46469aa](https://github.com/ridi-oss/proxy-monster/commit/46469aa4d98d829f637236060a6e626dababdab1))
* **mysqlproxy:** enforce result caps and keep the session ([967353a](https://github.com/ridi-oss/proxy-monster/commit/967353ab1ebccdf8800c2c36630e0405d72850d5))
* **pgproxy:** enforce result caps in both wire protocols ([caa9baa](https://github.com/ridi-oss/proxy-monster/commit/caa9baac05c257edec1230ba09ec37286ee2b9b1))
* **run:** narrow a run to the verdict cap and report the truncation ([3040f8a](https://github.com/ridi-oss/proxy-monster/commit/3040f8a9cff9ad2c93a150936c44ca31d0ab1963))
* verdicts carry the result cap the result.cap policies annotate ([8b72210](https://github.com/ridi-oss/proxy-monster/commit/8b7221016445f28498a752d81325f446dd07641c))
* **web:** label a capped result ([31e8ede](https://github.com/ridi-oss/proxy-monster/commit/31e8ede88ef89d8cd13d18cc431044588f38d099))


### Bug Fixes

* **goproxy:** queue a run query that races the previous statement's completion ([#311](https://github.com/ridi-oss/proxy-monster/issues/311)) ([12a505a](https://github.com/ridi-oss/proxy-monster/commit/12a505a0bd73fb0ccd2dc44958a7b033ed6bf134))


### Refactoring

* **catalog:** store the pushed catalog as one snapshot ([#308](https://github.com/ridi-oss/proxy-monster/issues/308)) ([50c0c87](https://github.com/ridi-oss/proxy-monster/commit/50c0c87b7082fe4ca92e01425c7377b9e9ae41ec))
* **control-plane:** name the datasource column list once ([9bb6e15](https://github.com/ridi-oss/proxy-monster/commit/9bb6e158132341eae65b92bc72774a82d81ff8de))
* **proto:** carry the session observation as one message ([#324](https://github.com/ridi-oss/proxy-monster/issues/324)) ([afb5ab9](https://github.com/ridi-oss/proxy-monster/commit/afb5ab9693e950057457193b5a0917f694fe4c86))
* **proto:** share one Column and CatalogSnapshot across every catalog boundary ([#305](https://github.com/ridi-oss/proxy-monster/issues/305)) ([701b26e](https://github.com/ridi-oss/proxy-monster/commit/701b26e4fddc134d4efe7f106d8322e29b1bf2b1))


### Build & Dependencies

* **proto:** add the shared function-catalog contract ([#307](https://github.com/ridi-oss/proxy-monster/issues/307)) ([be9def3](https://github.com/ridi-oss/proxy-monster/commit/be9def3d9e0f7f0e72d26e791f91cd2a95e2b40f))


### Documentation

* propose Athena API support ([#314](https://github.com/ridi-oss/proxy-monster/issues/314)) ([6b7600a](https://github.com/ridi-oss/proxy-monster/commit/6b7600a0f3362a58a74c42b10122030ebf44da17))
* result caps design ([c201d84](https://github.com/ridi-oss/proxy-monster/commit/c201d8422cb36e596fc6ee0c2cfa5a11e57608aa))

## [0.1.25](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.24...server-v0.1.25) (2026-09-07)


### Bug Fixes

* **analyzer:** support NATURAL JOIN lineage ([#295](https://github.com/ridi-oss/proxy-monster/issues/295)) ([0b51fc0](https://github.com/ridi-oss/proxy-monster/commit/0b51fc0d31f42f5b6c47594bd7d08d64e5666993))
* **mysqlproxy:** allow MariaDB's default NO_AUTO_CREATE_USER sql_mode flag ([#298](https://github.com/ridi-oss/proxy-monster/issues/298)) ([072c196](https://github.com/ridi-oss/proxy-monster/commit/072c19635318ba8f63fe43304573937cd2bb6a9b)), closes [#297](https://github.com/ridi-oss/proxy-monster/issues/297)

## [0.1.24](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.23...server-v0.1.24) (2026-09-02)


### Features

* **analyzer:** split a multi-statement batch at statement boundaries ([#278](https://github.com/ridi-oss/proxy-monster/issues/278)) ([ec81e29](https://github.com/ridi-oss/proxy-monster/commit/ec81e2925a014ba244bb043b22721e935d7b74ff))
* **control-plane:** accept a workflow request of several statements ([#287](https://github.com/ridi-oss/proxy-monster/issues/287)) ([4374ebd](https://github.com/ridi-oss/proxy-monster/commit/4374ebd537e95249382273eb8c43c92ee50405c9))
* **control-plane:** run a task's statements in order on one connection ([#286](https://github.com/ridi-oss/proxy-monster/issues/286)) ([c66937a](https://github.com/ridi-oss/proxy-monster/commit/c66937a7543e10eb26422331b430bc4e6de0005d))
* **control-plane:** store a failed query's target-DB diagnostic, encrypted and re-gatable ([#267](https://github.com/ridi-oss/proxy-monster/issues/267)) ([6f24b54](https://github.com/ridi-oss/proxy-monster/commit/6f24b54eaa5d301deff8c9d035adbd9798c43b2e))
* **editor:** run an editor submit's statements as one task, one result tab each ([#294](https://github.com/ridi-oss/proxy-monster/issues/294)) ([7a7d27e](https://github.com/ridi-oss/proxy-monster/commit/7a7d27e6d983ae25676a4166dc7a2d8671376165))
* **web:** review a workflow request statement by statement ([#292](https://github.com/ridi-oss/proxy-monster/issues/292)) ([1c6d302](https://github.com/ridi-oss/proxy-monster/commit/1c6d302d7dac49bd6904f13b04a4b59d0b14ee2e))


### Bug Fixes

* **analyzer:** classify EXPLAIN TABLE as a plan-only EXPLAIN ([#285](https://github.com/ridi-oss/proxy-monster/issues/285)) ([c338b4e](https://github.com/ridi-oss/proxy-monster/commit/c338b4ea81bcdad8ab718571be3090ac0d1af2a6))
* **analyzer:** keep output labels native across rewrites and references ([#273](https://github.com/ridi-oss/proxy-monster/issues/273)) ([0bcb57e](https://github.com/ridi-oss/proxy-monster/commit/0bcb57eea74682c2964728411da2ea6adffa0eb5))
* **analyzer:** trust information_schema helpers and txid_current ([#275](https://github.com/ridi-oss/proxy-monster/issues/275)) ([5bac93c](https://github.com/ridi-oss/proxy-monster/commit/5bac93c0d0f226f7fcb32acb6b0fa6e44801c608))
* **auditmon:** walk the tail in bounded batches ([#293](https://github.com/ridi-oss/proxy-monster/issues/293)) ([5190e51](https://github.com/ridi-oss/proxy-monster/commit/5190e5153548d7760e96e709c017da4f4a183149))
* **control-plane:** fail orphaned RUNNING children before V25 builds its index ([#280](https://github.com/ridi-oss/proxy-monster/issues/280)) ([9ad9254](https://github.com/ridi-oss/proxy-monster/commit/9ad92544b93e20cd478f3984f2335ed1e051da2d))
* **control-plane:** redact a failed query's diagnostic per decision and per viewer ([#228](https://github.com/ridi-oss/proxy-monster/issues/228)) ([#253](https://github.com/ridi-oss/proxy-monster/issues/253)) ([fb09aa3](https://github.com/ridi-oss/proxy-monster/commit/fb09aa3823cfdc21043e05e3983030594255ccaa))
* **control-plane:** release saved plan-only EXPLAIN results ([#283](https://github.com/ridi-oss/proxy-monster/issues/283)) ([316bc11](https://github.com/ridi-oss/proxy-monster/commit/316bc118bf7423c3f81e2f4d827eacaac51192f2))
* **engine:** gate SHOW GRANTS and SHOW PROCESSLIST by statement kind ([#266](https://github.com/ridi-oss/proxy-monster/issues/266)) ([1a1f6ba](https://github.com/ridi-oss/proxy-monster/commit/1a1f6ba39e7a46edaff53eac8567ad4c30b2a23f))
* **goproxy:** bound catalog reconciliation concurrency ([#87](https://github.com/ridi-oss/proxy-monster/issues/87)) ([81a5d16](https://github.com/ridi-oss/proxy-monster/commit/81a5d1629ea5ae41e17f71252976946ce0806362))
* **goproxy:** reopen the events stream promptly after a max-age rotation ([#282](https://github.com/ridi-oss/proxy-monster/issues/282)) ([4775e82](https://github.com/ridi-oss/proxy-monster/commit/4775e82d2773ac30babdc9fbdbc25b67c9c869d7))
* **pgproxy:** handle PostgreSQL protocol edge cases ([#245](https://github.com/ridi-oss/proxy-monster/issues/245)) ([0b9aaf5](https://github.com/ridi-oss/proxy-monster/commit/0b9aaf55d719cdff9d1a1da55a92579248c2b41c))


### Refactoring

* **analyzer:** engine behavior goes through the SPI, never a type check ([#274](https://github.com/ridi-oss/proxy-monster/issues/274)) ([36930b7](https://github.com/ridi-oss/proxy-monster/commit/36930b7bbd4fedda39f3c7c8e75859c710ff2240))
* **control-plane:** address a task's result children by ordinal ([#279](https://github.com/ridi-oss/proxy-monster/issues/279)) ([6956342](https://github.com/ridi-oss/proxy-monster/commit/6956342f62d97b73ff7736ba33b6b67edfd04370))


### Build & Dependencies

* **analyzer:** adopt sqlglot-go v0.29.0 ([#277](https://github.com/ridi-oss/proxy-monster/issues/277)) ([b90050d](https://github.com/ridi-oss/proxy-monster/commit/b90050d0faadbdae56adf66eb45692a1d6e5660f))
* **analyzer:** adopt sqlglot-go v0.33.0 ([#291](https://github.com/ridi-oss/proxy-monster/issues/291)) ([9ab16ac](https://github.com/ridi-oss/proxy-monster/commit/9ab16ac6555d8b3516e6e81fb13a06559df18d0e))
* **deps:** bump actions/download-artifact from 6 to 8 ([#210](https://github.com/ridi-oss/proxy-monster/issues/210)) ([33573fd](https://github.com/ridi-oss/proxy-monster/commit/33573fd91c8df2c4872f688b3d96018487d0487f))
* **deps:** bump aws-actions/amazon-ecr-login from 2.1.6 to 2.1.7 ([#255](https://github.com/ridi-oss/proxy-monster/issues/255)) ([641eb17](https://github.com/ridi-oss/proxy-monster/commit/641eb179d558d1d80a083714cb2c61b66f19bd13))
* **deps:** bump com.nimbusds:nimbus-jose-jwt from 9.40 to 10.9.1 ([#211](https://github.com/ridi-oss/proxy-monster/issues/211)) ([eaebe1c](https://github.com/ridi-oss/proxy-monster/commit/eaebe1c9e4bc706d7f3eb0fe031114d722deef1b))
* **deps:** bump docker/build-push-action from 6 to 7 ([#213](https://github.com/ridi-oss/proxy-monster/issues/213)) ([1f64281](https://github.com/ridi-oss/proxy-monster/commit/1f64281db2c8469b9b33c690fc1ae8dd43928657))
* **deps:** bump docker/login-action from 3 to 4 ([#208](https://github.com/ridi-oss/proxy-monster/issues/208)) ([97398e5](https://github.com/ridi-oss/proxy-monster/commit/97398e5bf39688e9b0186692c52da476cf99f9e0))
* **deps:** bump the go group across 1 directory with 4 updates ([#290](https://github.com/ridi-oss/proxy-monster/issues/290)) ([8ac895d](https://github.com/ridi-oss/proxy-monster/commit/8ac895d322c05399b01114d6da4f3952d197419e))
* **deps:** bump the go group across 4 directories with 8 updates ([#256](https://github.com/ridi-oss/proxy-monster/issues/256)) ([d431547](https://github.com/ridi-oss/proxy-monster/commit/d431547ff28646ad24ec82226b8387510ba3ce5a))
* **deps:** bump the jvm group across 1 directory with 10 updates ([#254](https://github.com/ridi-oss/proxy-monster/issues/254)) ([e3de0b5](https://github.com/ridi-oss/proxy-monster/commit/e3de0b540a6d5e5a7fdafcefc22c4616055798cc))
* **deps:** bump the jvm group with 3 updates ([#288](https://github.com/ridi-oss/proxy-monster/issues/288)) ([4a16407](https://github.com/ridi-oss/proxy-monster/commit/4a16407f63abc947a82b7f40bd0a461d27d0b68d))
* **deps:** bump the web group across 1 directory with 10 updates ([#268](https://github.com/ridi-oss/proxy-monster/issues/268)) ([3af3fa4](https://github.com/ridi-oss/proxy-monster/commit/3af3fa440545eac963c701da0abbb9d5d9b0f949))
* **deps:** bump the web group in /web with 2 updates ([#289](https://github.com/ridi-oss/proxy-monster/issues/289)) ([8d2533f](https://github.com/ridi-oss/proxy-monster/commit/8d2533f9986a37f8cbd38fb8d6ade57803116c45))


### Documentation

* describe pmon upstream TLS as chain verification, not pinning ([#276](https://github.com/ridi-oss/proxy-monster/issues/276)) ([abdff7b](https://github.com/ridi-oss/proxy-monster/commit/abdff7b22afefc11eee94d30b7303f0446450a5f))
* trim KNOWN_LIMITATIONS to concrete, example-first entries ([#272](https://github.com/ridi-oss/proxy-monster/issues/272)) ([d93038d](https://github.com/ridi-oss/proxy-monster/commit/d93038d94f74dcfc6b44f084976ec3fb34fc66a2))

## [0.1.23](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.22...server-v0.1.23) (2026-08-28)


### Features

* **goproxy:** carry both raw and redacted forms of a failed query's target-DB error ([#261](https://github.com/ridi-oss/proxy-monster/issues/261)) ([279ca2e](https://github.com/ridi-oss/proxy-monster/commit/279ca2e82df806e0e267613b42b580ac1e8eb3d2))


### Bug Fixes

* **control-plane:** refetch an unheld schema before relaying it unanalyzed ([#258](https://github.com/ridi-oss/proxy-monster/issues/258)) ([63ae665](https://github.com/ridi-oss/proxy-monster/commit/63ae665fbe945daf631b2a5310a751f1613399b8))


### Refactoring

* **analyzer:** fold identifiers once, up front, instead of per consumer ([#257](https://github.com/ridi-oss/proxy-monster/issues/257)) ([70bf790](https://github.com/ridi-oss/proxy-monster/commit/70bf790ad57d918cbd0e06aee83dc7379929c724))
* **control-plane:** store a query result as protobuf, not kotlinx JSON ([#265](https://github.com/ridi-oss/proxy-monster/issues/265)) ([9ccff9e](https://github.com/ridi-oss/proxy-monster/commit/9ccff9e1ee8efdd5705b98292585d69dfb2639ff))


### Build & Dependencies

* **web:** commit the agent files next dev regenerates ([#260](https://github.com/ridi-oss/proxy-monster/issues/260)) ([a4ff9a4](https://github.com/ridi-oss/proxy-monster/commit/a4ff9a4b9d4d08716cf8ac86befa952dc905f25a))

## [0.1.22](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.21...server-v0.1.22) (2026-08-24)


### Bug Fixes

* **control-plane:** gate stored-result views on a decision fingerprint, not column labels ([#229](https://github.com/ridi-oss/proxy-monster/issues/229)) ([#241](https://github.com/ridi-oss/proxy-monster/issues/241)) ([06c189c](https://github.com/ridi-oss/proxy-monster/commit/06c189c98cc6c288b4ef0956cb580f27c00becfd))

## [0.1.21](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.20...server-v0.1.21) (2026-08-21)


### Reverts

* surface a failed query's target-DB error ([#202](https://github.com/ridi-oss/proxy-monster/issues/202)) ([#227](https://github.com/ridi-oss/proxy-monster/issues/227)) ([203ca88](https://github.com/ridi-oss/proxy-monster/commit/203ca88e720d2c5cb9e5e7767238ed98abea546e))


### Build & Dependencies

* **release:** recognize revert-type commits + cut server 0.1.21 ([#233](https://github.com/ridi-oss/proxy-monster/issues/233)) ([f57c488](https://github.com/ridi-oss/proxy-monster/commit/f57c4887897e4e9066e2234908ed4ab49e5aebdc))

## [0.1.20](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.19...server-v0.1.20) (2026-08-20)


### Bug Fixes

* **analyzer:** allow VALUES() in INSERT … ON DUPLICATE KEY UPDATE ([#224](https://github.com/ridi-oss/proxy-monster/issues/224)) ([44944af](https://github.com/ridi-oss/proxy-monster/commit/44944af2a409ecdf49dc50615276c92603c0ff5b))
* uncorrupt Slack reason links + one Approve & run button ([#226](https://github.com/ridi-oss/proxy-monster/issues/226)) ([94f99c0](https://github.com/ridi-oss/proxy-monster/commit/94f99c0bf4f34bc822c6e21daea0255a6819d8fb))

## [0.1.19](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.18...server-v0.1.19) (2026-08-20)


### Features

* **control-plane:** surface a failed query's target-DB error, confidential like the rows ([#202](https://github.com/ridi-oss/proxy-monster/issues/202)) ([ef0c271](https://github.com/ridi-oss/proxy-monster/commit/ef0c271bce0a55ca3d2313b80cc93da141b03880))
* **web:** list every role a query can run under, auto-discovered in the composer ([#201](https://github.com/ridi-oss/proxy-monster/issues/201)) ([b5d0280](https://github.com/ridi-oss/proxy-monster/commit/b5d02802fe2495a5ce8c403a3957a2db49f215be))


### Bug Fixes

* **goproxy:** hex BIT/GEOMETRY and any non-UTF-8 result cell ([#219](https://github.com/ridi-oss/proxy-monster/issues/219)) ([cf5069a](https://github.com/ridi-oss/proxy-monster/commit/cf5069ab0b1a45ab6876c5ce7aa705cedde31f61))
* **mysqlproxy:** show binary values in web results ([#205](https://github.com/ridi-oss/proxy-monster/issues/205)) ([d785d9b](https://github.com/ridi-oss/proxy-monster/commit/d785d9b70206eb9cc2386813d2f68fd7477bc842))
* **web:** reload the page on same-window identity changes ([#207](https://github.com/ridi-oss/proxy-monster/issues/207)) ([8456af7](https://github.com/ridi-oss/proxy-monster/commit/8456af70864172fd497f89487f9e6cf0ef5fcd0f))
* **web:** session-routing e2e accepts the ?next= login redirect ([#199](https://github.com/ridi-oss/proxy-monster/issues/199)) ([efd69df](https://github.com/ridi-oss/proxy-monster/commit/efd69dfe2e0e3f7dbe5dc7fb377dcf3e14127869))


### Build & Dependencies

* bump mysqlwire to v0.1.4 in goproxy and pmon ([#220](https://github.com/ridi-oss/proxy-monster/issues/220)) ([d45f214](https://github.com/ridi-oss/proxy-monster/commit/d45f214010ac98df0ae9b4ae8e27ce23fe8dc6f9))

## [0.1.18](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.17...server-v0.1.18) (2026-08-14)


### Bug Fixes

* **analyzer:** classify MySQL account management and keep its result viewable ([#200](https://github.com/ridi-oss/proxy-monster/issues/200)) ([a5b609b](https://github.com/ridi-oss/proxy-monster/commit/a5b609ba74630c467c5ba57a27641206661fb345))


### Build & Dependencies

* **deps:** bump the web group across 1 directory with 12 updates ([#184](https://github.com/ridi-oss/proxy-monster/issues/184)) ([2a57582](https://github.com/ridi-oss/proxy-monster/commit/2a57582f26c1ff02cb2dc91a42376f851e959330))
* **deps:** bump typescript from 5.9.3 to 6.0.3 in /web ([#9](https://github.com/ridi-oss/proxy-monster/issues/9)) ([6f69117](https://github.com/ridi-oss/proxy-monster/commit/6f69117a304782f08f5830724285592f651546b3))

## [0.1.17](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.16...server-v0.1.17) (2026-08-13)


### Bug Fixes

* **control-plane:** record a DML statement's affected-row count on the saved result ([#130](https://github.com/ridi-oss/proxy-monster/issues/130)) ([5d01b2c](https://github.com/ridi-oss/proxy-monster/commit/5d01b2c8f5bd2fac3aa563351e03acf0012a5199))


### Build & Dependencies

* **deps:** bump CI actions — checkout/setup-node/setup-go v7, setup-buildx v4, release-please v5 ([#194](https://github.com/ridi-oss/proxy-monster/issues/194)) ([c77ea17](https://github.com/ridi-oss/proxy-monster/commit/c77ea17ab83287bcce7268099968d3a8142ff5f7))
* **deps:** bump gradle-wrapper from 8.14.5 to 9.6.1 ([#6](https://github.com/ridi-oss/proxy-monster/issues/6)) ([588b383](https://github.com/ridi-oss/proxy-monster/commit/588b383670f40a2e141e100b7349377d898ea884))
* **deps:** bump mysqlwire to v0.1.3 in goproxy and pmon ([#196](https://github.com/ridi-oss/proxy-monster/issues/196)) ([54d0491](https://github.com/ridi-oss/proxy-monster/commit/54d049160706fd8c99683aa5caa97c4d29b76e44))
* **deps:** bump the go group across 4 directories with 14 updates ([#181](https://github.com/ridi-oss/proxy-monster/issues/181)) ([47f3f3c](https://github.com/ridi-oss/proxy-monster/commit/47f3f3c57c7d2ceba31e201c3e2e7187ea28015f))
* **deps:** bump the jvm group across 1 directory with 45 updates ([#195](https://github.com/ridi-oss/proxy-monster/issues/195)) ([95af897](https://github.com/ridi-oss/proxy-monster/commit/95af89772c16a9ae25d74c10e0aa38e8928e7329))

## [0.1.16](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.15...server-v0.1.16) (2026-08-13)


### Bug Fixes

* **control-plane:** deliver both the requester's receipt and the approver message ([#188](https://github.com/ridi-oss/proxy-monster/issues/188)) ([f5515ec](https://github.com/ridi-oss/proxy-monster/commit/f5515ec48c4c817106c6e020d531de40a48ea724))


### Refactoring

* **control-plane:** build the approval authz resource from the request row ([#189](https://github.com/ridi-oss/proxy-monster/issues/189)) ([bce0163](https://github.com/ridi-oss/proxy-monster/commit/bce0163fed9f49fd6ea666be501e25128f9e902d))


### Documentation

* reclassify the Bind-coercion search_path limitation as accepted (out-of-scope UDF) ([#190](https://github.com/ridi-oss/proxy-monster/issues/190)) ([98b55d2](https://github.com/ridi-oss/proxy-monster/commit/98b55d29af60a8956480c49b6313399042897ca9))

## [0.1.15](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.14...server-v0.1.15) (2026-08-13)


### Features

* **control-plane:** model EXPLAIN and table ANALYZE as metadata-output reads ([#175](https://github.com/ridi-oss/proxy-monster/issues/175)) ([2d58e3d](https://github.com/ridi-oss/proxy-monster/commit/2d58e3da420eaa125d275d537e0414ec2a35dc08))


### Bug Fixes

* **control-plane:** let a self-approving requester get the approver message ([#186](https://github.com/ridi-oss/proxy-monster/issues/186)) ([a6196ba](https://github.com/ridi-oss/proxy-monster/commit/a6196bacec39918dc89b6c3d2c33efb8f880736c))

## [0.1.14](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.13...server-v0.1.14) (2026-08-12)


### Features

* **control-plane:** recut statement disclosure to omit|auto|full and notify the requester ([#182](https://github.com/ridi-oss/proxy-monster/issues/182)) ([bf1d6e2](https://github.com/ridi-oss/proxy-monster/commit/bf1d6e281bb463c3aa99a873d72752d4c614f7be))


### Bug Fixes

* **control-plane:** PM_AUTH_DEBUG is a login method, nothing else ([#174](https://github.com/ridi-oss/proxy-monster/issues/174)) ([2174b2c](https://github.com/ridi-oss/proxy-monster/commit/2174b2c92c85387c9b81b45fc88228075f38fca5))

## [0.1.13](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.12...server-v0.1.13) (2026-08-11)


### Bug Fixes

* **control-plane:** close unmanifested system tables fail-closed (GHSA-j984-q948-4xq8) ([#170](https://github.com/ridi-oss/proxy-monster/issues/170)) ([064b31c](https://github.com/ridi-oss/proxy-monster/commit/064b31c08ffd303fd157442dbe3e561d776ca56a))
* **control-plane:** gate per-datasource metadata on datasource.connect ([#171](https://github.com/ridi-oss/proxy-monster/issues/171)) ([a366c2b](https://github.com/ridi-oss/proxy-monster/commit/a366c2b64b3cd39dda06fb384e3100cc3cd1e9db))
* **engine:** classify value-bearing system tables away from catalog ([#173](https://github.com/ridi-oss/proxy-monster/issues/173)) ([e15840d](https://github.com/ridi-oss/proxy-monster/commit/e15840ddc153d909b839891a6eae07b27789fc61))

## [0.1.12](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.11...server-v0.1.12) (2026-08-11)


### Features

* **control-plane:** notification foundations (Cedar satisfiability + message catalog) ([#152](https://github.com/ridi-oss/proxy-monster/issues/152)) ([98a5d8c](https://github.com/ridi-oss/proxy-monster/commit/98a5d8c8ea48536d141c5ea1013742f342982b61))
* **control-plane:** re-home the console on shutdown via an SSE drain ([#149](https://github.com/ridi-oss/proxy-monster/issues/149)) ([a1e817f](https://github.com/ridi-oss/proxy-monster/commit/a1e817f34d6722c0a1b893f969e431c071108e1c))
* **control-plane:** the task-notification outbox and model ([#156](https://github.com/ridi-oss/proxy-monster/issues/156)) ([84d63d1](https://github.com/ridi-oss/proxy-monster/commit/84d63d1dada0352141fd7714fe48c4760d7e1a2a))
* **control-plane:** version-gate the Events stream, not just Register ([#164](https://github.com/ridi-oss/proxy-monster/issues/164)) ([8627c1f](https://github.com/ridi-oss/proxy-monster/commit/8627c1ff1b57d6eb1de34ec7a3e49574fe94cdcd)), closes [#158](https://github.com/ridi-oss/proxy-monster/issues/158)
* editor queries survive a proxy redeploy — drain in-flight + fail a cut/stalled run fast ([#160](https://github.com/ridi-oss/proxy-monster/issues/160)) ([a1054d2](https://github.com/ridi-oss/proxy-monster/commit/a1054d2f2792f46258fec6d8f5620668e3fdddb9))
* gate every statement by category (control-plane + console) ([#136](https://github.com/ridi-oss/proxy-monster/issues/136)) ([f2aaa3a](https://github.com/ridi-oss/proxy-monster/commit/f2aaa3a506f855ab646d6d149245d5e49bd0c80e))
* **goproxy:** abort the target-DB open when a run is closed or drained during it ([#162](https://github.com/ridi-oss/proxy-monster/issues/162)) ([9870599](https://github.com/ridi-oss/proxy-monster/commit/9870599e147f1a935890540c3af45ea2ad5a2ea2)), closes [#159](https://github.com/ridi-oss/proxy-monster/issues/159)
* **goproxy:** graceful drain of client connections on shutdown ([#148](https://github.com/ridi-oss/proxy-monster/issues/148)) ([a7addc4](https://github.com/ridi-oss/proxy-monster/commit/a7addc42f022d86a5b9f673943d89134f18c2468))
* Slack task-approval notifications (service → transport → wire → language) ([#155](https://github.com/ridi-oss/proxy-monster/issues/155)) ([cfca3b3](https://github.com/ridi-oss/proxy-monster/commit/cfca3b352d5cf7d789108724d15fa38db3253765))


### Bug Fixes

* **control-plane:** reject a missing proxy secret in production (GHSA-52x6-28h6-9pjw) ([#167](https://github.com/ridi-oss/proxy-monster/issues/167)) ([39ceb99](https://github.com/ridi-oss/proxy-monster/commit/39ceb99e27bd2b54700384bfad35a06220613e34))


### Refactoring

* **goproxy:** extract the shared wire-server core, dedup the MySQL/PostgreSQL brokers ([#151](https://github.com/ridi-oss/proxy-monster/issues/151)) ([24d1df2](https://github.com/ridi-oss/proxy-monster/commit/24d1df24d582e8d6d950ca1482392aaf6bb5bfba))
* rename the "backend" target-DB vocabulary to target-DB ([#165](https://github.com/ridi-oss/proxy-monster/issues/165)) ([690953c](https://github.com/ridi-oss/proxy-monster/commit/690953cac6fc0463c96750bb646d356d916d9a8c))

## [0.1.11](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.10...server-v0.1.11) (2026-08-07)


### Bug Fixes

* **goproxy:** repin sqlglot-go to v0.23.0 to match analyzer ([#144](https://github.com/ridi-oss/proxy-monster/issues/144)) ([fbdc8ce](https://github.com/ridi-oss/proxy-monster/commit/fbdc8cead1a4b25ab8cd85584063362a70940809))

## [0.1.10](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.9...server-v0.1.10) (2026-08-07)


### Features

* **analyzer:** classify every statement into a StatementKind ([#138](https://github.com/ridi-oss/proxy-monster/issues/138)) ([0821b87](https://github.com/ridi-oss/proxy-monster/commit/0821b878ddfb5056508a29ee170d4136160a40ef))
* **control-plane:** graceful drain of proxy Events streams on shutdown ([#140](https://github.com/ridi-oss/proxy-monster/issues/140)) ([9e7a73d](https://github.com/ridi-oss/proxy-monster/commit/9e7a73d20d8c75794ccda812efc56c5b33cf62e8))


### Bug Fixes

* **control-plane:** soft-delete Cedar policies ([#137](https://github.com/ridi-oss/proxy-monster/issues/137)) ([c4f8658](https://github.com/ridi-oss/proxy-monster/commit/c4f86589e9d027d9055125b7a033e7d7998b0bd2))
* **control-plane:** soft-delete groups ([#132](https://github.com/ridi-oss/proxy-monster/issues/132)) ([3368968](https://github.com/ridi-oss/proxy-monster/commit/3368968fe8d4be286e57171d6d3cc0c6d3d5e2c6))
* **web:** return to the intended page after login ([#133](https://github.com/ridi-oss/proxy-monster/issues/133)) ([e25ec4a](https://github.com/ridi-oss/proxy-monster/commit/e25ec4a7e85323842754c2b477a87478ec9b68b7))

## [0.1.9](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.8...server-v0.1.9) (2026-08-06)


### Features

* **auditmon:** detect off-hours admin changes and auth-failure bursts ([#126](https://github.com/ridi-oss/proxy-monster/issues/126)) ([d225cab](https://github.com/ridi-oss/proxy-monster/commit/d225cabe7518609ee5e091a8ba6517b281b41588))
* **auditmon:** render Slack alerts as Block Kit with per-decision console links ([#124](https://github.com/ridi-oss/proxy-monster/issues/124)) ([70096f3](https://github.com/ridi-oss/proxy-monster/commit/70096f32227ff41db4a3c190385c8c5945cbf0c8))
* carry the client address on ValidateToken for wire-rejection audits ([#125](https://github.com/ridi-oss/proxy-monster/issues/125)) ([37f3d71](https://github.com/ridi-oss/proxy-monster/commit/37f3d71e450104974b39af67fe1d8214c85d9d73))
* **control-plane:** audit authentication and session events ([#116](https://github.com/ridi-oss/proxy-monster/issues/116)) ([728682d](https://github.com/ridi-oss/proxy-monster/commit/728682d105909fe517d3ba9ed088f1d2aee2182c))
* **control-plane:** audit JIT elevation and approval decisions ([#121](https://github.com/ridi-oss/proxy-monster/issues/121)) ([4a1cf15](https://github.com/ridi-oss/proxy-monster/commit/4a1cf15b7a783db11cc62593558383e21bdcc592))
* **control-plane:** audit SCIM provisioning events ([#123](https://github.com/ridi-oss/proxy-monster/issues/123)) ([60d78f7](https://github.com/ridi-oss/proxy-monster/commit/60d78f702c8fb85f2b7a973eeb589efc3b1feafe))


### Bug Fixes

* **auth:** authenticate before device confirmation ([#122](https://github.com/ridi-oss/proxy-monster/issues/122)) ([2a12760](https://github.com/ridi-oss/proxy-monster/commit/2a12760d397742b79fead50e36b81b1968cdc16b))
* **control-plane:** soft-delete datasources instead of a blocked hard delete ([#120](https://github.com/ridi-oss/proxy-monster/issues/120)) ([f4f1118](https://github.com/ridi-oss/proxy-monster/commit/f4f1118aac1a8e7742fe2e4d25d7c7f64cf124ae))
* **control-plane:** soft-delete roles and mask functions ([#127](https://github.com/ridi-oss/proxy-monster/issues/127)) ([b175483](https://github.com/ridi-oss/proxy-monster/commit/b175483f9ba7f4791aa202a7526fa63fc536eced))
* **web:** hide debug login until config loads ([#118](https://github.com/ridi-oss/proxy-monster/issues/118)) ([fd2b72a](https://github.com/ridi-oss/proxy-monster/commit/fd2b72a32fd09fd5d19f6f64c4df9bc6dab42cac))

## [0.1.8](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.7...server-v0.1.8) (2026-08-05)


### Features

* **control-plane:** audit config-change admin actions ([#115](https://github.com/ridi-oss/proxy-monster/issues/115)) ([2f259f9](https://github.com/ridi-oss/proxy-monster/commit/2f259f94d02b7870f0d7bcf4bd204d64a5eb5149))


### Bug Fixes

* **control-plane:** view an authorized passthrough result instead of denying it ([#112](https://github.com/ridi-oss/proxy-monster/issues/112)) ([fd467e7](https://github.com/ridi-oss/proxy-monster/commit/fd467e7608c01b16e652a04255bc2c26aea326a1))

## [0.1.7](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.6...server-v0.1.7) (2026-08-05)


### Features

* **analyzer:** resolve catalog-changing DDL, gated by sql.ddl ([f8abb46](https://github.com/ridi-oss/proxy-monster/commit/f8abb46ac6df68a9e843046f4887bb654918dae6))
* **web:** show each Cedar policy's source, collapsed behind a row toggle ([#86](https://github.com/ridi-oss/proxy-monster/issues/86)) ([168684a](https://github.com/ridi-oss/proxy-monster/commit/168684a4fbdf7045860fe1b6d0f39ab4ce4e93ff))


### Bug Fixes

* **analyzer:** adopt sqlglot-go v0.21.0 + harden the MySQL statement-coverage audit ([#89](https://github.com/ridi-oss/proxy-monster/issues/89)) ([9b8b02b](https://github.com/ridi-oss/proxy-monster/commit/9b8b02baf80affb4bed8d166882f9c0cb303d071))
* **analyzer:** pin character_set_results = NULL to utf8mb4 for JDBC clients ([#94](https://github.com/ridi-oss/proxy-monster/issues/94)) ([6dcf0b5](https://github.com/ridi-oss/proxy-monster/commit/6dcf0b50d418325fe2539ccad40f03b95874dfec)), closes [#81](https://github.com/ridi-oss/proxy-monster/issues/81)
* **control-plane:** a tag is a tag ([#78](https://github.com/ridi-oss/proxy-monster/issues/78)) ([61cf6fd](https://github.com/ridi-oss/proxy-monster/commit/61cf6fd9ab1845e71c404dbad0eed559278cc9fa))
* **cp:** reprint the seeded Cedar policy source ([#84](https://github.com/ridi-oss/proxy-monster/issues/84)) ([27cab70](https://github.com/ridi-oss/proxy-monster/commit/27cab70579989e34c30c15c6d15df399ad6ef8ba))
* **goproxy:** pin mysqlwire v0.1.2 so the release image builds ([#111](https://github.com/ridi-oss/proxy-monster/issues/111)) ([c90a87e](https://github.com/ridi-oss/proxy-monster/commit/c90a87e5a3a7a4281d2bf7e5e1b6e8600aea5801))
* **goproxy:** use the shared printable scramble for the frontend greeting ([5f307b3](https://github.com/ridi-oss/proxy-monster/commit/5f307b3f3ef877d790cd0224af6cce0d149e4503))


### Build & Dependencies

* **analyzer:** adopt sqlglot-go v0.22.0 ([#97](https://github.com/ridi-oss/proxy-monster/issues/97)) ([82f2d66](https://github.com/ridi-oss/proxy-monster/commit/82f2d66a0cd4782014da0efd850f436fb23a72b8))
* **proto:** pin Go protobuf generators ([#102](https://github.com/ridi-oss/proxy-monster/issues/102)) ([7cf31d4](https://github.com/ridi-oss/proxy-monster/commit/7cf31d4806318341a6aca40b11f91f1bdae76ef4))


### Documentation

* add statement-classification design proposal ([#96](https://github.com/ridi-oss/proxy-monster/issues/96)) ([ed29774](https://github.com/ridi-oss/proxy-monster/commit/ed297742473d196ae23d9f4067b9002a42bdab27))

## [0.1.6](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.5...server-v0.1.6) (2026-08-03)


### Features

* **control-plane:** add a batch column-tagging MCP tool ([#75](https://github.com/ridi-oss/proxy-monster/issues/75)) ([44c5764](https://github.com/ridi-oss/proxy-monster/commit/44c5764e42e6d202cb4b62a5b84830cbf9eedd12))
* **pmon:** check the local password before brokering a connection ([#67](https://github.com/ridi-oss/proxy-monster/issues/67)) ([87d3156](https://github.com/ridi-oss/proxy-monster/commit/87d3156f2cb73d86cb64b99c7ffbaa99c962a8e0))
* **web:** rename and delete a group from its detail page ([#76](https://github.com/ridi-oss/proxy-monster/issues/76)) ([115b2ac](https://github.com/ridi-oss/proxy-monster/commit/115b2accde8688659f94be299088e9e20af2aa6a))


### Bug Fixes

* **cp:** serve the derived context.tag actions with the policy schema ([#77](https://github.com/ridi-oss/proxy-monster/issues/77)) ([b3aed73](https://github.com/ridi-oss/proxy-monster/commit/b3aed73ffa60937ba9f78649f5cf3a28758dd470))
* **pmon:** open the browser from the CLI, and surface a daemon that is not this build ([#70](https://github.com/ridi-oss/proxy-monster/issues/70)) ([17ac5bb](https://github.com/ridi-oss/proxy-monster/commit/17ac5bb590f83fc2691131e16dbb052e9d632880))
* **web:** give each action-reference group a unique resource key ([#74](https://github.com/ridi-oss/proxy-monster/issues/74)) ([3082599](https://github.com/ridi-oss/proxy-monster/commit/3082599abf08b2573b790627a834246415d31ce8))


### Build & Dependencies

* require mysqlwire v0.1.1 ([#80](https://github.com/ridi-oss/proxy-monster/issues/80)) ([e64bebf](https://github.com/ridi-oss/proxy-monster/commit/e64bebf4c89e5e44ec6d76ade8b2c104a585a85c))


### Documentation

* forbid narrating history in comments and docs ([#71](https://github.com/ridi-oss/proxy-monster/issues/71)) ([ae77de2](https://github.com/ridi-oss/proxy-monster/commit/ae77de2355cc4fd0fc595a42fe4f4fb26dcecc9c))

## [0.1.5](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.4...server-v0.1.5) (2026-07-31)


### Features

* **control-plane:** send a PKCE S256 challenge when the IdP advertises it ([#64](https://github.com/ridi-oss/proxy-monster/issues/64)) ([bfce32d](https://github.com/ridi-oss/proxy-monster/commit/bfce32dec4c137b9e20d58d838c3874ea668d5d1))


### Bug Fixes

* **cp:** discover roles at the context an approved query executes in ([#63](https://github.com/ridi-oss/proxy-monster/issues/63)) ([a9d825c](https://github.com/ridi-oss/proxy-monster/commit/a9d825c2498a73d92b89db20f1bb4712c118a29b))
* **cp:** surface an editor denial as a decision, not a failure ([#62](https://github.com/ridi-oss/proxy-monster/issues/62)) ([b7fdcb2](https://github.com/ridi-oss/proxy-monster/commit/b7fdcb2332d3f24d896bd07ee93851027f905c36))

## [0.1.4](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.3...server-v0.1.4) (2026-07-31)


### Bug Fixes

* **cp:** end a task-event stream quietly when its client is gone ([#59](https://github.com/ridi-oss/proxy-monster/issues/59)) ([8cb617c](https://github.com/ridi-oss/proxy-monster/commit/8cb617c712415fff08214aa9f4e3b493a45782d2))
* **web:** label an editor result with the decision that released it ([#56](https://github.com/ridi-oss/proxy-monster/issues/56)) ([0d906c7](https://github.com/ridi-oss/proxy-monster/commit/0d906c7c1726959d7406769268a6baaf86d4c7cc))
* **web:** show the role's name, not its id, in the approval role picker ([#58](https://github.com/ridi-oss/proxy-monster/issues/58)) ([2df4294](https://github.com/ridi-oss/proxy-monster/commit/2df42944c133eee669eaf0f8ac30ffd828b55908))

## [0.1.3](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.2...server-v0.1.3) (2026-07-31)


### Features

* **cp:** let a debug login simulate the source address it decides under ([#54](https://github.com/ridi-oss/proxy-monster/issues/54)) ([3e5f374](https://github.com/ridi-oss/proxy-monster/commit/3e5f3742fdfb7787d179de5983b4d2cea2a6e154))

## [0.1.2](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.1...server-v0.1.2) (2026-07-30)


### Bug Fixes

* **ci:** let a published tag settle before calling it divergent ([#50](https://github.com/ridi-oss/proxy-monster/issues/50)) ([6538a33](https://github.com/ridi-oss/proxy-monster/commit/6538a33114d86ca766e300197720059bd7c49566))
* **cp:** compare only the host on the /mcp authority gate ([#48](https://github.com/ridi-oss/proxy-monster/issues/48)) ([7aa3bb2](https://github.com/ridi-oss/proxy-monster/commit/7aa3bb23505ab38d8b1fac380fdd691a2dee835f))
* **cp:** return the principal's resolved roles from /auth/me ([#49](https://github.com/ridi-oss/proxy-monster/issues/49)) ([f3401e1](https://github.com/ridi-oss/proxy-monster/commit/f3401e179b2b56f3947e1cc136f9205483573535))


### Performance

* **cp:** open a session from the catalog already held ([#51](https://github.com/ridi-oss/proxy-monster/issues/51)) ([b57a1ea](https://github.com/ridi-oss/proxy-monster/commit/b57a1ead9f467f9f9f045f0340b0c5967961eb6a))


### Documentation

* point at the published server images, and verify a partial push ([#43](https://github.com/ridi-oss/proxy-monster/issues/43)) ([f4cfd5b](https://github.com/ridi-oss/proxy-monster/commit/f4cfd5bc8447bd912485fb22ffbec852e949d7b4))

## [0.1.1](https://github.com/ridi-oss/proxy-monster/compare/server-v0.1.0...server-v0.1.1) (2026-07-30)


### Bug Fixes

* **proxy:** bound the events stream so a dead one cannot persist ([#42](https://github.com/ridi-oss/proxy-monster/issues/42)) ([4ff1c23](https://github.com/ridi-oss/proxy-monster/commit/4ff1c2359615fd082390e2b3423504e0379d0238))

## 0.1.0 (2026-07-30)


### Bug Fixes

* **auditmon:** boot on the environment alone ([c46b0ee](https://github.com/ridi-oss/proxy-monster/commit/c46b0eefc80e5a858b358ded0f69d3aff292d9d9))
* **auditmon:** let the bucket's Object-Lock policy govern retention ([80f1d35](https://github.com/ridi-oss/proxy-monster/commit/80f1d35d49d685688648a7de7339b21fc15614af))
* **cp:** tell a wedged proxy stream apart from an absent one ([e819cf0](https://github.com/ridi-oss/proxy-monster/commit/e819cf048b2e2664309a59690e2cae59062cec48))


### Performance

* **db:** memoize per-table MySQL normalization, batch column folding ([#5](https://github.com/ridi-oss/proxy-monster/issues/5)) ([ff35f4e](https://github.com/ridi-oss/proxy-monster/commit/ff35f4e7f24de092c67054339b15b842674bfeb0))


### Build & Dependencies

* **deps:** depend on the published mysqlwire, not the sibling directory ([#11](https://github.com/ridi-oss/proxy-monster/issues/11)) ([63c9603](https://github.com/ridi-oss/proxy-monster/commit/63c9603ff28a6224102ed3923430b3f18a101f3f))
* hold dependency updates for a cooldown, and accept Dependabot's subject case ([121d8c0](https://github.com/ridi-oss/proxy-monster/commit/121d8c0a0bf9d02bfe4edf491d01df89e2530132))
* keep the release trains below 1.0.0 ([#19](https://github.com/ridi-oss/proxy-monster/issues/19)) ([45ecde9](https://github.com/ridi-oss/proxy-monster/commit/45ecde9ed7a89ddbe72f8cabe424f2c27d3236b5))
* move the Go toolchain to 1.26 ([f4f62e1](https://github.com/ridi-oss/proxy-monster/commit/f4f62e1196f76367aa08bf41608f5a6080557da5))
* pin @types/node to the Node major the toolchain runs ([0e83120](https://github.com/ridi-oss/proxy-monster/commit/0e83120b8c649f08a86e59d36328b44dffbf7a7b))
* register the native-lib tasks the way Gradle 9 requires ([056fc73](https://github.com/ridi-oss/proxy-monster/commit/056fc73c93e25d468501574742abca6abd188591))
* release trains for the server, the client, and mysqlwire ([#12](https://github.com/ridi-oss/proxy-monster/issues/12)) ([f6c95f1](https://github.com/ridi-oss/proxy-monster/commit/f6c95f120685e052c576465c8e9ec00d4d5ce0be))


### Documentation

* **pmon:** install from the Homebrew tap ([#38](https://github.com/ridi-oss/proxy-monster/issues/38)) ([8d99938](https://github.com/ridi-oss/proxy-monster/commit/8d9993832a0e80bf81a2072e7413d8269abb94e1))
