# Changelog

## [0.1.18](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.17...pmon-v0.1.18) (2026-12-22)


### Bug Fixes

* **pmon/tray:** drain an autorelease pool in every native entry point ([3b809ab](https://github.com/ridi-oss/proxy-monster/commit/3b809ab12f798630ca5e90b7ae64bf37b790a929))
* **pmon:** accept Athena rest-json requests from current AWS CLIs ([4891571](https://github.com/ridi-oss/proxy-monster/commit/4891571af600ba9af0fb4ab22b9c811d63612df6))

## [0.1.17](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.16...pmon-v0.1.17) (2026-11-19)


### Features

* **pmon:** broker BigQuery clients ([8eed899](https://github.com/ridi-oss/proxy-monster/commit/8eed89920bedcd5283f082f2eb8754276d50755d))
* **pmon:** relay BigQuery Storage Read calls ([61a718c](https://github.com/ridi-oss/proxy-monster/commit/61a718c759dc882181ec795adcaaea352c4ad529))


### Refactoring

* **pmon:** read the database from connection info ([bba4329](https://github.com/ridi-oss/proxy-monster/commit/bba43297aca5b46752210792abffb493af94a550))
* **pmon:** share the HTTP-API broker relay ([b6658af](https://github.com/ridi-oss/proxy-monster/commit/b6658af530d14d55c113e84d6af6ccd5124821e1))


### Build & Dependencies

* **deps:** Bump the go group across 3 directories with 21 updates ([9ec40e6](https://github.com/ridi-oss/proxy-monster/commit/9ec40e687c9d0ec56ee12a8e9ce914fdd8d41088))
* **deps:** tidy cpgo and pmon/tray for the go group bump ([b04f43b](https://github.com/ridi-oss/proxy-monster/commit/b04f43b9dfdbd819c2b34ba22496b606a7dfc80a))

## [0.1.16](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.15...pmon-v0.1.16) (2026-10-21)


### Bug Fixes

* **pmon:** keep socket-path test dirs short under macOS TMPDIR ([a41e226](https://github.com/ridi-oss/proxy-monster/commit/a41e226ba31d1b869a7a2bc2a79b3457ad03f60e))
* **pmon:** retry the config rename while Windows blocks it ([6c7d26c](https://github.com/ridi-oss/proxy-monster/commit/6c7d26c559628910502db1a332e28996e66ee618))


### Build & Dependencies

* build every Go binary with Go 1.26.10 ([5e4abb9](https://github.com/ridi-oss/proxy-monster/commit/5e4abb986f4a5966cf4833ff651f7c4baf56f507))

## [0.1.15](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.14...pmon-v0.1.15) (2026-10-16)


### Features

* **pmon/tray:** Reconnect a remote from the menu and Settings ([604a07e](https://github.com/ridi-oss/proxy-monster/commit/604a07eef58b02d7192d2f88b0871a9459c988d6))
* **pmon:** reconnect a remote now, and never cut off a pending ssh ([c30e342](https://github.com/ridi-oss/proxy-monster/commit/c30e342d2834df7f28db0d5021c5bcf2a561a6aa))

## [0.1.14](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.13...pmon-v0.1.14) (2026-10-15)


### Features

* **tray:** manage a remote's servers in Settings ([abc294f](https://github.com/ridi-oss/proxy-monster/commit/abc294f91e9031ce7b20183e3f8be7f0fcaa89ae))
* **tray:** show the icon as signed in while any sign-in works ([077d376](https://github.com/ridi-oss/proxy-monster/commit/077d3767fa3966423cf8f9c2cb3f92249177de1f))

## [0.1.13](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.12...pmon-v0.1.13) (2026-10-13)


### Features

* **pmon:** forward a remote daemon's datasources to local ports ([ed47036](https://github.com/ridi-oss/proxy-monster/commit/ed47036d1d70226e87a330834c2a527394477e38))
* **pmon:** keep an SSH connection to a remote pmon daemon ([c5a0654](https://github.com/ridi-oss/proxy-monster/commit/c5a06545cb1ad247cc90e8ab6a49022505b86797))
* **pmon:** pmon --remote runs any command against a remote daemon ([50e8141](https://github.com/ridi-oss/proxy-monster/commit/50e81414e100b1a31219b2e7627f2736567841f2))
* **pmon:** reach a remote daemon without pmon on the remote's PATH ([346c862](https://github.com/ridi-oss/proxy-monster/commit/346c86295115b5907e4be021254ac446d864481a))
* **pmon:** register a remote's servers with AI apps ([23a6c87](https://github.com/ridi-oss/proxy-monster/commit/23a6c8797d279ee2e8999bc12a238695e76b671a))
* **tray:** manage remotes in Settings, and notify when one drops ([5e95341](https://github.com/ridi-oss/proxy-monster/commit/5e95341ab0f18c049fb6940433194a575781d590))
* **tray:** show remote daemons in the menu and act on them ([d9bddcc](https://github.com/ridi-oss/proxy-monster/commit/d9bddcc6edfbfb27729440d4d47f679dc11df1d4))
* **tray:** the status icon marks only what needs attention, and a ready update ([16c8f12](https://github.com/ridi-oss/proxy-monster/commit/16c8f124a4fc733ac06da5f396181fb28e7e9edd))


### Bug Fixes

* **pmon:** read a stopped default daemon beside others as not running ([f84d9d4](https://github.com/ridi-oss/proxy-monster/commit/f84d9d428c7d193cc382917378dddc9cd6d3f764))
* **pmon:** remote tunnel fixes from review ([1c18291](https://github.com/ridi-oss/proxy-monster/commit/1c18291f6cd91676e2ef8109a357ca6847c4f002))


### Refactoring

* **pmon:** key a remote's forwards by server and datasource ([8361d7e](https://github.com/ridi-oss/proxy-monster/commit/8361d7e8ab1a3e04128cdb71a1d587f726d465f5))


### Documentation

* **pmon:** remotes and --remote ([bebc6f2](https://github.com/ridi-oss/proxy-monster/commit/bebc6f264ae24cee136266f66a39161b1284084b))

## [0.1.12](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.11...pmon-v0.1.12) (2026-10-12)


### Features

* **tray:** install for me or all users; put pmon on PATH and uninstall from the app ([c3ad842](https://github.com/ridi-oss/proxy-monster/commit/c3ad84281e270e7236bd7883bcd20b3a5cdc46c0))


### Bug Fixes

* **pmon:** report the release's version ([3185266](https://github.com/ridi-oss/proxy-monster/commit/3185266fc2e93092f0ce6f5a0e80e2d972e299f8))

## [0.1.11](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.10...pmon-v0.1.11) (2026-10-12)


### Bug Fixes

* **tray:** resolve package-windows.sh's paths from the caller's directory ([b1c8833](https://github.com/ridi-oss/proxy-monster/commit/b1c8833814c9ef477faf69e164fdcda0eda534d8))

## [0.1.10](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.9...pmon-v0.1.10) (2026-10-12)


### Features

* **pmon:** choose the default server ([033c27a](https://github.com/ridi-oss/proxy-monster/commit/033c27aa8f9aad87834c08dabd7ae10d78ad2548))
* **pmon:** match AI-app entries to the MCP URL the server advertises ([1a49f43](https://github.com/ridi-oss/proxy-monster/commit/1a49f43fc4d262137e3eaab0f68541dd61c87aa6))
* **pmon:** name a server after its instance ([1b4385c](https://github.com/ridi-oss/proxy-monster/commit/1b4385c454b2816c1c94bcf3612663802cc32e78))
* **pmon:** name AI-app entries pmon-&lt;server&gt; ([9fc90ef](https://github.com/ridi-oss/proxy-monster/commit/9fc90eff19a394c917ee135536f22f834eeca96d))
* **pmon:** pmon mcp --install and --uninstall ([1dc5c5c](https://github.com/ridi-oss/proxy-monster/commit/1dc5c5ccf2d96a5dae5ffd5c068e5af8af597429))
* **pmon:** pmon server rename ([5c45477](https://github.com/ridi-oss/proxy-monster/commit/5c4547789f195765d9f6b8008e8d745fb5826f6a))
* **pmon:** pmon version, and the server version in pmon status ([fdddb93](https://github.com/ridi-oss/proxy-monster/commit/fdddb93efa15ef1b36483e4d23abddb385c5d663))
* **pmon:** replace a server's https MCP entry with pmon's relay ([c65b8e7](https://github.com/ridi-oss/proxy-monster/commit/c65b8e7d14fd267bf87319afd5aee3458d7cb39e))
* **tray:** connect Claude Code and Codex without their CLIs ([a883bd5](https://github.com/ridi-oss/proxy-monster/commit/a883bd56db2d44e8d1d7720a175ea14bca56011a))
* **tray:** Settings window on Windows ([c3941e1](https://github.com/ridi-oss/proxy-monster/commit/c3941e1ac89f62f37e7c7d2007be48cdb2c27d1e))
* **tray:** show the server version in Settings ([9b6cba5](https://github.com/ridi-oss/proxy-monster/commit/9b6cba5bc84816f1c59a9a9235d23739aa3253d3))
* **tray:** start the daemon when the app launches ([ee2de34](https://github.com/ridi-oss/proxy-monster/commit/ee2de3432012073c859011f8dd24ed2354fe7383))
* **tray:** update itself on Windows with WinSparkle ([7dde046](https://github.com/ridi-oss/proxy-monster/commit/7dde04683b12b816dcc64f0e6babe9500758a48f))
* **tray:** Windows dialog, clipboard, links and AI-app locations ([4239d5f](https://github.com/ridi-oss/proxy-monster/commit/4239d5f0e352cace22cb62006cdb59b57caa3dd8))
* **tray:** Windows login item, preferences, toasts and pmon:// links ([e8da31e](https://github.com/ridi-oss/proxy-monster/commit/e8da31ede61d5ebf7a5ee69319216fc505367c3a))
* **tray:** Windows notification-area icon ([5131419](https://github.com/ridi-oss/proxy-monster/commit/5131419d11d18233751d99fd3304e58816aef610))


### Bug Fixes

* **pmon:** judge AI-app entries in the config their CLI edits ([a0d0834](https://github.com/ridi-oss/proxy-monster/commit/a0d0834b974213b3ac42ba7d1fecefcbdfbb9040))
* **pmon:** keep a dotted name one Codex server ([169bce0](https://github.com/ridi-oss/proxy-monster/commit/169bce085a7d5001b41cebbaafbb7e55f9a3a973))
* **pmon:** keep an AI app's entry when replacing it fails ([8c571ce](https://github.com/ridi-oss/proxy-monster/commit/8c571ce49e267e1b7f00ade21338a76d52384d0e))
* **pmon:** keep the Windows daemon running when its launcher's job ends ([5f32a0a](https://github.com/ridi-oss/proxy-monster/commit/5f32a0a0506b175ad7d390a5f6cbb208c3e7aad0))
* **pmon:** let an unelevated process use state an elevated one created ([42eb19c](https://github.com/ridi-oss/proxy-monster/commit/42eb19c3e9127b5aeab09602439fa426d81d3174))
* **pmon:** put the entry name before claude mcp add's -e values ([74d17cf](https://github.com/ridi-oss/proxy-monster/commit/74d17cfab179e83f1d9bcc4423793f3a06c18455))
* **pmon:** restart Claude Desktop once for pmon mcp --install ([c2d643b](https://github.com/ridi-oss/proxy-monster/commit/c2d643ba8d121072f70bf1f844afdb247dde1739))


### Refactoring

* **pmon:** share AI-app MCP registration in internal/aiapps ([70fe02b](https://github.com/ridi-oss/proxy-monster/commit/70fe02b173f5a946ea75b39213853e9392b8bdf7))
* **tray:** talk to the Settings window over its stdin and stdout ([592e9b8](https://github.com/ridi-oss/proxy-monster/commit/592e9b8aba38a1457217209b9e737c90cce6a1c7))


### Build & Dependencies

* **tray:** per-user MSI for Windows ([e80f419](https://github.com/ridi-oss/proxy-monster/commit/e80f419f51e5b25ff0dad5ece595735acf90b8fe))
* **tray:** sign-windows.sh reads the token PIN from 1Password ([fa74af1](https://github.com/ridi-oss/proxy-monster/commit/fa74af1cdde82c644f7b17d53dc5cbc553cd144f))

## [0.1.9](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.8...pmon-v0.1.9) (2026-10-08)


### Features

* **pmon:** pass the client's multi-statement choice to the proxy ([7152347](https://github.com/ridi-oss/proxy-monster/commit/7152347cbc189ca7798fe86c7bf6bd726064957d))
* **pmon:** start, stop and trust the daemon binary on Windows ([1e1a826](https://github.com/ridi-oss/proxy-monster/commit/1e1a82644985761c96544f425cb6ea6e4d782c7f))
* **pmon:** state locks and private directories on Windows ([da7c585](https://github.com/ridi-oss/proxy-monster/commit/da7c5852665471d01f7bb61f9cdf375075fea13a))
* **tray:** update itself with Sparkle ([bb9b443](https://github.com/ridi-oss/proxy-monster/commit/bb9b443594c45d1ff61d42778d46f991af2fc367))
* **tray:** Updates setting in Settings › General ([fd1394e](https://github.com/ridi-oss/proxy-monster/commit/fd1394e17638e3bd8855569f40c0b9da3c9b7e52))


### Build & Dependencies

* **tray:** embed Sparkle in builds that have an update feed ([f0878f8](https://github.com/ridi-oss/proxy-monster/commit/f0878f88ce80ecff40cdd0a93d758c984854cb01))

## [0.1.8](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.7...pmon-v0.1.8) (2026-10-07)


### Features

* end a pmon login on the server at logout and at re-login ([91c14d8](https://github.com/ridi-oss/proxy-monster/commit/91c14d8a5a756ac2832e261ecb58085339e7eaad))
* get_pmon_guide and the connect page's pmon block ([3057674](https://github.com/ridi-oss/proxy-monster/commit/3057674dde6cef4231f277511ba7cf19a948e400))
* **pmon:** `pmon login --scopes` and granted scopes in `pmon status` ([2a8b467](https://github.com/ridi-oss/proxy-monster/commit/2a8b4676963aba7730e9f885f96894bd1b8202f2))
* **pmon:** `pmon mcp`, a stdio MCP bridge over the pmon login ([ec17a79](https://github.com/ridi-oss/proxy-monster/commit/ec17a798a3bb874865704aa9e33cf9db46b12aa6))
* **tray:** a menu per server, every copy format, state icons, native notifications ([2a7cb3f](https://github.com/ridi-oss/proxy-monster/commit/2a7cb3f1a7b5e9f38ecff9a70d5f84575de1a2f9))
* **tray:** a Settings window for servers, AI apps and login ([8dbc837](https://github.com/ridi-oss/proxy-monster/commit/8dbc837b1225e7925ebc90f12f8515cc783c42bf))
* **tray:** connect Claude Desktop, Claude Code and Codex to a server ([460db91](https://github.com/ridi-oss/proxy-monster/commit/460db91fa16edd79dafb3634f5c7704658f3c653))
* **tray:** English and Korean, with language and theme settings ([bb394d6](https://github.com/ridi-oss/proxy-monster/commit/bb394d659405f2bc5f28dddcfc59d3c840fc552b))
* **tray:** open pmon://connect links from the console ([6f1e5aa](https://github.com/ridi-oss/proxy-monster/commit/6f1e5aa26048d0d1e2e00d37036b5bd10ea564d3))


### Bug Fixes

* **pmon:** say when the daemon or the server is older than pmon mcp ([37da5a5](https://github.com/ridi-oss/proxy-monster/commit/37da5a5e001fa8914f1a84a2ba993faa16b68842))
* **tray:** name local builds after the pmon tag ([cad3037](https://github.com/ridi-oss/proxy-monster/commit/cad303702b84fb0d65d550d94326631ada741fe5))
* **tray:** review fixes for Settings, AI apps, connect links and notices ([2fe5a3c](https://github.com/ridi-oss/proxy-monster/commit/2fe5a3c222889aa07de16ad91539496260a93bf4))


### Refactoring

* **pmon:** move the CLI and other pmon-only packages under internal/ ([4e82d86](https://github.com/ridi-oss/proxy-monster/commit/4e82d86ca2e51a6221f20be3bc911f629ce459b8))
* **pmon:** move the menu-bar app into pmon/tray ([427357f](https://github.com/ridi-oss/proxy-monster/commit/427357f8003b62c65be6d998ea7337c6185aef1f))

## [0.1.7](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.6...pmon-v0.1.7) (2026-10-01)


### Features

* **pmon:** broker a local Athena endpoint ([120228e](https://github.com/ridi-oss/proxy-monster/commit/120228eb1fff45477f5eedd01915f318693e4d85))
* **pmon:** format Athena client configuration with local SigV4 credentials ([9f75ae6](https://github.com/ridi-oss/proxy-monster/commit/9f75ae6ff30ef499b110a79594f05f1539dcf748))

## [0.1.6](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.5...pmon-v0.1.6) (2026-09-30)


### ⚠ BREAKING CHANGES

* **pmon:** require a control-plane URL on the first login

### Features

* **pmon:** add server commands and a server argument to the CLI ([145c0c3](https://github.com/ridi-oss/proxy-monster/commit/145c0c38b46c37ae92bea33aa17f32869c9a5f5d))
* **pmon:** broker PostgreSQL connections ([d9303df](https://github.com/ridi-oss/proxy-monster/commit/d9303df11e8d4101d0e1368a860ae532a6f0fd23))
* **pmon:** keep a named set of servers in the daemon ([b80935a](https://github.com/ridi-oss/proxy-monster/commit/b80935a9fbaee28d392d3a973ec3dede0f929022))
* **pmon:** render PostgreSQL connection strings ([3127ea8](https://github.com/ridi-oss/proxy-monster/commit/3127ea8657478376070431d1a44a3b0a677dacb2))
* **pmon:** require a control-plane URL on the first login ([755dc55](https://github.com/ridi-oss/proxy-monster/commit/755dc550e1892a586a26f07f7ec5b11db434f9d7))
* **pmontray:** show every server's datasources ([94117b6](https://github.com/ridi-oss/proxy-monster/commit/94117b6d92a5296fdf5a342c6c862a55eed2405f))


### Bug Fixes

* **pmon:** refuse to act on a daemon from before multi-server support ([c7168ca](https://github.com/ridi-oss/proxy-monster/commit/c7168caabc949b0970c55d70a5102be76d0c82b1))
* **pmon:** stabilize daemon control sockets ([#262](https://github.com/ridi-oss/proxy-monster/issues/262)) ([be370d3](https://github.com/ridi-oss/proxy-monster/commit/be370d346fe4cc5cbd6acf4149890145651f4195))
* **pmon:** use moby/moby HostConfig in client interop test ([#281](https://github.com/ridi-oss/proxy-monster/issues/281)) ([b1de20a](https://github.com/ridi-oss/proxy-monster/commit/b1de20a7e4a9949abc25429d22f26a83cd7a7f95))


### Refactoring

* **pmon:** declare provider connection formats and carry connection metadata ([3dcc427](https://github.com/ridi-oss/proxy-monster/commit/3dcc4270e4b97a1e10743fb13cac6c79b77779ee))
* **pmon:** format connection strings through a provider registry ([83092bb](https://github.com/ridi-oss/proxy-monster/commit/83092bbed49d63ed2b00b0b6b3f09573557451f2))
* **pmon:** serve local listeners through the provider ([2622810](https://github.com/ridi-oss/proxy-monster/commit/2622810f17c81820f970512b0dd5f349863614ee))


### Build & Dependencies

* **deps:** bump github.com/docker/docker in /pmon ([#216](https://github.com/ridi-oss/proxy-monster/issues/216)) ([ee1babd](https://github.com/ridi-oss/proxy-monster/commit/ee1babd8d3487fda7eaf7ba99d8c37c3a1d29823))
* **deps:** bump the go group across 4 directories with 8 updates ([#256](https://github.com/ridi-oss/proxy-monster/issues/256)) ([d431547](https://github.com/ridi-oss/proxy-monster/commit/d431547ff28646ad24ec82226b8387510ba3ce5a))


### Chores

* cut server 0.1.21 for the [#202](https://github.com/ridi-oss/proxy-monster/issues/202) revert ([#230](https://github.com/ridi-oss/proxy-monster/issues/230)) ([5001b8c](https://github.com/ridi-oss/proxy-monster/commit/5001b8ccd91a3a9f9ef47f5fc6efe50f0a86f715))
* **pmon:** release pmon 0.1.6 ([74e74b8](https://github.com/ridi-oss/proxy-monster/commit/74e74b819050f5a44ca07f7c0198af9be6f9cb9e))

## [0.1.5](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.4...pmon-v0.1.5) (2026-08-20)


### Build & Dependencies

* bump mysqlwire to v0.1.4 in goproxy and pmon ([#220](https://github.com/ridi-oss/proxy-monster/issues/220)) ([d45f214](https://github.com/ridi-oss/proxy-monster/commit/d45f214010ac98df0ae9b4ae8e27ce23fe8dc6f9))

## [0.1.4](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.3...pmon-v0.1.4) (2026-08-13)


### Features

* **pmon:** add JDBC truncation diagnostics opt-in ([#129](https://github.com/ridi-oss/proxy-monster/issues/129)) ([6160315](https://github.com/ridi-oss/proxy-monster/commit/61603152491aa1babc5cea80b72f6690bb06f292))


### Build & Dependencies

* **deps:** bump mysqlwire to v0.1.3 in goproxy and pmon ([#196](https://github.com/ridi-oss/proxy-monster/issues/196)) ([54d0491](https://github.com/ridi-oss/proxy-monster/commit/54d049160706fd8c99683aa5caa97c4d29b76e44))
* **deps:** bump the go group across 4 directories with 14 updates ([#181](https://github.com/ridi-oss/proxy-monster/issues/181)) ([47f3f3c](https://github.com/ridi-oss/proxy-monster/commit/47f3f3c57c7d2ceba31e201c3e2e7187ea28015f))

## [0.1.3](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.2...pmon-v0.1.3) (2026-08-05)


### Bug Fixes

* **pmon:** advertise CONNECT_WITH_DB so JDBC/DBeaver clients connect ([4f08d55](https://github.com/ridi-oss/proxy-monster/commit/4f08d556e76e037d1e81ac94fdae6003fb757a7b))


### Build & Dependencies

* **pmon:** pin mysqlwire v0.1.2 for the auth-scramble fix ([#110](https://github.com/ridi-oss/proxy-monster/issues/110)) ([bc9f265](https://github.com/ridi-oss/proxy-monster/commit/bc9f265254d1a125b8a93a5908492fde2c0e5301))

## [0.1.2](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.1...pmon-v0.1.2) (2026-08-03)


### Features

* **pmon:** check the local password before brokering a connection ([#67](https://github.com/ridi-oss/proxy-monster/issues/67)) ([87d3156](https://github.com/ridi-oss/proxy-monster/commit/87d3156f2cb73d86cb64b99c7ffbaa99c962a8e0))


### Bug Fixes

* **pmon:** open the browser from the CLI, and surface a daemon that is not this build ([#70](https://github.com/ridi-oss/proxy-monster/issues/70)) ([17ac5bb](https://github.com/ridi-oss/proxy-monster/commit/17ac5bb590f83fc2691131e16dbb052e9d632880))


### Build & Dependencies

* require mysqlwire v0.1.1 ([#80](https://github.com/ridi-oss/proxy-monster/issues/80)) ([e64bebf](https://github.com/ridi-oss/proxy-monster/commit/e64bebf4c89e5e44ec6d76ade8b2c104a585a85c))

## [0.1.1](https://github.com/ridi-oss/proxy-monster/compare/pmon-v0.1.0...pmon-v0.1.1) (2026-07-31)


### Build & Dependencies

* move the Go toolchain to 1.26 ([f4f62e1](https://github.com/ridi-oss/proxy-monster/commit/f4f62e1196f76367aa08bf41608f5a6080557da5))


### Documentation

* **pmon:** install from the Homebrew tap ([#38](https://github.com/ridi-oss/proxy-monster/issues/38)) ([8d99938](https://github.com/ridi-oss/proxy-monster/commit/8d9993832a0e80bf81a2072e7413d8269abb94e1))

## 0.1.0 (2026-07-30)


### Build & Dependencies

* **deps:** depend on the published mysqlwire, not the sibling directory ([#11](https://github.com/ridi-oss/proxy-monster/issues/11)) ([63c9603](https://github.com/ridi-oss/proxy-monster/commit/63c9603ff28a6224102ed3923430b3f18a101f3f))
* release trains for the server, the client, and mysqlwire ([#12](https://github.com/ridi-oss/proxy-monster/issues/12)) ([f6c95f1](https://github.com/ridi-oss/proxy-monster/commit/f6c95f120685e052c576465c8e9ec00d4d5ce0be))
