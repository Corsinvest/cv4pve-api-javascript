# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
The major and minor version follow Proxmox VE (9.3.x targets Proxmox VE 9.3); the patch number can include breaking changes, listed under "Changed (breaking)".

Versions before 9.2.1 are described in the [GitHub releases](https://github.com/Corsinvest/cv4pve-api-javascript/releases).

## [9.3.0] - 2026-12-09

### Added
- Api: generated from Proxmox VE 9.3, 36 new endpoints ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36)):
  - Multipath of the cluster, `cluster.multipath`: `overrides` (`readOverrides`, `setOverrides`) and `wwid` (`wwidIndex`, `addWwid`, `get(wwid)` with `readWwid`, `updateWwid`, `removeWwid`)
  - SAN: `cluster.san.status` and, on a node, `nodes.get(node).san` with `iscsi.status`, `iscsi.target`, `nvmeof.status`, `nvmeof.controller` (`get(controller).disconnect`) and `luns`
  - NVMe over Fabrics scan, `nodes.get(node).scan.nvmeof.nvmeofscan(portal)`
  - Guest agent of a VM: `getCpustats`, `getDisks`, `getDiskstats`, `getLoad` under `nodes.get(node).qemu.get(vmid).agent`
  - APT history of a node under `nodes.get(node).apt`: `history`, `termlog`, `updateChangelogs`, `installedChangelog`, `transactionChangelogs`
  - Access log of a node, `nodes.get(node).accessLog`: `accessLog(...)` and `stats.accessLogStats(...)`
  - Maintenance mode of a node, `nodes.get(node).maintenance.maintenanceSet(maintenance_mode)`
  - Storage plugins, `plugins.storage.plugin`: `index(origin)` and `get(type).info()`
- Api: new parameters at the end of the method, a call by position keeps working ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36)):
  - `getMatcher(migrate_to_expression)` of `cluster.notifications.matchers.get(name)`
  - `zone` of `addFabric` and `updateFabric` under `cluster.sdn.fabrics.fabric`
  - `sync_time_on_resume` of `vmResume` and of the `rollback` of a snapshot of a VM
  - `digest` of `delete_` of `storage.get(storage)`
- Tests: a parameter named as a reserved word is sent with the name of the API ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36))

### Changed (breaking)
- The parameters of these methods changed position: Proxmox VE 9.3 adds parameters among the old ones, in alphabetical order. A call that passes them by position has to be updated ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36)):
  - `cluster.replication`: `create` and `get(id).update` have `skip_freeze_fs` before `source`
  - `cluster.notifications.matchers`: `createMatcher` and `get(name).updateMatcher` have `expression` after `disable`
  - `cluster.ha.resources.get(sid).migrate.migrate`: now `(resource_type, node, skip_config_check, with_conntrack_state)`, it was `(node)`
  - `cluster.ceph.flags.setFlags`: `noautoscale` is the first parameter
  - `cluster.sdn.vnets.get(vnet).ips`: `ipcreate` and `ipdelete` are now `(ip, mac, zone)`, `ipupdate` is now `(ip, mac, vmid, zone)`; `zone` was the second parameter
  - `cluster.sdn.zones`: `create` and `get(zone).update` have `ct_zone`, `dedicated_vrf` after `controller` and `route` after `reversedns`
  - `cluster.options.setOptions`: `token_policy` after `tag_style`
  - `createVm` of `nodes.get(node).qemu` and of `nodes.get(node).lxc`: `allow_identity_mismatch` after `agent` (VM) and after `vmid` (container)
  - `vmStart` of a VM: `sync_time_on_resume` after `stateuri`
  - `migrateVm` of a VM and of a container: `skip_config_check` after `online` (VM) and after `restart` (container)
  - `remoteMigrateVm` of a VM and of a container: `allow_new_uid` after `target_storage`
  - `nodes.get(node).network`: `createNetwork` and `get(iface).updateNetwork` have `ip_forward` after `gateway6` and `vrf` at the end
  - `pools.updatePool` and `pools.get(poolid).updatePoolDeprecated`: `network` after `delete_`
- `storage.create` and `storage.get(storage).update`: the parameters are no longer in alphabetical order, Proxmox VE 9.3 groups them by type of storage. `update` takes the type of the storage as its first parameter, `type`. `authsupported` of `create` and `server` of `update` are removed ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36))

### Fixed
- A parameter of the API named as a word reserved in strict mode made the client fail to load: `apt.history` of Proxmox VE 9.3 has a `package` parameter. Such a parameter is now generated with a final `_` (`package_`), as `delete_` and `export_`; the name sent to Proxmox VE does not change ([#36](https://github.com/Corsinvest/cv4pve-api-javascript/pull/36))

## [9.2.2] - 2026-10-05

### Added
- `Result.error`: the parameters refused by Proxmox VE as text, one per line as `name : message`; an empty string when the response has no errors ([#27](https://github.com/Corsinvest/cv4pve-api-javascript/pull/27))
- `PveClient.getNodeFromTask(upid)`, static: the node of a task, read from its identifier ([#27](https://github.com/Corsinvest/cv4pve-api-javascript/pull/27))
- Documentation site at [corsinvest.github.io/cv4pve-api-javascript](https://corsinvest.github.io/cv4pve-api-javascript/), built with Astro Starlight and published by the new `Docs` workflow; the pages are rewritten on the current client and replace the Markdown files of `docs/` ([#26](https://github.com/Corsinvest/cv4pve-api-javascript/pull/26))
- Icon of the project (`icon.svg`) ([#26](https://github.com/Corsinvest/cv4pve-api-javascript/pull/26))
- Tests: `test/typings.test.js` compiles the calls of a TypeScript user against the typings of the package ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))

### Changed (breaking)
- The error of a request (no answer, timeout, an answer that is not JSON) is no longer printed on standard error by default: the `proxmox-ve:error` log is off in a new client, as the `proxmox-ve:debug` one. Turn it on with `client.logEnabled = true` or with the `DEBUG=proxmox-ve:error` environment variable. The call still rejects with the same error ([#27](https://github.com/Corsinvest/cv4pve-api-javascript/pull/27))
- `NaN`, `Infinity`, a function and a `Symbol` are refused with a `TypeError` also inside an array or an object of a parameter: they were sent as `null` or dropped. A circular reference is refused with a `TypeError` also in GET and DELETE requests ([#27](https://github.com/Corsinvest/cv4pve-api-javascript/pull/27))
- `responseType` refuses a value that is not `json` or `png` with a `RangeError`: any value was accepted and went in the path of the request ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))
- `responseInError` is `false` for an answer with `errors` set to `null` ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))

### Changed
- `README.md` rewritten, with links to the documentation site ([#26](https://github.com/Corsinvest/cv4pve-api-javascript/pull/26))
- The Publish workflow puts the section of the released version of `CHANGELOG.md` in the release notes ([#25](https://github.com/Corsinvest/cv4pve-api-javascript/pull/25))

### Fixed
- The values of the path were not encoded: with `pools.get("a#b")` the request went to the pool `a`, with a `?` the rest became the query string, a space rejected with `ERR_UNESCAPED_CHARACTERS` and a non-ASCII character was corrupted. Every value given to a `get(...)` of the tree is now encoded ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))
- TypeScript typings: every parameter of the generated methods was required, so a call such as `snapshot("name")` or `vmStart()` did not compile. The optional parameters are now optional ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))
- A timeout was logged twice, the second time as `socket hang up` ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))
- Debug log and `Result.toString()`: a password or a token inside an array or an object of a parameter was shown ([#28](https://github.com/Corsinvest/cv4pve-api-javascript/pull/28))
- `logEnabled` of a new client was `undefined` instead of `false` ([#27](https://github.com/Corsinvest/cv4pve-api-javascript/pull/27))
- The examples of the old `docs/` and `README.md` called generated methods with an object of parameters, as in `updateVm({memory: 4096})`: the generated methods take their parameters by position, so the object was sent as the value of the first parameter. The new pages use raw calls for the configuration of a VM ([#26](https://github.com/Corsinvest/cv4pve-api-javascript/pull/26))

## [9.2.1] - 2026-10-05

### Added
- Api: Ceph health mute, `cluster.ceph.healthMute`: `healthMuteIndex()` and `get(code).healthMute(value, sticky, ttl)` ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- Api: Ceph rolling restart, `restartBulk` on `/cluster/ceph/restart-bulk` and `/nodes/{node}/ceph/restart-bulk` ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- Api: Ceph releases, `releases()` on `/nodes/{node}/ceph/releases` ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- Api: `/nodes/{node}/journal` `journal` has the new filters `identifiers`, `kernel`, `priority`, `service`, `structured`, `unit`, `units` ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- `validateCertificate` property (default `false`): the certificate of the node could not be validated at all ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- `PveResultException`, exported: thrown when the status of a task cannot be read and when a login needs a second factor and no code is given ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20))
- A timeout rejects with `code` `ETIMEDOUT` ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- Tests: offline tests of the base client in `test/base.test.js` and of the generated client in `test/generated.test.js` (`https.request` replaced by a fake, no cluster needed), run by the build workflow with `npm test`; tests on a real Proxmox VE in `test/live.test.js`, run with `npm run test:live` (`PVE_HOST`, `PVE_API_TOKEN`, `PVE_TEST_VMID`). The old manual script `test.js` is removed ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21), [#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))

### Changed (breaking)
- The parameters of these methods changed position. A call that passes them by position has to be updated ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22)):
  - `nodes.get(node).journal.journal`: the new filters are placed among the old parameters, now `(endcursor, identifiers, kernel, lastentries, priority, service, since, startcursor, structured, unit, units, until)`
  - `cluster.ha.rules.createRule`: now `(rule, type, resources, affinity, comment, disable, nodes, strict)`, it was `(resources, rule, type, ...)`
  - `cluster.ha.rules.get(rule).updateRule`: now `(type, delete_, digest, affinity, comment, disable, nodes, resources, strict)`
- The value of the path is no longer a parameter of the method, it is taken from the indexer ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22)):
  - `route_map_id` of `listRouteMapEntriesForRouteMap`, `getRouteMapEntry`, `updateRouteMapEntry` and `deleteRouteMapEntry` under `cluster.sdn.routeMaps.entries.get(route_map_id)`
  - `pci_id_or_mapping` of `pciIndex` and `mdevscan` under `nodes.get(node).hardware.pci.get(pci_id_or_mapping)`
- `timeout` refuses a negative value or a value that is not a number with a `RangeError`: a string such as `"1000"` was accepted. `0` still means no limit ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- Parameters that JSON cannot encode (`NaN`, `Infinity`, a function, a `Symbol`, a `BigInt`, a circular reference) reject with a `TypeError` before any request. `NaN` and `Infinity` were sent as `null`, a function and a `Symbol` were dropped silently ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- A login that needs a second factor and has no code throws `PveResultException`: it returned `true` with a ticket that could not be used ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20))
- A body that is not JSON (the page of a proxy, another service on that port) no longer rejects: the call resolves with a `Result` that keeps the HTTP status (a success becomes 502) and shows the start of the body in `reasonPhrase` ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- `getExitStatusTask` returns `null` for a task still running, it was `undefined` ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- `taskIsRunning` and `getExitStatusTask` throw `PveResultException` with the HTTP status and the Proxmox VE error when the status of the task cannot be read, instead of a `TypeError` ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20))

### Changed
- Indexed parameters (`netN`, `scsiN`, ...) are typed `Object<number, string>` instead of `Array`: with the old typings a TypeScript call that passed `{0: "..."}` was a type error ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- `waitForTaskToFinish` makes one check at a time and returns `true` when the task is finished, also when the last check came after the timeout ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20))
- Workflows: permissions and job timeouts declared; the package is published with Node 22, required by the latest npm ([#19](https://github.com/Corsinvest/cv4pve-api-javascript/pull/19), [#23](https://github.com/Corsinvest/cv4pve-api-javascript/pull/23))

### Fixed
- Indexed parameters were never sent: `addIndexedParameter` read the parameters instead of the values, so `createVm` with `netN` sent `netvmid` and no `net0`. It affected `netN`, `scsiN`, `ideN`, `sataN`, `virtioN`, `mpN`, `linkN` and every other indexed parameter ([#22](https://github.com/Corsinvest/cv4pve-api-javascript/pull/22))
- Login with a second factor never worked on Proxmox VE 7 and later: the response to the challenge is now sent in a second call with `tfa-challenge`; a code without a type is sent as `totp:<code>` ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20))
- `login("user@realm", password)` sent the realm `pam` with the full name as user: the realm is read from the part after the last `@` ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- A failed login kept the ticket of the previous one, and an answer without a ticket was reported as a successful login ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- Debug log: the ticket and the CSRF token of the login answer, the value of a new API token, `tfa-challenge` and the query string of GET and DELETE requests were printed in clear ([#20](https://github.com/Corsinvest/cv4pve-api-javascript/pull/20), [#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- Crash on a body that is the literal `null`: the promise never settled ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- A task id that is not valid (null, empty, not a UPID) gave a `TypeError`: now a `PveResultException` before any request ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- PNG response type was not usable: the request goes to `/api2/png`, the bytes are returned as a data URI, an error answer keeps its status and reason, login and task status are always read as JSON ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
- `Result.methodType` was always `undefined` ([#21](https://github.com/Corsinvest/cv4pve-api-javascript/pull/21))
