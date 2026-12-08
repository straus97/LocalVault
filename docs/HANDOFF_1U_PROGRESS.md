# LocalVault 1U Handoff (sync foundation, in progress)

## 0. How to use this file

Self-contained handoff for a **new ChatGPT or Claude conversation**. It is a living document: each major 1U milestone must update it (and `@docs/PROJECT_STATUS.md`) as part of its closure. Git history and current source are the authority; where this file disagrees with `git log` or the code, Git and the code win, and the discrepancy should be reported.

- Latest source (code) commit audited for this handoff (1U-DOCSYNC-2): `f10fd4ebee665ba30eecb0dea3099bb2054e6518` (`fix(desktop): make legacy sync-state creation handle-bound`, G12T-2, branch `redesign/light-ui-v1.1`). The earlier documentation sync (1U-DOCSYNC, docs commit `b5b1102`) audited `4dd1ba639c9e80ee9e690f1e10c6bc6cf9821626` (D4); commits `9285f09` (G12T-1) and `f10fd4e` (G12T-2) came after it and are recorded below. The accepted G12T-3 acceptance (section 12) tested HEAD `6c8ee18a97246da29dda7199cd536e903cbf463e`, the 1U-DOCSYNC-2 docs commit on top of `f10fd4e` (the non-Markdown diff between them is empty, GIT). The G12T-3 Phase 2 change that records that acceptance is documentation only.
- This is **not** a statement of the current HEAD. A docs-only commit on top of that baseline will have a different hash, and a stored hash is never proof that the worktree is unchanged. Always run `git rev-parse HEAD` and `git status --porcelain=v1 -uall` (section 17).
- Evidence classes used below: **SOURCE** (checked against the code at the baseline), **GIT** (checked against commit history), **REPORTED** (stated by the user or an implementing session, not re-verified here), **UNRESOLVED** (no evidence available in the repository), and for the G12T-3 acceptance two more: **REVIEWED** (artifact evidence established by the independent ChatGPT review of the evidence archive and final logs, accepted by the user; recorded as the user stated it, not repeated by the documentation change) and **SESSION** (a Windows observation reported by the execution session and not independently repeated).
- Related canonical documents: `@docs/PROJECT_STATUS.md` (checkpoints), `@docs/ROADMAP.md` (sequencing and the proposed priority order), `@docs/ARCHITECTURE.md` (boundaries and format versions), `@docs/SECURITY_MODEL.md` (guarantees, limits, gate and decision registry). ChatGPT migration material: `@docs/CHATGPT_NEW_CHAT_PROMPT.md` (the copyable Russian starter; the only starter, see section 18) and `@docs/CHATGPT_PROJECT_SOURCES.md` (which files go into the ChatGPT Project Sources and how to refresh them). `@docs/HANDOFF_1T_COMPLETE.md` is historical as a milestone but is still the authoritative Android engineering closeout and is one of the eight primary ChatGPT Sources (its old `D:\LocalVault_Release` path is wrong; section 14 here takes precedence). Historical, not a starting point and not primary Sources: `@docs/HANDOFF_1T_PROGRESS.md`, `@docs/HANDOFF_1S_COMPLETE.md`, `@docs/HANDOFF_1R_COMPLETE.md`.
- **Current state in one paragraph:** G12T-2 (handle-bound legacy sync-state `create`) is implemented and committed, and its `C:` acceptance (G12T-3 Phase 1, plan Revision 3.5a, RUN `20261208-205359-00bb4399`) is **accepted** by the user after an independent evidence review. **G12-temp is CLOSED in the scoped acceptance sense** (section 12; the closure is recorded by the G12T-3 Phase 2 documentation change and takes effect only when the user accepts that change). **G12-vault, G12 overall, G2 and the decisions D2/D3, D5-D9 stay OPEN.** The next proposed task is a **read-only source audit** of `vault/storage.rs` and `vault/lifecycle.rs` (G12-vault, section 12a); it has not started.

## 1. Project purpose and scope

LocalVault is a local-first encrypted password manager. Frontend: Tauri 2 + React + TypeScript (`src/`). Security core and adapters: Rust. Windows desktop is the primary client; an Android client exists as a debug-signed engineering milestone (1T, not a release). **Synchronization does not exist.** There is no transport, provider, push, pull, adoption, publication or automatic sync. Stage order: 1U sync foundation (in progress) -> 1V multi-device hardening -> 1W Android QR/biometrics/Autofill -> 1X release. Details: `@docs/ROADMAP.md`.

## 2. Repository, branch, baseline

- Repository `D:\LocalVault` (remote `https://github.com/straus97/LocalVault`), branch `redesign/light-ui-v1.1`, base branch `main`.
- The shipped Windows `v1.0.0` (tag `v1.0.0`, source commit `04b6220`) is immutable and separate from this branch; see section 14.
- Application version strings (`package.json`, `src-tauri/tauri.conf.json`, `src-tauri/Cargo.toml`) are still `1.0.0`; release versioning belongs to 1X. (SOURCE)

## 3. Source map

| Path | Role |
|---|---|
| `crates/localvault-core/src/` | Platform-neutral Rust core: `crypto/` (private: KDF, AEAD, `state_mac.rs` HKDF/HMAC for sync-state records), `vault/format.rs`, `vault/data.rs` (schema 3 + revision), `sync.rs` (fingerprints, classifier, authenticated inspection), `sync_state.rs` (sync-state model, codecs v1-v4, pure transitions), `site.rs`, `totp.rs`. No I/O in `sync*`. |
| `src-tauri/src/vault/` | Windows adapter: `session.rs` and `session/` (unlocked session, approvals, B2 copy creation, dormant B3 assessments), `sync_state_store.rs` (device-local record store), `sync_file_adapter.rs`, `file_identity.rs`, `handle_ops.rs`, `held_removal.rs`, `held_staging.rs` (G12T-2: held staging file of the handle-bound `create`), `new_copy_file.rs`, `target_exchange.rs` (dormant), and test-only `legacy_record_exchange.rs`, `legacy_layout_assessment.rs`. |
| `src-tauri/src/commands/` | Tauri command glue. Sync-related: `sync_binding.rs` (7 commands), `copy_creation.rs` (3 commands). Registered in `src-tauri/src/lib.rs`. |
| `src/` | React UI. Sync-related: `SyncBindingDialog.tsx`, `CopyCreationFlow.tsx`. |
| `crates/localvault-android-bridge/`, `android/` | Android adapter (UniFFI/Kotlin). Not touched by 1U sync slices. |
| `src-tauri/tests/` | `compat_baseline.rs` (11 tests, committed schema-1/2 fixtures), `data_storage_integration.rs`. |

## 4. What works today (production-reachable)

- All pre-1U features: encrypted vaults, entries, categories, sites/profiles, favicon cache (the only sanctioned network path), password health, TOTP, backups, protected clipboard, auto-lock; Android read/write client. (`@docs/PROJECT_STATUS.md`)
- Vault schema 3 with an authenticated `revision: u64` (1U-2); legacy schemas 1/2 readable, migrated only by a committed write.
- **Windows "Связь с копией" dialog, ten registered commands, exactly three user actions:**
  1. Bind an **existing** byte-identical encrypted copy (one-time Rust-owned approval, 120 s).
  2. Show binding status and perform a **local** reset of the binding (removes only the device-local record; handle-bound since B3c-3b-2d-1).
  3. Create one **new, separate** encrypted copy on local NTFS (no replace, handle-bound publication, exact-byte verification). Creating a copy never binds it.
- Legacy (v1) sync-state store behaviours reachable through those actions: `load`, `create` (initial binding; **handle-bound since G12T-2 `f10fd4e`**), evidence capture and handle-bound `delete`; all guarded by the refuse-only compatibility gate. Behavioural consequence of G12T-2: initial binding is refused (`NoClobberUnsupported`) when the sync-state directory cannot be pinned as a plain directory on local NTFS, and two new ambiguous outcomes exist (`PublicationUnknown`, `IncompleteStagingCleanup`); none authorizes a retry, reset or overwrite. (SOURCE)
- None of these synchronizes, uploads, publishes or updates an already bound target. A copy in a synchronized folder is only a local file.

## 5. Milestone history (commit references)

Slices B1-B2 and the earlier stages are listed in `@docs/PROJECT_STATUS.md`. Slices after B2c, in commit order (GIT, with module headers SOURCE-checked):

| Slice | Commit | What it is | Reachability |
|---|---|---|---|
| B2 close (docs) | `0cc28bf` | Closed B2; architecture docs. | docs |
| B3a | `59c9914` | Read-only "would an update be allowed" diagnostic (`session/target_update.rs`, `AppState::assess_bound_target_update`). Not an authorization. | Compiled, no command or UI caller; exercised by tests only. |
| B3b-1 | `e72f927` | Held-handle NTFS exchange experiment (`target_exchange.rs`): old file renamed aside, new file renamed in, never replace. | Compiled as dead code (`allow(dead_code)`), unreachable; a test scans for references. |
| B3b-2p | `ad74542` | Guarded NTFS directory identity (`file_identity.rs`). | Internal helper. |
| B3b-2a | `459ebd5` | Read-only interrupted-exchange classifier (`session/exchange_recovery.rs`). | Compiled, no caller. Grants no recovery authority. |
| B3c-1 | `505d221` | Dormant sync-state **v2** (exchange record) codec in core. | No caller. |
| B3c-2a | `691d3f9` | Dormant authenticated sync-state **v3** codec (HMAC-SHA256 under an HKDF key derived from the Vault Key). Adds the `hkdf` crate (`=0.12.4`) to core. | No caller. |
| B3c-2 | `5e1c165` | Dormant pure exchange transitions (`begin_exchange`, `finalize_exchange`, `clear_exchange`). | No caller. |
| B3c-3a | `69be22e` | Dormant authenticated v3 loading (`session/authenticated_state.rs`, read-only). | No command caller. |
| B3c-3b-1 | `ce81aac` | Dormant v3 artifact/layout diagnostic (`inspect_v3_layout`, `assess_authenticated_sync_state`). | No production caller. |
| B3c-3b-2a | `f074991` | **Legacy compatibility gate**: the v1 store refuses when newer-state evidence sits beside the record. Adds fixed UI status text. | **Production-reachable** (refuse-only). |
| B3c-3b-2d-1 | `24fc685` | **Handle-bound legacy reset** (`held_removal.rs`); closes G12-reset in code. | **Production-reachable**. |
| G12-reset tests | `61decb7` | Session-level refusal tests for external hard links. | Tests. |
| G12R-1 | `ee87f0a` | Held-handle legacy v1 record **exchange** experiment (`legacy_record_exchange.rs`). | `cfg(all(test, windows))` only. |
| G12R-R1 | `f592e61` | Read-only interrupted-layout classifier (`legacy_layout_assessment.rs`). | `cfg(all(test, windows))` only. |
| G2-P1 | `a962da3` | Dormant authenticated sync-state **v4** succession codec in core. | No caller. |
| D4 | `4dd1ba6` | Legacy `SyncStateStore::replace` and its dependent wrappers excluded from non-test builds. | Production mutation authority removed. |
| 1U-DOCSYNC | `b5b1102` | Documentation synchronization (this handoff, status, roadmap, architecture, security model). | docs |
| G12T-1 | `9285f09` | **Test-only** NTFS characterization of the legacy sync-state temp-file races (1,161 lines, all in `sync_state_store.rs`; no production change). Its measurements (sharing modes, rename onto a same-object hard link, and so on) justify the G12T-2 design. | `cfg(test)` only. Authorizes nothing. |
| G12T-2 | `f10fd4e` | **Handle-bound legacy `SyncStateStore::create`**: pins the directory, creates the staging file exclusively and holds it open (`held_staging.rs`, new), writes and judges it through that handle, publishes with the handle-bound no-replace rename, removes a staging file only through its own handle after proving ownership and never after `Renamed`. Legacy `write_temp`/`create_temp` are `cfg(test)`. No v1 wire-format change, no v3/v4 writer, no dependency change. | **Production-reachable** (initial binding). Accepted on `C:` by G12T-3, within the scope in section 12.3. |
| 1U-DOCSYNC-2 | `6c8ee18` | Documentation refresh and the two ChatGPT migration files. | docs |
| G12T-3 | no commit (run at HEAD `6c8ee18`) | `C:` local NTFS acceptance of G12T-2. Phase 1 accepted; Phase 2 is the documentation closure (section 12). | evidence only; changes no code and adds no reachability |

## 6. Dormant and test-only components

- **Dormant but compiled** into normal builds (no caller; cannot be reached from a command or the UI): B3a assessment, B3b-1 exchange experiment, B3b-2a classifier, core codecs v2/v3/v4 and exchange transitions, authenticated v3 loader/diagnostic. Being compiled does not mean being enabled. Do not wire any of them to a command without an approved slice.
- **Test-only (`cfg(test)`, not in normal or release builds):** the legacy `SyncStateStore::replace` (and `check_replacement`, and the wrappers `record_remote_observation` / `observe_remote_target` in the session and `AppState`, plus the dependent file-adapter observation path, per D4), the old path-based `write_temp` / `create_temp` staging helpers (since G12T-2), the G12T-1 characterization tests inside `sync_state_store.rs`, `legacy_record_exchange.rs` (G12R-1), `legacy_layout_assessment.rs` (G12R-R1). They are measurements and characterizations, and authorize nothing.
- The unit test that reproduces the legacy foreign-overwrite race is **intentionally kept**; it documents the unrepaired algorithm.
- Production code must not call a dormant or test-only component without a new, explicitly approved slice. Test-only code must not be promoted by moving a `cfg` attribute.

## 7. Sync-state formats and trust boundaries

Authority: `crates/localvault-core/src/sync_state.rs`, `crypto/state_mac.rs`, `src-tauri/src/vault/sync_state_store.rs`. Format string `localvault-sync-state`, JSON wrapper, `MAX_SYNC_STATE_BYTES` 65,536. (SOURCE)

| Ver | Wire shape | Integrity | Role and reachability |
|---|---|---|---|
| 1 | `{format, version:1, body_sha256, body}` | SHA-256 checksum of the body: accidental corruption only, **not a MAC**. | The only version the production store reads and writes (device-local record `<key>.json`, plus `<key>.<32 hex>.tmp` staging names). Unauthenticated, forgeable and rollbackable by anyone who can rewrite local app data. |
| 2 | `{format, version:2, body_sha256, body}`; body adds `exchange` and `retained_previous` | Checksum only. | Dormant explicit codec (`encode_exchange_record`). `decode` and the store report it as an unsupported version; the production store neither loads nor writes it. |
| 3 | `{format, version:3, body, mac}` | HMAC-SHA256; key = HKDF-SHA256(Vault Key, info `LocalVault/sync-state-mac-key/v1`); MAC input covers domain, format, version, the **authenticated** vault id and the body, length-prefixed; verified before the body is parsed. | Dormant. Authenticity and integrity only. No production writer. |
| 4 | v3 wrapper; body adds required `succession {generation, publication_id, predecessor}`; predecessor is a genesis marker or a domain-separated SHA-256 of the **exact bytes** of the predecessor record | HMAC as v3 (version inside the MAC input). | Dormant, pure (`encode_genesis_record`, `encode_successor_record`, `SuccessionRecord::decode`, `verify_succession`). No caller. v3 stays frozen; no other decoder accepts v4. |

Authentication and authenticated predecessor succession do **not** establish: freshness, non-rollback, completed publication, user consent, physical durability, or recovery authority. A locally stored generation counter is not an independent anti-rollback anchor while all relevant local state can be replayed together. Two valid successors may name one predecessor; nothing says which was published. Anyone holding the Vault Key can forge a record, and the Vault Key is never rotated. **No production v3 or v4 writer is enabled, and none may be added without an approved decision (D9 and the gates below).**

Other trust boundaries: a local synchronized folder is not an authoritative provider; the vault `revision` is a write counter, not a freshness proof; the envelope SHA-256 proves byte identity only. Full list: `@docs/SECURITY_MODEL.md`.

## 8. Production reachability summary

Reachable: the ten commands above, the legacy v1 store (`load`, `create`, handle-bound `delete`, evidence), the compatibility gate, the read-only file adapter, B2 copy creation. **Not reachable and must stay so:** any record replacement, high-water persistence, v2/v3/v4 reading or writing, bound-target update, exchange, recovery mutation, migration, publication, push, pull, adoption, provider or network access for sync.

Still prohibited (no code, no flag, no "temporary" shortcut): overwriting a bound target; automatic recovery or cleanup of sync-state artifacts; automatic retry of an ambiguous outcome; treating a file name, hash or generation as authority; converting a legacy v1 record into trusted history.

## 9. Security guarantees (established)

All SOURCE unless marked. Detail and limits in `@docs/SECURITY_MODEL.md`.

- Vault cryptography stays in Rust; the master password is never stored; TOTP stays offline.
- Vault identity is authenticated by core (same Vault Key and vault id), never by path.
- Binding, reset and copy creation each need a Rust-owned, session-bound, one-time approval (120 s), re-validated against fresh evidence at confirmation; the frontend never supplies a path or mints an approval.
- B2 copy creation: local NTFS only, no replace, handle-bound publication, exact-byte and physical-identity verification, no sync-state change.
- Reset removes only handle-held, byte-verified files; a mark counts only if verified through the same handle (G12-reset, section 11).
- The legacy store refuses (never silently ignores) newer-state evidence; absence is `NotConfigured` only when confirmed.
- Ambiguous outcomes are reported as ambiguous and never retried automatically.
- Normal and release builds contain no sync-state record replacement (D4).
- Initial-binding record creation holds one staging file from creation to publication and removes a staging file only through its own handle with proven ownership, never after a `Renamed` status (G12T-2, SOURCE: module headers of `sync_state_store.rs` and `held_staging.rs`). This code property passed the scoped G12T-3 acceptance on one machine's local NTFS `C:` volume (section 12); it is not a durability or hostile-actor guarantee, and the limits in section 12.3 apply.

## 10. Guarantees that are NOT proven

- Anti-rollback, freshness, cloud/provider ancestry; v1 state is not tamper-proof or rollback-proof.
- Power-loss durability of any file or directory entry; crash-safe publication.
- Protection against administrators, backup-privileged processes, kernel components or filter drivers (sharing modes bind ordinary processes only).
- Filesystems other than local NTFS for creation (ReFS recognized for binding by documentation only; FAT/exFAT/SMB/virtual volumes refused, refusal not manually tested).
- Remaining TOCTOU windows around opens by path (SECURITY_MODEL).
- G12-temp is closed only in the scoped acceptance sense (section 12.3): no AppData-subtree acceptance, no property D, and no power-loss or crash-durability guarantee for creation, reset or copy creation (the directory entry is not flushed).
- G12-vault (section 12a): path-based mutations in `storage.rs` and `lifecycle.rs` are not addressed by any G12T slice.
- Everything in `@docs/SECURITY_MODEL.md` "What this does not give" lists stands.
- Android: the six device-only fault tests in `@docs/HANDOFF_1T_COMPLETE.md` section 6 remain unverified; the SAF intermittent wrong-document refusal is unresolved.

## 11. Gates and decisions

Authoritative registry with evidence classes: `@docs/SECURITY_MODEL.md`, "Production gates and open decisions". Summary at the baseline:

| Item | Status | Class |
|---|---|---|
| G12-reset | **CLOSED** within the documented supported local Windows NTFS threat model (handle-bound code `24fc685`, hard-link tests `61decb7`, C: acceptance run). | GIT + REPORTED (acceptance evidence archive checked, section 14) |
| G12-reset `C:` NTFS synthetic acceptance | 136 tests passed in six groups (28 + 39 + 6 + 22 + 15 + 26), 0 failed, 0 ignored. Run was at `24fc685`; the file-symlink subcases could not run (account cannot create file symlinks). | REPORTED, archive summary read |
| G12R-1 | **CLOSED** as a TEST-ONLY held-handle legacy record exchange experiment. | GIT + SOURCE |
| G12R-R1 | **CLOSED** as a TEST-ONLY read-only interrupted-layout classifier. | GIT + SOURCE |
| G12R-R2 | **NO-GO**: unauthenticated legacy v1 candidates must not be promoted to historical trusted records without independent trusted evidence. | REPORTED (analysis decision; no commit) |
| G2-P1 | **CLOSED**: dormant authenticated v4 succession codec. | GIT + SOURCE |
| G2 overall | **OPEN**. | SOURCE (module and SECURITY_MODEL text) |
| D4 | **CLOSED by compile-time exclusion**, not repair. | GIT + SOURCE |
| G12-replace | Closed for normal/release builds by exclusion; algorithm unrepaired. | SOURCE |
| G12T-1 | **CLOSED as TEST-ONLY** NTFS characterization of the legacy temp-file races (`9285f09`). Authorizes nothing. | GIT + SOURCE |
| G12T-2 | **IMPLEMENTED / COMMITTED** (`f10fd4e`): handle-bound legacy `create`. Implementation is not acceptance. | GIT + SOURCE |
| G12T-3 | **Phase 1 ACCEPTED**: `C:` acceptance under Revision 3.5a (RUN `20261208-205359-00bb4399`), accepted by the user after an independent evidence review. Phase 2 is the documentation closure. Four earlier real attempts stay NO-GO (section 12.4). | REVIEWED + SESSION + SOURCE |
| G12-temp | **CLOSED in the scoped acceptance sense** (section 12.3); effective only on the user's acceptance of the G12T-3 Phase 2 documentation change. | REVIEWED + SESSION + SOURCE |
| G12-vault | **OPEN, separate risk** (reported pathname-based races in `storage.rs` / `lifecycle.rs`; path-based calls confirmed present in source, exploitability not audited; section 12a). Not addressed by G12T-2 or G12T-3. A read-only audit is the next proposed task. | REPORTED + SOURCE (calls only) |
| G12 overall | **OPEN**: G12-vault is open. Closing G12-temp does not close it. | SOURCE |
| G-AUTH | Unresolved (cited in `exchange_recovery.rs`; v1 records are unauthenticated). | SOURCE |
| G1, G3-G11, G13 | **NOT CLOSED.** No definition exists in the repository docs or code (code comments using "G1/G2/G3" in `legacy_layout_assessment.rs` are local classifier priorities, not production gates). Historical working descriptions from the earlier architecture reviews (REPORTED / HISTORICAL, not a verified canonical registry): G1 physical sync-state publication strategy and no-clobber protocol; G2 authentication, trust and legacy/new-format interoperability; G3 retention of previous versions; G4 user-approved authenticated creation or re-establishment; G5 physical trusted-anchor policy; G6 actual state-volume and NTFS requirements; G7 fault injection, cross-process and interruption testing; G8 security documentation; G9 missing-primary recovery; G10 historical lineage and authenticated succession; G11 older-client compatibility; G12 foreign-file race and mutation safety (reset, replace, temporary files); G13 staging namespace and artifact reservation. Existing tests, experiments or dormant code do not close any of them; neither the successful `C:` reset acceptance nor G12T-3 closes G6 for production publication. Per-label table: `@docs/SECURITY_MODEL.md`. | REPORTED / HISTORICAL |

Decisions (REPORTED / HISTORICAL: the repository defines no D1-D9 list and records no decision dates or approvals; these meanings come from the architecture design reviews. D2 and D3 are kept together because their exact individual meanings could not be verified. Source comments use a different label family, `U2` and `U9`, for decisions inside slice B3c-3b-2a, plus `D4` as a slice name). None is approved by this documentation task.

| ID | Subject | State | Class |
|---|---|---|---|
| D1 | Separate v4 format | Approved; implemented dormant as G2-P1. | REPORTED + GIT |
| D2/D3 | Freshness and rollback policy | **OPEN**. | REPORTED |
| D4 | Legacy v1 replacement | Retired from normal/release builds. | GIT + SOURCE |
| D5 | Legacy migration | **OPEN**; no migration exists. | REPORTED |
| D6 | Retention policy | **OPEN**; `MAX_RETAINED_PREVIOUS = 8` is a technical bound only. | SOURCE |
| D7 | Older-client handling | **OPEN**; older binaries are not gated. | REPORTED + SOURCE |
| D8 | Recovery mutation | **OPEN**; no recovery authority exists. | REPORTED |
| D9 | Production publication | **OPEN**; nothing publishes authenticated state. | REPORTED |
| U2, U9 (source labels) | Unrecognized key-prefixed entries refuse; `.v3stage` name reserved, nothing creates it. | Implemented (refuse-only). | SOURCE |

## 12. G12T-3: acceptance of G12-temp (Phase 1 accepted; G12-temp closed in the scoped sense)

**Background (SOURCE).** Before G12T-2, `SyncStateStore::create` wrote a staging file by path, published it with `fs::hard_link(&temp, &record)` and removed the staging name by path (`fs::remove_file`). A process able to write the sync-state directory could put a foreign object under that name between verification and removal. G12T-1 (`9285f09`, test-only) measured the NTFS behaviour; G12T-2 (`f10fd4e`) replaced the algorithm (section 5). Verified in source at `f10fd4e`: `create` calls `publish_staged` (directory pin, held `StagingFile`, handle-bound no-replace rename); `write_temp` and `create_temp` are `cfg(test)`; the only remaining `fs::remove_file(&temp)` in the store sits inside the `cfg(test)` `replace`. The old risk description is therefore **historical** for `create`.

**Status.**
- **G12T-3 Phase 1 (the acceptance run): ACCEPTED.** The user accepted it after an independent ChatGPT review of the completed Revision 3.5a run, including the disclosed non-material, read-only procedural deviations (section 12.2).
- **G12-temp: CLOSED in the scoped acceptance sense** (section 12.3). The closure is recorded by the G12T-3 Phase 2 documentation change and takes effect only when the user accepts that change.
- **Still OPEN:** G12-vault, G12 overall, G2, D2/D3, D5, D6, D7, D8, D9.
- The closure means that handle-bound legacy `create` at the tested code tree passed the approved procedure on one machine. It is not a release, not a durability claim and not an approval of any sync feature.
- **No acceptance phase is to be rerun.** A new attempt, if ever needed (for example after a change to the tested code), needs a new approved plan and a fresh root.

### 12.1 The accepted run

| Item | Value |
|---|---|
| Approved plan | Revision 3.5a: `%USERPROFILE%\ClaudeCode\reserve\plans\pasted-content-id-e7f9-localvault-swift-puffin-revision-3.5a.md`, 290,944 bytes, SHA256 `E08F179D20A2D937F758A9BC286480AEE2593D1C838930D9622D24EDF0FC468C`. Local file outside the repository. Its own header still reads "UNAPPROVED / NOT FROZEN": approval was given outside the file, bound to this SHA256. Never edit it, the header included. |
| RUN_ID | `20261208-205359-00bb4399` |
| BASE | `%USERPROFILE%\LocalVault-G12-Temp-Acceptance-R5` |
| RUN | `%USERPROFILE%\LocalVault-G12-Temp-Acceptance-R5\run-20261208-205359-00bb4399` |
| Evidence ZIP (in BASE) | `g12-temp-acceptance-20261208-205359-00bb4399-evidence.zip`, 557,119 bytes, SHA256 `4DD2B4574E7EC39B5567C08DD42599DEFE25C92C3FD6216CC03FFEFE95DFE38A` |
| Evidence manifest | `EVIDENCE-MANIFEST.txt`, SHA256 `0932952178049868C3D37BCDF14320298BEA085256B5A08948C2EE2C380973A1` |
| Sidecar | `<zip name>.sha256`, SHA256 `59446F95ADF87B01EAD8FC6E746B5C8B63A75E5041F1B195E5766DBFFEA5DC39` |
| Tested source | repository HEAD `6c8ee18a97246da29dda7199cd536e903cbf463e`; code identical to G12T-2 `f10fd4e`. Tree ids: `src-tauri` `5c13d69cfb7754dba8aba3f63fc7661eaefd8689`, `crates` `1be889a077be695882658a506e16da8377c0273d`, `Cargo.lock` `65a5e4861261c23d7cabeab5a17beca0e01b112a` |
| Test executable | debug test build from an exact-commit copy under RUN, SHA256 `6D005FA2D6635F80BFF074BC40E844F872AE1DA6CC38A2220E8E3808D4043809` |
| Environment | Windows 10 Pro 19045.2965, local NTFS `C:`, not elevated, PowerShell 7.4.6, cargo 1.98.1, rustc 1.98.1 |
| Time | 2026-12-08, S0 start 20:53:58Z to S9 OK 22:00:35Z |

The Phase 2 documentation change recomputed (read-only) the SHA256 of the plan, the ZIP, the standalone manifest and the sidecar; all four match the values above.

### 12.2 What was established, by evidence class

**REVIEWED (independent artifact review, accepted by the user):**
- The ZIP is 557,119 bytes and holds exactly 122 manifest-listed files plus the manifest. Every entry passed size, SHA256, safe-path, uniqueness and CRC checks. The standalone manifest equals the archived one.
- All 17 archived harness scripts match the approved plan, `state.json` and the S1b launch records.
- S0: 156 PASS. S1b: exactly the 120 approved checks, all PASS, `finalizer-selftest PASS`.
- S2 (full workspace gate on `D:`): 1703 tests PASS, 1 ignored, 0 FAIL.
- S7: all 17 exact test sets matched the S5 listings; 489 PASS, 0 FAIL, 0 ignored (repetitions 355 / 67 / 67). All 51 recorded executable-hash lines in the 17 group logs match the S4 hash.
- All 85 mapped test references resolve uniquely and pass in the required repetitions; all 21 scenarios A-T and Z are PROVEN. All 15 T20 observations have exit code 86.
- The original `stage-status.log` has 53 lines ending `S9 OK`; the original `controller.log` has 76 lines, 25 successful stages, ending "completed all stages". The archived logs are exact prefixes of the final logs.
- Sentinels and `D:` snapshots match before and after; the monitor recorded no new entry on `D:`; only the recorded ignore marker and five permitted empty scratch base directories remain.

**SESSION (execution-session Windows observations, not independently repeated):**
- G1: process-termination observation passed.
- G3: the original Windows ReadOnly-attribute and BASE-inventory checks.
- G4: read-only recheck of protected artifacts and earlier roots, 90 PASS, 0 FAIL.
- The controller's exit code was not observed.
- Procedural deviations, disclosed and accepted as non-material: in A0, the session was not a new one, plan sections 6-7 were read only partly, `git` ran with `-C` and `--no-optional-locks`, and one extra root listing and a second plan hash were taken. In A0p, three survival probes were needed: the first expired (inconclusive); the second passed P2 but P1 had reported an unreadable interpreter command line, so A1 was not started; the third passed cleanly and is the one relied on. In A3, one read-only hash of the sidecar was taken outside the commands of plan section 7, and evidence files were read with the editor's read and search tools.

**Behaviour observed in the archived group logs:**
- T7: `Err(VerificationFailed)` with native status 0 and record link count 2 in all three repetitions. The unverified publication is **detected**; the native rename is **not prevented**. T7 was never `Ok`.
- T14: branch (a) (mark proven; definite `Io{Write}`).
- T20, in each of three repetitions: exit 86 at `StagingWrite`, `TempSync` and `Publish` (next load `Unreadable(UnresolvedArtifacts)`), at `AfterRename` (`Loaded`) and at `AfterMark` (`NotConfigured`).
- N4: a file, a directory and a junction at the destination are each refused with `NameCollision` (`0xC0000035`). N5: `Renamed`, native 0, link count 1; `Renamed` alone is never evidence.

**SOURCE / GIT:** `create` is handle-bound at the tested tree (module headers of `sync_state_store.rs` and `held_staging.rs`); the non-Markdown diff `f10fd4e..6c8ee18` is empty; T20's child exits itself with `std::process::exit(86)`.

**Proof wording for T20 (approved clarification):** the literal child banner need not appear in the parent group log; proof uses the real parent assertion and the five OBSERVED point/exit lines per repetition.

### 12.3 Scope of the closure and residual limitations

**Scope.** An isolated, ordinary-process, one-machine Windows NTFS acceptance of handle-bound legacy version-1 sync-state `create`, together with the neighbouring reset, handle-operation, removal, identity and initial-binding test groups (Windows 10 19045; the `C:` groups on local NTFS, the full gate on `D:` NTFS). Nothing wider.

**Product and threat-model limits:**
- No AppData-subtree acceptance: the run's roots were under `%USERPROFILE%`, not under AppData, so the application's real sync-state location was not exercised.
- Property D (the record name was absent earlier) is not established.
- No power-loss or crash-durability guarantee; the directory entry is not flushed. T20 proves process-exit observations only, not crash durability; a forced external kill, an OS crash and a power failure were not exercised.
- Same-user path-open TOCTOU windows are narrowed only. Identity checks are point-in-time and are not proof against a hostile same-user process substituting RUN, BASE or an ancestor between checks.
- Administrators, privileged processes, kernel components and filter drivers are not covered.
- T7 detects an unverified publication; it does not prevent every native rename.
- Version-1 records stay unauthenticated.
- Other machines and Windows builds, ReFS, SMB and FAT were not exercised.
- **Symlink subcases did not run** (the account cannot create symlinks). Four first-repetition tests print that they skipped them and still report `ok`: `sync_state_store::tests::a_file_symlink_record_is_not_followed_when_the_platform_allows_creating_one`, `sync_state_store::held_reset_tests::real_a_junction_or_directory_or_symlink_at_a_name_before_the_hold_is_refused` (file-symlink case), `file_identity::directory_identity::a_symlink_directory_is_refused_where_one_can_be_created`, and `session::tests::initial_binding::a_primary_replaced_by_a_file_symlink_is_not_followed`. "489 PASS, 0 ignored" therefore does not mean those assertions ran. This was read from the archived group logs by the Phase 2 documentation change; it is not in the plan's residual list, the run's `RESULT-SUMMARY.txt` or the review points above.

**Test, harness and evidence limits:**
- N8: the stderr of the `cmd` observations is garbled by an encoding mismatch, and `del /F` returns exit code 0 while printing an error, so that exit code is ambiguous.
- The OS error 32 of the Revision 3.3 run remains **unexplained**. The later `S7-R1-G9` runs (Revisions 3.4 and 3.5a) passed 95 of 95; that does not explain or resolve it.
- Monitor root-junction gap: `monitor.ps1` does not check `src` or `src\.qa-local` themselves for a reparse point before walking (found by reading, not exercised). Its 100-ms sampling can miss short-lived entries; the tests' own physical assertions are the primary evidence.
- S8 scratch rule: a file symlink was not exercised; the checks are check-then-use; the five directory names are an allowlist; the summary's scratch sentence does not mention the harness-created ignore marker.
- The ZIP tamper self-test rejects the damaged copy through a decompression error ("unsupported compression method"), not through an isolated hash mismatch.
- `RESULT-SUMMARY.txt` and the ZIP are written before S9's final checks, so a ZIP alone is never a verdict. The manifest does not list itself. The `stage-status.log` inside the ZIP lacks the final `S9 OK` line.
- Other harness-only residuals of plan section 9 stand: the post-terminal window after an external controller death is narrowed, not eliminated; the 5 MiB per-file evidence cap; `Start-G12Child` does not quote arguments with spaces; `Invoke-G12Native` may wait for stream end-of-file; all harness bytes are agent-authored; the S1b self-test checks the code added in Revisions 3.3, 3.5 and 3.5a only by its AST and binding rules or not at all.
- Unrelated new `%TEMP%` entries were recorded during the run (none matched the harness rule), including `orgrkn_row.py`, whose origin was not investigated. `%TEMP%\claude` is environment-owned.
- The evidence archive is created once, SHA256-verified and ReadOnly. It is **not immutable and not tamper-proof**, and there is no trusted timestamp or external anchor. The sidecar and the standalone manifest are not ReadOnly.

**Not approved by this closure:** production synchronization; a production v3 or v4 writer; an update of a bound `.lvault`; migration; automatic recovery; retention release; any release build; any removal of an acceptance root, RUN or archive (a bounded removal would need its own approved plan, and ZIPs, sidecars and BASE markers are always kept).

**The closure is bound to the tested code tree.** A later non-Markdown change to the code concerned means this evidence no longer describes HEAD; re-verify before relying on it.

### 12.4 History: attempts, plan revisions and rehearsals

Classifications are unchanged; no failed attempt becomes a success because a later one passed.

| Attempt | Plan | Root under `%USERPROFILE%` | RUN | Result |
|---|---|---|---|---|
| 1 | Revision 2 | `LocalVault-G12-Temp-Acceptance` | `run-20261114-124636-49401f70` | **NO-GO at F1** before any `C:` test; procedurally noncompliant FAILED evidence |
| 2 | Revision 3.2 | `LocalVault-G12-Temp-Acceptance-R2` | `run-20261204-092143-6d20d306` | **NO-GO** (F2, `S7-R1-G1`: an unexpected rebuild line) |
| 3 | Revision 3.3 | `LocalVault-G12-Temp-Acceptance-R3` | `run-20261205-225432-4fbc067b` | **NO-GO** (F2, `S7-R1-G9`: 94 passed, 1 failed with OS error 32; cause unknown) |
| 4 | Revision 3.4 | `LocalVault-G12-Temp-Acceptance-R4` | `run-20261206-201025-e50a134b` | **NO-GO** (F2, `S8`: a deterministic harness false positive on a file the committed test helpers create). Its group and scenario results belong to a FAILED run and are not acceptance evidence |
| 5 | Revision 3.5a | `LocalVault-G12-Temp-Acceptance-R5` | `run-20261208-205359-00bb4399` | **GO**, accepted |

Revision 3.1 could not run as written (among other things, its single-command bootstrap exceeded the tool input limit); later revisions replaced it with the split bootstrap. Revision 3.5 was reviewed, **not approved** and never executed.

Failed-attempt archives (ZIP / manifest / sidecar SHA256; pinned in plan section 2):

| Attempt | ZIP | Manifest | Sidecar |
|---|---|---|---|
| 1 | `6F624D992C925C8AA82846DB82D262CCF3BB43096C94FA5AF393D2A92017A115` | `3526F849DF450D3AB5E92FCD4654AAC7B6834C4C9EF3321AA2A4C4CD1187C308` | `B45D05E9EC78D4074F22470B9E9F336D71E0BA5A26502C98A7B22F8858387C07` |
| 2 | `D422F200E402572B40C02072749205D4CA32FA859720D31D931786E7B833E8B8` | `2C31AD6DDCF04A96CC54F90BF832D586AA83E02D8A649A5EEB4E553339F8AA66` | `8705FF4E815BB68550555E68898289ED62CDF6048F31DF15C6466815855D9FC8` |
| 3 | `53776BFF47F86ABD1A4D8A2CA8FE279B0A499FD73D39315E428AADDF185CC4DF` | `858A4EDFDB3AAA3958D05A418D78ECE23028E0392C04EA07A3D47C9CA586E8BA` | `781C177D39AAAEEC22E0BE368DB5259109262F605B6FEBC752942CE2D80EEEE4` |
| 4 | `60F32223E091533CA810F678D823656D8D28352C59BC56161C57E95058A5CEB9` | `A76F7FC4273BD36A47FC8B3DA626C551BB12DE5C6D8CD2D77AE3EB22FD907AD6` | `4221AC2190158FDC63024B8C27F84EE100E772F24DA06FBD059AEADE516B1A82` |

**First attempt, detail (REPORTED).** The `D:` gate passed, the source copy passed (253/253 blobs) and the `C:` debug test executable built. The binary scan then reported three occurrences of `D:\LocalVault` and stopped with F1: one test-only synthetic literal in `legacy_record_exchange.rs`, compiled into the test binary in three forms. It was a harness false positive, not a finding about `create`. **No `C:` test group ran and the monitor never started.** Procedural deviations: a false F3 caused by localized `fsutil` output was resumed; a PowerShell variable collision clobbered `-Run`; a bootstrap script was written under `%TEMP%`; a clock gap of about eight hours (a real sleep; one idle period unexplained). The attempt proves nothing about G12T-2.

**Harness rehearsals (none is an acceptance):**

| Rehearsal | BASE under `%USERPROFILE%` | RUN | Result |
|---|---|---|---|
| R1 | `LocalVault-G12-Harness-Rehearsal` | `run-20261114-214217-6603b298` | 71 PASS, 8 FAIL; stopped (synthetic controller-fixture defects) |
| R2 | `LocalVault-G12-Harness-Rehearsal-R2` | `run-20261114-221924-5fe9aba9` | 89 PASS, 0 FAIL (REPORTED); no real S2-S9 stage ran |
| R3 | `LocalVault-G12-Harness-Rehearsal-R3` | not recorded here | **NO-GO**: 116 PASS, 4 FAIL |
| R4 | `LocalVault-G12-Harness-Rehearsal-R4` | `run-20261202-141258-ed1a560d` | GO: 120 PASS, 0 FAIL; the accepted basis for the later plans |

### 12.5 Next proposed task

A **read-only source audit** of `src-tauri/src/vault/storage.rs` and `src-tauri/src/vault/lifecycle.rs` (G12-vault, section 12a). It has **not started**. Keep the order audit first, design second, implementation third, each step approved separately.

## 12a. G12-vault: separate security risk (reported finding, not fixed)

Earlier audits (REPORTED; the audit reports are not in the repository) identified potential pathname-based races in `src-tauri/src/vault/storage.rs` and `src-tauri/src/vault/lifecycle.rs`. Neither G12T-2 nor the G12T-3 acceptance changes or covers either file. 1U-DOCSYNC-2 confirmed only that path-based calls exist (SOURCE, grep level): `storage.rs` links a staged file to the destination by path and removes the staging name by path (the no-clobber vault-creation helper, plus failed-write cleanup); `lifecycle.rs` removes the vault file, its internal backup and the lock file by path. Whether these are exploitable under the supported threat model has **not** been audited, so it is a reported finding pending source confirmation. It is tracked as **G12-vault**, a separate scoped item; G12 overall stays open while it is open.

**Next proposed step: a read-only source audit only** (state the threat model, then confirm or refute each reported race against the code). No code change belongs to that step; a design and any implementation follow only after separate approval.

## 13. Tests and validation

Canonical full workspace gate (the authoritative text is in `CLAUDE.md`): `cargo fmt --all -- --check`; `cargo test -p localvault-core --lib`; `cargo test -p localvault-core --doc`; `cargo test -p localvault --lib`; `cargo test -p localvault --test compat_baseline`; `cargo test -p localvault --test data_storage_integration`; `cargo clippy --workspace --all-targets --all-features -- -D warnings`; `cargo check`; `cargo check --release`; `npm run build`; `git diff --check`; `git status --porcelain=v1 -uall`. `cargo check --release` is allowed; `cargo build --release` and `tauri build` are not (section 14). Documentation-only work needs no build/test gate: only `git diff --check` and a changed-file scope check.

Latest complete validation: stage S2 of the accepted G12T-3 run, at HEAD `6c8ee18` (code identical to `f10fd4e`), on `D:`. **REVIEWED** (archived gate logs: 1703 tests PASS, 1 ignored, 0 FAIL). It was **not re-executed by any documentation task**. The counts equal those the G12T-2 implementing session had reported (after D4 `4dd1ba6` the desktop library figure was 1147 passed, 1 ignored):

| Suite | Result |
|---|---|
| `localvault-core` library | 460 passed |
| `localvault-core` doc-tests | 17 passed |
| Desktop library (`localvault_lib`) | 1214 passed, 1 ignored |
| `compat_baseline` | 11 passed |
| `data_storage_integration` | 1 passed |
| `cargo fmt --check`, `cargo clippy -D warnings`, `cargo check`, `cargo check --release`, `npm run build`, `git diff --check` | PASS |

The single ignored test is `real_process_exit_child` in `legacy_record_exchange.rs`: a controlled child-process entry point that does nothing unless a parent test spawns it with a stage selector in its environment. It is not a skipped failure. (SOURCE: `#[ignore = "REAL PROCESS EXIT child: ..."]`.) G12T-2's own T20 child (`real_process_exit_child` in `sync_state_store.rs`) is a normal, non-ignored test that returns at once unless its parent sets the selector environment; the parent `t20_a_real_process_exit_at_each_point_leaves_a_classifiable_state` makes it call `std::process::exit(86)` at five points. That is a controlled self-exit on a running system, not a forced external kill, an OS crash or a power loss (`@docs/SECURITY_MODEL.md`, G7 row).

Re-run the gates against the real HEAD before claiming anything about a later commit. Android gates are in `@docs/HANDOFF_1T_COMPLETE.md`.

## 14. Protected files and environment safety

| Artifact | Location | SHA-256 |
|---|---|---|
| Windows v1.0.0 executable (Desktop copy) | `%USERPROFILE%\Desktop\LocalVault.exe` | `A5707B9901607BD61D7881734478D5D5A2FB3D9CE965D41B7D9863ABF256C481` |
| Windows v1.0.0 executable (build output copy) | `src-tauri\target\release\LocalVault.exe` | `A5707B9901607BD61D7881734478D5D5A2FB3D9CE965D41B7D9863ABF256C481` |
| Android QA master (synthetic, 300 entries) | `.qa-local\LocalVault-Android-Smoke-300.lvault` | `96D26061A44AD53ABA883BEE113F7F4AE847D28CD4FBB50289AACC848FB388FE` |
| C: acceptance evidence archive | `%LOCALAPPDATA%\LocalVault-G12-Reset-Acceptance\g12-reset-acceptance-20261107-164813-fa4ab0cb-evidence.zip` | `B9935B2646F412574D8E2A8EE5B692FD710BAD04F323166E424989C9454A7F67` |
| G12T-3 accepted evidence ZIP | `%USERPROFILE%\LocalVault-G12-Temp-Acceptance-R5\g12-temp-acceptance-20261208-205359-00bb4399-evidence.zip` | `4DD2B4574E7EC39B5567C08DD42599DEFE25C92C3FD6216CC03FFEFE95DFE38A` |
| G12T-3 accepted evidence sidecar | the same path plus `.sha256` | `59446F95ADF87B01EAD8FC6E746B5C8B63A75E5041F1B195E5766DBFFEA5DC39` |

Also preserved: **read-only, never modify, clean up, delete or reuse.** All fourteen `LocalVault-G12-*` entries under `%USERPROFILE%`:

| Entry | What it is |
|---|---|
| `LocalVault-G12-Temp-Acceptance-R5` | the **accepted** run: BASE, its marker, RUN `run-20261208-205359-00bb4399`, ZIP and sidecar |
| `LocalVault-G12-Temp-Acceptance-R2`, `-R3`, `-R4` | terminal NO-GO acceptance roots (Revisions 3.2, 3.3, 3.4) with their ZIPs and sidecars |
| `LocalVault-G12-Temp-Acceptance` | the first FAILED attempt (F1), including the F1 build artifacts |
| `LocalVault-G12-Harness-Rehearsal`, `-R2`, `-R3`, `-R4` | rehearsal roots (R2 also holds harness source scripts) |
| `LocalVault-G12-Harness-Source-R3`, `-R4`, `-R5`, `-R6`, `-R7` | harness source roots |

Also preserved, on the same terms: the qualification folders `%USERPROFILE%\g12-r35a-qualification` (it contains synthetic junctions; never delete it recursively) and `.qa-local\g12-r35-qualification`; every plan file under `%USERPROFILE%\ClaudeCode\reserve\plans`, the approved Revision 3.5a included; the `%LOCALAPPDATA%\LocalVault-G12-Reset-Acceptance` folder; and the B1/B2/B3 synthetic fixtures and snapshot folders under `.qa-local` (`b1f-review-snapshot`, `android-smoke-generator`, `SAF-Diagnostics-20261014-003657`, `g12t2-wip-snapshot-1`). Identities of the earlier roots are pinned in plan section 2. Raw evidence, vaults and acceptance logs are never copied into the repository.

The first four hashes in the table above were recomputed (read-only) during 1U-DOCSYNC and 1U-DOCSYNC-2 and matched; the two G12T-3 hashes were recomputed by the Phase 2 documentation change. **The two executables were not rebuilt** and are the preserved `v1.0.0` build: they do **not** contain D4, G12T-2, the v4 codec or any other later source change. Statements in this file that something is "excluded from normal and release builds" (D4, `cfg(test)` modules) describe the current source and build configuration only; the current development build and the preserved release executable are different artifacts. Rules:

- Never overwrite either executable. Do **not** run `cargo build --release` or `tauri build` unless a separate, explicitly approved release task requires it. `npm run tauri dev` (debug) is the way to run current source.
- Never modify, delete or regenerate the QA master, the evidence archive, or the preserved B1/B2/B3 synthetic fixtures under `.qa-local`. The Android external-change test file there is intentionally altered; never reuse it as a healthy vault.
- Never touch real user vault data during synthetic acceptance. Never terminate the user's running debug application without approval.
- Synthetic test scratch belongs under `.qa-local` (git-ignored), never `%TEMP%`. The one exception is a `C:`-volume acceptance under its own approved plan, with a fresh BASE under `%USERPROFILE%` or `%LOCALAPPDATA%` as that plan names; it is still never `%TEMP%`. No such acceptance is currently planned or approved.
- `D:\LocalVault_Release` (named in older documents) **does not exist**. Do not create it. The `v1.0.0` identity is the tag and the executable hashes above.
- No Android build or ADB unless the task is an Android task.
- Prefer `%USERPROFILE%`, `%LOCALAPPDATA%` and repository-relative paths in committed text. Never put passwords, keys, recovery secrets, real `.lvault` contents or tokens in docs.

## 15. Safe Git and development workflow

1. Start every implementation task with `git branch --show-current`, `git rev-parse HEAD`, `git status --porcelain=v1 -uall`; confirm they match expectations.
2. Keep staging empty until implementation and tests are accepted. No commit, push, tag or release unless explicitly requested.
3. High-risk work: audit first, design second, implement third. One concern per task and per commit. Small reviewable steps.
4. No new dependency without a written justification (the last one was `hkdf` in `691d3f9`, for the dormant MAC key derivation).
5. Never weaken cryptography, add crypto to React/TypeScript, add a network dependency to vault/TOTP/sync-state paths, change the vault format or schema silently, or expose secret-bearing errors to the frontend. Fail closed.
6. Docs-only tasks: skip the build/test gate, run `git diff --check`, and show the exact changed-file scope. Detect untracked files with `git status --porcelain=v1 -uall` (`git diff --stat` does not show them).
7. PowerShell patching: inspect markers, transform in memory, validate, write UTF-8 without BOM, keep the trailing newline. Cargo may be missing from a stale PATH; use `$env:USERPROFILE\.cargo\bin\cargo.exe`.

## 16. Restrictions on Claude Code and automated source changes

- A documentation task changes Markdown only. A source task changes only the files its scope names; no opportunistic refactors, no formatting sweeps over large files.
- Do not touch `cfg` attributes on test-only or dormant modules, the v1 wire format, `Cargo.toml`/`Cargo.lock`, or protected artifacts as a side effect.
- Do not promote a dormant or test-only component to production, and do not describe one as available. Do not mark a gate closed without evidence in Git, source or a preserved acceptance archive.
- Do not invent test results, milestones or decisions. Report uncertainty instead.
- Do not copy local planning scratch (for example under `.claude` or the session scratchpad) into the repository.

## 17. How to verify the current HEAD

```
git branch --show-current          # expect redesign/light-ui-v1.1
git rev-parse HEAD                 # compare with the audited code commit f10fd4e...; later commits are normal
git log --oneline f10fd4e..HEAD    # what changed since the audited code commit (empty or docs-only means the audit still applies)
git diff --name-status f10fd4e HEAD   # EVERY path changed since the audited code commit (not a selected directory)
git ls-remote --heads origin refs/heads/redesign/light-ui-v1.1   # compare the remote head with the local HEAD
git status --porcelain=v1 -uall    # expect clean
```

Inspect every path in the name-status list: docs-only (`*.md`) changes leave the code audit valid; any source, `Cargo.toml`/`Cargo.lock`, `package.json`, build-config, Gradle or Android change needs a targeted re-verification of the affected statements in sections 4-9 and 12. Do not infer that HEAD is unchanged from the absence of a diff in one directory. (Between `4dd1ba6` and `f10fd4e` source did change: `9285f09` and `f10fd4e`; see section 5.) The G12T-3 acceptance is bound to the code tree ids in section 12.1: after a non-Markdown change to the code concerned, it no longer describes HEAD.

## 18. Continuing in a future ChatGPT or Claude conversation

Give the new assistant the eight primary sources listed in `@docs/CHATGPT_PROJECT_SOURCES.md`: `@docs/CHATGPT_NEW_CHAT_PROMPT.md`, this file, `@docs/PROJECT_STATUS.md`, `@docs/SECURITY_MODEL.md`, `@docs/ROADMAP.md`, `@docs/ARCHITECTURE.md`, `CLAUDE.md` and `@docs/HANDOFF_1T_COMPLETE.md` (the Android closeout); for Claude Code the repository itself carries them. The source and Git history are authoritative. When a milestone closes, update this file's tables (sections 5, 11, 12), `PROJECT_STATUS.md` and the registry in `SECURITY_MODEL.md` in the same change, so no chat history is needed.

**The copyable starter is `@docs/CHATGPT_NEW_CHAT_PROMPT.md` (Russian).** It is deliberately the single copy: this file no longer embeds a second one, so the two cannot drift apart. If the starter and this file disagree, this file, Git and the source win, and the starter must be corrected in the same change.

## 19. Documents to read next

`@docs/PROJECT_STATUS.md` (checkpoints and the 1U slice list), `@docs/SECURITY_MODEL.md` (registry, formats, limits), `@docs/ARCHITECTURE.md` ("Sync-state formats and dormant exchange components"), `@docs/ROADMAP.md` (1U sequencing), then the module headers of `sync_state_store.rs`, `held_staging.rs`, `held_removal.rs` and `sync_state.rs` before touching sync-state creation or removal. For Android work also read `@docs/HANDOFF_1T_COMPLETE.md`.

## 20. Known outstanding documentation discrepancies (as of the G12T-3 Phase 2 change)

- The acceptance plans, the evidence archives, the rehearsal and source roots live outside the repository (local only); the repository records only identifiers and hashes. Section 12.2 separates what was independently reviewed from what only the execution session observed.
- The approved plan's header still says "UNAPPROVED / NOT FROZEN", and its sections 3 and 9 were written before the accepted run (for example "no acceptance has completed S8 and S9 on real data"). The plan is a frozen input and is not edited; section 12 records the outcome. The run's `RESULT-SUMMARY.txt` likewise says G12-temp is open until review and approved documentation closure, which was true when it was written.
- `README.md` and `SECURITY.md` describe the protected `v1.0.0` Windows release ("Current release: 1.0.0", Windows-only, 164 Rust tests; supported version 1.0.x). They are intentionally unchanged and are **not** a description of the development branch.

- G1-G13 (except G2 and G12, which appear in code) and D1-D9 are not defined anywhere in the repository; they are recorded as REPORTED / HISTORICAL labels from the architecture reviews, not a canonical registry. The individual meanings of D2 and D3 are unverified. Whether `G-AUTH` in source corresponds to G2 is unknown.
- Test counts in section 13 come from the accepted run's S2 logs, not from any documentation task; the older per-checkpoint counts in `PROJECT_STATUS.md` (664 desktop tests at `e4c06f5`, 228 at `8f0d5a3`) are historical and stale.
- `docs/HANDOFF_1T_COMPLETE.md` and `docs/HANDOFF_1R_COMPLETE.md` still name `D:\LocalVault_Release\LocalVault.exe`; they are historical records and were intentionally not rewritten. Do not follow that path.
- The G12-reset `C:` acceptance run predates D4 and `61decb7`; it evidences the reset path at `24fc685`, not the HEAD. (The G12T-3 run re-executed the reset-related test groups at `6c8ee18`, within the scope of section 12.3; it did not re-decide G12-reset.)
- `target_exchange.rs`, `session/target_update.rs`, `session/exchange_recovery.rs` and the authenticated-state modules are compiled into normal builds as dormant code (not `cfg(test)`). This is by design; it is noted so nobody reads "dormant" as "excluded".

## 21. Document map and status of every Markdown file

Timeline, so the map is not read as a statement about a commit that does not exist:
- **Tracked at the start of 1U-DOCSYNC-2** (`git ls-files '*.md'` at `f10fd4e`; no untracked Markdown then): `CLAUDE.md`, `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/HANDOFF_1R_COMPLETE.md`, `docs/HANDOFF_1S_COMPLETE.md`, `docs/HANDOFF_1T_COMPLETE.md`, `docs/HANDOFF_1T_PROGRESS.md`, `docs/HANDOFF_1U_PROGRESS.md`, `docs/PROJECT_STATUS.md`, `docs/ROADMAP.md`, `docs/SECURITY_MODEL.md` (twelve).
- **Created by 1U-DOCSYNC-2:** `docs/CHATGPT_NEW_CHAT_PROMPT.md`, `docs/CHATGPT_PROJECT_SOURCES.md`.
- **Committed:** 1U-DOCSYNC-2 is commit `6c8ee18`; `git ls-files '*.md'` there lists all fourteen files below (GIT).
- **The G12T-3 Phase 2 change** edits existing files only and creates none. No commit hash is recorded for it; verify with `git log`.

Classification (unchanged by the timeline):

| File | Class | Note |
|---|---|---|
| `CLAUDE.md` | ACTIVE CANONICAL | Stable rules for Claude Code; no history. |
| `docs/HANDOFF_1U_PROGRESS.md` | ACTIVE CANONICAL | This file: the current handoff. The only canonical handoff. |
| `docs/PROJECT_STATUS.md` | ACTIVE CANONICAL | Checkpoints, features, test status. |
| `docs/ROADMAP.md` | ACTIVE CANONICAL | Stage sequencing and the proposed priority order. |
| `docs/ARCHITECTURE.md` | ACTIVE CANONICAL | Boundaries, formats, adapters. |
| `docs/SECURITY_MODEL.md` | ACTIVE CANONICAL | Guarantees, limits, gate and decision registry. |
| `docs/CHATGPT_NEW_CHAT_PROMPT.md` | ACTIVE (migration aid) | Russian starter for a new ChatGPT chat. Not a second handoff. |
| `docs/CHATGPT_PROJECT_SOURCES.md` | ACTIVE (migration aid) | Which files go into the ChatGPT Project Sources; refresh procedure. |
| `SECURITY.md` | ACTIVE (public policy) | Vulnerability-reporting policy; supports 1.0.x only. Unchanged. |
| `docs/HANDOFF_1T_COMPLETE.md` | HISTORICAL milestone; authoritative Android closeout; primary ChatGPT Source | Android 1T closeout. Not rewritten. Names the nonexistent `D:\LocalVault_Release`; do not follow that path, section 14 takes precedence. |
| `docs/HANDOFF_1T_PROGRESS.md` | HISTORICAL (superseded) | B4-era narrative plus §31-§35 updates. |
| `docs/HANDOFF_1S_COMPLETE.md` | HISTORICAL | 1S core-extraction closure. |
| `docs/HANDOFF_1R_COMPLETE.md` | HISTORICAL | 1R TOTP milestone. Names the nonexistent `D:\LocalVault_Release`. |
| `README.md` | HISTORICAL (v1.0.0 release README) | Describes the protected release, not the development branch. Deliberately not rewritten. |

No file was found to be a DUPLICATE or of UNKNOWN status. Historical handoffs are not rewritten merely because they contain old HEADs.

## 22. Priorities, dependencies and deadlines (summary; detail in `@docs/ROADMAP.md`)

**PROPOSED priority order; not an approved schedule.** P0 the user reviews the G12T-3 Phase 2 documentation change, commits it manually and refreshes the ChatGPT Project Sources. P1 read-only source audit of `storage.rs` and `lifecycle.rs` (G12-vault). P2 if the audit confirms a finding, design the fix. P3 implement and accept it as the design requires. P4 review G12 overall once G12-vault is resolved. P5 continue G2 (trust and freshness, legacy migration, older-client compatibility, publication design). P6 broader product work (Android, future sync, 1V-1X). Each step's GO / NO-GO criteria and blockers are in `@docs/ROADMAP.md`.

**Deadlines:** No approved calendar deadlines were found. Progress is governed by security acceptance gates.

**Blocked by decision (not approved by any document):** D2/D3 freshness and rollback policy, D5 legacy migration, D6 retention, D7 older-client handling, D8 recovery mutation, D9 production publication. Until they are decided, no production v3/v4 writer, no migration, no automatic recovery, no bound `.lvault` update and no retention release may be built.

## 23. Working conventions (Claude Code and ChatGPT)

**Roles.** The user decides and performs every Git commit, push, tag and deployment manually. ChatGPT coordinates architecture, reviews plans and evidence, and writes the Claude prompts; Claude Code audits, designs and implements inside the repository.

**Claude Code settings used so far** (the user chooses them per task; they are not stored in the repository, and `.claude/settings.local.json` is local and git-ignored):

| Task type | Model | Mode | Effort | Chat |
|---|---|---|---|---|
| Security architecture, audits, design | Opus 5.5 | Plan | High | New or current, as instructed |
| Scoped implementation, documentation | Sonnet 5.5 | Edit automatically | High | New or current, as instructed |

- Interrupted uncommitted work: audit the dirty tree read-only first. Never reset, clean, stash or overwrite without explicit user approval.
- Do not start implementation from a plan-acceptance UI without a review of the full plan. Avoid repeating an audit after a completed, narrow review.

**ChatGPT behaviour expected by the user.**
- Communicate with the user in Russian.
- Review complete plans before authorizing production or security implementation; treat reported evidence accurately (REPORTED is not VERIFIED); never claim an unrun test passed.
- Give exact model, mode, effort and new-versus-current-chat instructions with every Claude task; provide the Claude prompt as copyable English text.
- Give PowerShell commands as one complete guarded block.
- Start every session by verifying HEAD dynamically (section 17); do not trust a stored hash.

**Allowed validation commands** (code work): the gate list in section 13. `cargo check --release` is allowed; `cargo build --release`, `tauri build`, an Android build and ADB are not, without a separate explicit approval. Documentation-only work runs `git diff --check` and reports the changed-file scope.

## 24. ChatGPT Project Sources refresh procedure

`@docs/CHATGPT_PROJECT_SOURCES.md` is a manifest, not a platform update: it lists the eight primary files (starter, this handoff, status, security model, roadmap, architecture, `CLAUDE.md`, and the Android closeout `@docs/HANDOFF_1T_COMPLETE.md`) to upload or replace in the ChatGPT LocalVault Project. The user performs the upload separately; no document marks the Sources as updated. Refresh after every commit that changes an active canonical file, and always before starting a new ChatGPT conversation. Never upload secrets, real vaults, `.lvault` files, evidence archives or the local acceptance plan.
