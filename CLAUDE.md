# CLAUDE.md

Stable rules for working on LocalVault. This file intentionally does not contain history, checkpoint detail, or roadmap content — those live in the linked docs below. Read the relevant file with an explicit `@` reference before starting a task; do not rely on conversation memory across sessions.

## Required reading by task type

- Starting or resuming development in a new session: begin with `@docs/HANDOFF_1U_PROGRESS.md` (the one current handoff: baseline, reachability, formats, gates and decisions, the accepted G12T-3 result and its limits, the next task, protected artifacts, working conventions), then `@docs/PROJECT_STATUS.md`. A new ChatGPT conversation starts from `@docs/CHATGPT_NEW_CHAT_PROMPT.md`; which files go into the ChatGPT Project Sources is listed in `@docs/CHATGPT_PROJECT_SOURCES.md`. For Android work also read `@docs/HANDOFF_1T_COMPLETE.md` (Android 1T closeout: accepted features, residual limits, startup checklist)
- Starting any task: `@docs/PROJECT_STATUS.md` (current branch/HEAD, what's done, what's next)
- Planning new work / sequencing stages: `@docs/ROADMAP.md`
- Touching module boundaries, crate structure, or mobile/sync prep: `@docs/ARCHITECTURE.md`
- Touching crypto, clipboard, lock behavior, TOTP, or anything secret-handling: `@docs/SECURITY_MODEL.md` (also holds the sync-state format notes and the gate/decision registry)
- Touching sync state, bindings, encrypted-copy creation, or anything under `src-tauri/src/vault/` that reads or mutates files: `@docs/HANDOFF_1U_PROGRESS.md`, `@docs/SECURITY_MODEL.md`, and the module header of the file you change
- Historical only (not a starting point): `@docs/HANDOFF_1R_COMPLETE.md` (1R TOTP milestone), `@docs/HANDOFF_1S_COMPLETE.md` (1S core extraction), `@docs/HANDOFF_1T_PROGRESS.md` (B4-era Android narrative; superseded by the 1T closeout handoff)

## What LocalVault is

A local-first encrypted password manager. Frontend: Tauri 2 + React + TypeScript. Backend/security core: Rust. Windows desktop is the primary client; an Android client exists as an engineering milestone (1T, debug-signed, not a production release). **Synchronization is not implemented** (stage 1U is in progress; see ROADMAP.md and the 1U handoff). The existing `v1.0.0` Windows release (tag `v1.0.0`, commit `04b6220`; protected executables listed below; the older documented path `D:\LocalVault_Release` does not exist and must not be created) must never be overwritten or rewritten by redesign work.

## Protected artifacts and test environment

- Never overwrite `%USERPROFILE%\Desktop\LocalVault.exe` or `src-tauri\target\release\LocalVault.exe` (both SHA256 `A5707B9901607BD61D7881734478D5D5A2FB3D9CE965D41B7D9863ABF256C481`). Do not run `cargo build --release` or `tauri build` unless a separate, explicitly approved release task requires it.
- Never modify the Android QA master `.qa-local\LocalVault-Android-Smoke-300.lvault`, the preserved B1/B2/B3 synthetic fixtures, or the preserved acceptance evidence under `%LOCALAPPDATA%\LocalVault-G12-Reset-Acceptance`. Likewise never modify, clean up, delete or reuse any `%USERPROFILE%\LocalVault-G12-*` entry: the accepted G12T-3 BASE `...-Temp-Acceptance-R5` (its RUN, evidence ZIP and sidecar included), the earlier acceptance roots `...-Temp-Acceptance`, `-R2`, `-R3`, `-R4`, the rehearsal roots `...-Harness-Rehearsal`, `-R2`, `-R3`, `-R4`, and the harness source roots `...-Harness-Source-R3` to `-R7`. The acceptance plans and qualification folders are preserved unchanged too. Hashes and the full list: `@docs/HANDOFF_1U_PROGRESS.md` section 14.
- Synthetic test scratch goes under `.qa-local` (git-ignored), never `%TEMP%` (the only exception is a `C:`-volume acceptance under its own approved plan with a fresh root, which is never under `%TEMP%` either; none is currently planned). Never touch real user vault data in synthetic tests; never terminate the user's running debug app without approval.
- Dormant and test-only sync components (v2/v3/v4 sync-state codecs, exchange experiments, legacy record exchange and layout classifier) must not be wired into production or described as available. No production v3/v4 writer without an approved decision.

## Non-negotiable security rules

- Never weaken cryptography for convenience; never invent custom cryptographic primitives.
- Vault cryptography stays in Rust. Never move encryption, key handling, or KDF logic into React/TypeScript.
- Never store the master password. Never store TOTP setup secrets in React state. Never persist generated TOTP codes.
- Never add a network dependency to vault or TOTP code paths. The only sanctioned network exception is the favicon fetcher, and it must stay narrowly scoped.
- Never silently change the vault format or schema compatibility. Migrations must be explicit and backward-compatible where documented.
- Never expose secret-bearing errors to the frontend.
- Fail closed on external vault-file changes or unexpected state.
- Full detail: `@docs/SECURITY_MODEL.md`.

## Platform / core separation rule

LocalVault must not duplicate vault cryptography per platform. The target architecture is a shared `localvault-core` Rust library holding vault format, encryption, KDF, data model, migrations, password health, and TOTP, with thin platform adapters (Tauri/desktop, Android) handling only OS-specific concerns (clipboard, filesystem/dialogs, biometrics, autofill, camera, secure storage). Do not add platform-specific code to shared logic, and do not add core logic to an adapter. Full detail: `@docs/ARCHITECTURE.md`.

## Dependencies

Do not add a dependency without explaining why it's necessary. Prefer existing, widely audited crates over new/obscure ones, especially for anything crypto-adjacent.

## Git / task workflow

- Every implementation task starts with: `git branch --show-current`, `git rev-parse HEAD`, `git status --porcelain=v1 -uall`. Confirm these match expectations before making changes.
- Keep the staging area empty until implementation and tests are accepted.
- Do not commit unless explicitly requested. Do not push, ever, unless explicitly requested. Do not create tags or releases unless explicitly requested.
- For high-risk or architectural work: audit first, design second, implementation third. Don't jump straight to a large refactor.
- Don't mix unrelated features in one task/commit.
- Prefer small, reviewable steps.

## Test / gate requirements

Before considering implementation work done, run the canonical full workspace gate as appropriate to the change:

```
cargo fmt --all -- --check
cargo test -p localvault-core --lib
cargo test -p localvault-core --doc
cargo test -p localvault --lib
cargo test -p localvault --test compat_baseline
cargo test -p localvault --test data_storage_integration
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check
cargo check --release
npm run build
git diff --check
git status --porcelain=v1 -uall
```

`cargo check --release` is allowed; `cargo build --release` and `tauri build` are **not** allowed without a separate, explicitly approved release task. Android work additionally follows the Android gates in `@docs/HANDOFF_1T_COMPLETE.md`.

Previous baseline (code of G12T-2 `f10fd4e`, run as stage S2 of the accepted G12T-3 acceptance at HEAD `6c8ee18`; **not** rerun by any documentation task, so never present it as a fresh result): core lib 460 passed; core doc 17 passed; desktop lib 1214 passed, 1 ignored; `compat_baseline` 11 passed; `data_storage_integration` 1 passed. Compare a new run against it, and report the real numbers.

For documentation-only work: no build/test gate is required. Run `git diff --check`, verify that only Markdown files changed, and show the exact changed-file scope (including untracked files, via `git status --porcelain=v1 -uall`).

## PowerShell / patching notes

Development happens from Windows PowerShell. When patching files programmatically: inspect exact markers first, transform in memory, validate before writing, write UTF-8 without BOM, preserve trailing newline. If a script fails before the write stage, no files changed — say so plainly. If it fails after writing, inspect current state and do a targeted recovery rather than blindly rerunning. Use `git status --porcelain=v1 -uall` to detect untracked files — `git diff --stat` will not show them. Cargo may be missing from a stale shell's PATH; use `$env:USERPROFILE\.cargo\bin\cargo.exe` explicitly if needed.
