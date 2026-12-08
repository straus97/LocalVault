# ChatGPT Project Sources: refresh manifest

This file is a **manifest**, not an update. It lists which repository files should be uploaded to, or replaced in, the Sources of the ChatGPT "LocalVault" Project so that a new conversation can work without any chat history. Nothing here records that the Sources have been refreshed: the user does that manually and separately, on the ChatGPT side. English file; the starter that goes into the chat is the Russian `@docs/CHATGPT_NEW_CHAT_PROMPT.md`.

Authority: Git and the source code. These files are documentation; where one disagrees with `git log` or the code, the code wins and the discrepancy is reported (`@docs/HANDOFF_1U_PROGRESS.md` section 0).

## 1. Primary sources (upload or replace all eight)

Sizes are approximate and measured at the G12T-3 Phase 2 documentation change. They are a hint, not a platform limit, which is not known here.

| # | File | About | Purpose | Update policy |
|---|---|---|---|---|
| 1 | `docs/CHATGPT_NEW_CHAT_PROMPT.md` | 16 KB | The Russian starter. Pasted as the first message of a new chat; also kept as a source so the assistant can re-read it. | Whenever the next task, a gate status or the verified code commit changes. Must agree with the handoff. |
| 2 | `docs/HANDOFF_1U_PROGRESS.md` | 60 KB | The single current handoff: baseline, reachability, formats, gate and decision summary, the accepted G12T-3 result with its limits and history, the next task, protected artifacts, working conventions, document map. | Every milestone closure and every change of the next task. Mandatory refresh. |
| 3 | `docs/PROJECT_STATUS.md` | 51 KB | Checkpoint and feature history (1N to 1U), Android 1T closeout detail, vault schema, test status. | Whenever HEAD, a checkpoint or the active stage changes. |
| 4 | `docs/SECURITY_MODEL.md` | 59 KB | Security guarantees and limits, the gate and decision registry with evidence classes, sync-state format semantics. | Whenever a gate or decision changes state, or a guarantee changes. |
| 5 | `docs/ROADMAP.md` | 24 KB | Stage sequencing 1S to 1X and the proposed priority order P0 to P6 with GO / NO-GO criteria; states that no calendar deadlines exist. | When priorities or stage status change. |
| 6 | `docs/ARCHITECTURE.md` | 38 KB | Module boundaries, core/adapter separation, format table, production vs dormant vs test-only modules. | When module boundaries or reachability change. |
| 7 | `CLAUDE.md` | 8 KB | Stable rules for Claude Code: protected artifacts, security rules, Git workflow, the canonical gate commands. | Rarely; only when a standing rule changes. |
| 8 | `docs/HANDOFF_1T_COMPLETE.md` | 8 KB | The Android 1T engineering closeout: accepted features with commits, validation evidence, the six device-only fault tests that remain unverified, startup checklist. Included as a primary source so the complete Android history survives the migration. | Not rewritten (it is a historical record). Re-upload only if it is ever changed. |

`docs/HANDOFF_1T_COMPLETE.md` is **historical as a milestone** but is still the authoritative Android engineering closeout. Caveat: it names the old, **nonexistent** release directory `D:\LocalVault_Release\LocalVault.exe` and a Desktop path; do not follow either. The current artifact paths and hashes are in `@docs/HANDOFF_1U_PROGRESS.md` section 14, which takes precedence. `@docs/PROJECT_STATUS.md` carries the broader 1T narrative.

## 2. Do NOT upload

- `docs/HANDOFF_1T_PROGRESS.md`, `docs/HANDOFF_1S_COMPLETE.md`, `docs/HANDOFF_1R_COMPLETE.md`: historical, never primary. The 1T-era progress handoff is a B4-era narrative that says 1T is in progress; it is superseded by `HANDOFF_1T_COMPLETE.md` and would mislead a new assistant. 1R and 1S also name or follow older conventions (1R names the nonexistent `D:\LocalVault_Release`).
- `README.md` and `SECURITY.md`: public documents for the protected `v1.0.0` release (Windows-only, "Current release: 1.0.0"); not a description of the development branch.
- Anything from `.qa-local`, any `.lvault` or `.lvbackup` file, real vaults, passwords, keys, tokens, the G12-reset or G12T evidence archives, rehearsal logs, and the local acceptance plans, Revision 3.5a included (they live outside the repository; supply one to the assistant in a chat only when a task needs it, after checking it contains no secrets).

## 3. Refresh procedure (manual, by the user)

1. Confirm the docs commit exists locally and review it (`git status --porcelain=v1 -uall` clean, `git log --oneline -3`).
2. In the ChatGPT Project, delete or replace the old copies of the files in section 1 (replace, do not accumulate versions; two versions of one file in Sources is a source of contradictions).
3. Make sure the old `HANDOFF_1T_PROGRESS.md`, `HANDOFF_1S_COMPLETE.md` and `HANDOFF_1R_COMPLETE.md` are not present in the Sources.
4. Open a new conversation and paste the block from `@docs/CHATGPT_NEW_CHAT_PROMPT.md`.
5. When the assistant asks, run the `git` commands it lists and paste the output; it must confirm HEAD dynamically.
6. Refresh again after every commit that changes a file in section 1, and whenever a gate changes state. A stale source is worse than a missing one.

## 4. Coverage check (questions a new assistant must answer from the primary sources)

| # | Question | Where it is answered |
|---|---|---|
| 1 | What is LocalVault? | `CLAUDE.md` "What LocalVault is"; handoff section 1; starter section 1 |
| 2 | What already works? | handoff section 4; `PROJECT_STATUS.md` |
| 3 | What was completed on Android? | `HANDOFF_1T_COMPLETE.md` sections 4 to 6; `PROJECT_STATUS.md` "1T" |
| 4 | What is the current Git state? | handoff sections 0, 2, 17; starter section 3 (verified dynamically through a full-tree `git diff --name-status` and a remote check, not stored) |
| 5 | What is the protected v1.0.0 build? | `PROJECT_STATUS.md` "Existing v1.0.0 release"; handoff section 14; `CLAUDE.md` |
| 6 | What does the G12-temp closure cover, and not cover? | handoff sections 12 and 12.3; `SECURITY_MODEL.md` |
| 7 | What did the failed C: attempts prove? | handoff section 12.4 |
| 8 | What did the rehearsals prove? | handoff section 12.4 (none is an acceptance) |
| 9 | What is the exact next task? | handoff sections 12.5 and 12a; starter section 5 |
| 10 | Which acceptance evidence is independently reviewed, and which only session-reported? | handoff section 12.2 |
| 11 | Which directories must remain untouched? | `CLAUDE.md`; handoff section 14 |
| 12 | Which gate prevents production v3/v4 sync-state publication? | handoff sections 7, 8, 11 (G2 and D9 open, no writer); `SECURITY_MODEL.md` |
| 13 | What is the G12-vault issue? | handoff section 12a; `SECURITY_MODEL.md` |
| 14 | Which priorities follow G12T-3? | `ROADMAP.md` priority table (G12-vault audit first); handoff section 22 |
| 15 | Which milestones are blocked? | `ROADMAP.md` P5 (blocked by D2/D3, D5 to D9); handoff section 22 |
| 16 | Which deadlines are real? | None approved: "No approved calendar deadlines were found. Progress is governed by security acceptance gates." (`ROADMAP.md`, handoff section 22) |
| 17 | Which Claude model and mode are used for planning and implementation? | handoff section 23; starter section 7 |
| 18 | Who performs Git operations? | The user, manually: handoff section 23; starter section 6; `CLAUDE.md` |
| 19 | Which test commands are allowed? | handoff sections 13 and 23; `CLAUDE.md` |
| 20 | Which sources must be supplied when starting a new ChatGPT chat? | this file, section 1 |

If a question cannot be answered from these files, repair the appropriate canonical document in the same change or mark the item UNRESOLVED there; do not patch it only in the starter.
