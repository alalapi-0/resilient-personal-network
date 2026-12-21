# Project Agent Instructions

## Scope and project model

These instructions apply to the whole repository.

This is an operations repository for a personal Xray/VLESS/REALITY network. It is not a Web application and has no local development server. The repository contains documentation, templates, and Bash/PowerShell automation; real runtime configuration is local or remote state and must not be committed.

Preserve all pre-existing working-tree changes. Treat modified and untracked files as user-owned unless the current task clearly created them. Never discard or rewrite unrelated work.

## Sensitive and protected material

The following paths contain or may contain real connection data and are protected:

- `.env`
- `configs/server/*.json`
- `configs/client/*.json`
- `configs/client/*.txt`
- `backups/`
- `logs/`
- `exports/`
- `nodes/`
- `tools/sing-box/sing-box`

Never stage or commit those files. Do not print, quote, summarize, or expose real VPS hosts, UUIDs, REALITY private/public keys, short IDs, complete `vless://` links, SSH credentials, tokens, or backup contents. Validation output must report field names and pass/fail state without values.

Keep generated sensitive files at mode `600` where supported. Temporary test directories must use mode `700` and be removed after validation.

## Configuration sources of truth

- The active server configuration is `/usr/local/etc/xray/config.json` on the VPS.
- The ignored local mirror is `configs/server/config.json`.
- Templates under `templates/` must contain placeholders only and must never become directly connectable.
- Client files are derived from the active server configuration. Do not manually invent a second UUID, REALITY key pair, short ID, SNI, flow, or port.
- Stable credentials are not rotated during routine monthly maintenance unless the user explicitly requests rotation or there is evidence of compromise.

Before changing remote state, create and verify a backup. Validate locally before upload, verify service state and listening port after a change, and retain a scoped rollback path.

## Remote and external operations

Remote reads and health checks are allowed only when they are part of the user's requested task. Remote writes, package upgrades, service restarts, firewall changes, deployment, restore, or credential rotation require explicit current-turn authorization.

Never automatically push, merge, deploy, publish, release, force-push, run migrations, or delete user data. A local commit does not authorize a push.

Do not start a macOS TUN connection or change system proxy/VPN state merely to validate files. Prefer the mixed inbound for a low-risk connectivity test. Never run sing-box TUN and Shadowrocket network takeover at the same time.

## sing-box and Xray compatibility

Record the actual binary and version used for validation. For macOS CLI selection, use this order:

1. An explicit executable `SING_BOX_BIN`.
2. `sing-box` found in `PATH`.
3. The ignored project fallback `tools/sing-box/sing-box`.

Generated sing-box configurations must use the schema selected for their named target. Modern outputs must use the typed DNS schema accepted by the exact local binary reported at test time. A separately named `singbox-ios-legacy-1.11.4.json` output may use the official 1.11-era address/outbound schema, but it must be described as schema-targeted and not binary-validated unless an actual 1.11.4 binary check is recorded. Do not rely on deprecated compatibility environment variables.

Xray public-key parsing must tolerate current official `xray x25519` labels, including `Public key`, `PublicKey`, and `Password (PublicKey)`, without printing the key.

## Required validation

Run checks in proportion to the changed scope. For the complete maintenance/configuration workflow, the minimum deterministic checks are:

```bash
git diff --check
bash -n scripts/*.sh scripts/lib/*.sh
bash scripts/validate_xray_config.sh <server-config>
jq empty <generated-sing-box-config>
"$SING_BOX_BIN" check -c <generated-sing-box-config>
bash scripts/validate_shadowrocket_link.sh <link-file> <server-config>
```

Use placeholder-only fixtures in a protected temporary directory when testing generators. Never overwrite real files in `configs/` during a fixture test.

When applicable, also verify:

- the candidate contains no exact values extracted from ignored real configurations;
- sensitive/generated files remain ignored and untracked;
- generated Shadowrocket/VLESS links are a single line and contain the required REALITY parameters;
- server and client UUID, port, flow, SNI, short ID, and derived public key are consistent without displaying them;
- remote Xray is active, listens on the configured port, and passes the repository health check;
- `shellcheck` and PowerShell parsing are run when those tools are available, with unavailable tools reported rather than treated as passes.

Do not weaken validation, add compatibility bypasses, or edit acceptance criteria to turn a failure into a pass.

## Documentation requirements

`README.md` is the primary entry point. Keep it consistent with scripts and the detailed files under `docs/`.

Documentation must distinguish:

- macOS/Linux Bash commands from Windows PowerShell commands;
- sing-box graphical clients from the macOS CLI;
- mixed mode from TUN mode;
- preparing or checking configuration from actually connecting;
- local commit from Git push and remote deployment.

For macOS CLI instructions, document binary discovery, read-only `check`, mixed startup and test, TUN startup with `sudo`, `Control + C` shutdown, and the Shadowrocket mutual-exclusion warning.

When claiming current versions, installation methods, or removed/deprecated fields, verify against official sing-box or Xray documentation instead of relying on memory.

## Execution and Git

- Follow system, developer, current-user, and applicable project instructions. Use the native Codex workflow and the current personal preferences; no fixed role sequence, governance contract, or repeated audit is required.
- Preserve the project's network, credentials, data, tests, and external-effect boundaries above. Never weaken tests, alter acceptance criteria, or hide a failure to claim completion.
- The main agent coordinates bounded writers, checks the actual changes and material evidence, and handles authorized Git or external effects. Writers must preserve unrelated changes; do not assign overlapping files to concurrent writers.
- Keep baseline failures and relevant check results distinct from the changed result. Reuse valid evidence and add checks only for a changed path, concrete failure, unresolved risk, or required acceptance.
- Never automatically merge, deploy, publish, release, migrate a database, or irrecoverably delete user data. Each external effect requires applicable current authority. Rollback is limited to this task's own changes after checking concurrent edits.
- Only stage or commit when the user explicitly asks. Before committing, audit the exact staged path list, run the required checks, and repeat the sensitive-value scan. Use a focused commit message. Do not push unless separately authorized.

## 家庭线路自动换机

机主已授权按[全局维护计划](docs/40_global_node_maintenance.md)在确认家庭线路故障后自动创建和部署替代实例。云端硬锁、一次创建与旧机删除核验只能由该计划的维护入口执行。当前项目和其他消费者统一使用已采用登记；执行 Agent 从[Goal Prompt](docs/41_global_node_goal_prompt.md)续接当前状态。
