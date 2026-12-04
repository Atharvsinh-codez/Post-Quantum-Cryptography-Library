# Add-Post-Quantum-Cryptography agent skill

An [Agent Skill](https://agentskills.io) that teaches AI coding agents to add post-quantum encryption and signatures to a project with pqckit, safely: real library calls only, private keys kept server-side or in native storage, context strings, pinned public keys, TLS left in place, and honest reporting of what is and is not protected.

```
add-post-quantum-cryptography/
├── SKILL.md                   # workflow and rules (loaded when the skill triggers)
├── references/
│   ├── integration.md         # install, full API, errors, key storage, pinning, sizes, testing
│   ├── algorithms.md          # choosing ML-KEM, X-Wing, ML-DSA, SLH-DSA
│   └── migration.md           # replacing RSA, ECDH, ECDSA/EdDSA, JWT; TLS
└── examples/
    ├── nextjs.md              # App Router, route handlers, Server Actions
    ├── express-react.md       # Express server, React/browser client, files, streams
    ├── python.md              # FastAPI, Django, Flask, webhooks, pytest
    ├── tauri.md               # Rust commands + webview
    └── mobile.md              # iOS (Swift), Android (Kotlin), React Native, Flutter
```

## Install

Every tool below reads the same folder; you only copy it to a different place. Start from a clone of this repository:

```sh
git clone --depth 1 https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library /tmp/pqckit
SKILL=/tmp/pqckit/skills/add-post-quantum-cryptography
```

Project installs (inside your app's repository) can be committed so your whole team gets the skill. Personal installs apply to every project on your machine. Restart the tool, or start a new session, after copying.

### Claude Code

```sh
# Personal
mkdir -p ~/.claude/skills && cp -R "$SKILL" ~/.claude/skills/
# Project
mkdir -p .claude/skills && cp -R "$SKILL" .claude/skills/
```

Claude uses the skill automatically when a request matches its description, or invoke it with `/add-post-quantum-cryptography`. Check that it is listed by asking "What skills are available?".

### OpenAI Codex (CLI, IDE extension, app)

```sh
# Personal
mkdir -p ~/.agents/skills && cp -R "$SKILL" ~/.agents/skills/
# Project (Codex searches .agents/skills from the current directory up to the repository root)
mkdir -p .agents/skills && cp -R "$SKILL" .agents/skills/
```

Codex picks the skill when the task matches, or select it explicitly with `/skills` or by typing `$` and choosing it.

### Cursor

```sh
# Personal
mkdir -p ~/.cursor/skills && cp -R "$SKILL" ~/.cursor/skills/
# Project
mkdir -p .cursor/skills && cp -R "$SKILL" .cursor/skills/
```

Cursor also discovers skills in `.agents/skills/`, `.claude/skills/`, and `.codex/skills/`, so one project install can serve several tools. The agent applies the skill when relevant, or type `/` in Agent chat and search for the skill name.

### GitHub Copilot (coding agent, Copilot CLI, VS Code agent mode)

```sh
# Project
mkdir -p .github/skills && cp -R "$SKILL" .github/skills/
# Personal
mkdir -p ~/.copilot/skills && cp -R "$SKILL" ~/.copilot/skills/
```

Copilot also reads `.claude/skills/` and `.agents/skills/` in the repository, and `~/.agents/skills/` for personal skills. In VS Code, use agent mode; installed skills are listed under **Chat: Open Customizations** > **Skills**.

### Other agents

Any tool that supports the Agent Skills format can load the folder from its skills directory (for example Factory Droid: `~/.factory/skills/` or `.factory/skills/`; Gemini CLI, OpenCode, and others document their own paths). Tools without skill support can read `SKILL.md` directly: paste it, or point the agent at [`context.txt`](../../context.txt) or [`llms.txt`](../../llms.txt).

## A note on the name

The skill's `name` is `Add-Post-Quantum-Cryptography`. The Agent Skills specification asks for lowercase names that match the folder name, so a strict validator (for example `skills-ref validate`) reports the capitals. Claude Code accepts capitals in `name`; other tools may be stricter. If a tool does not list the skill, change the `name:` line in `SKILL.md` to `add-post-quantum-cryptography`; nothing else depends on the capitals.

## Updating

Re-run the copy from a fresh clone. The skill tracks the pqckit version in this repository; if your project pins an older pqckit release, check the API in that release's `docs/api.md`.

## Using it

Ask your agent, for example:

- "Make the messages API in this Next.js app quantum-safe."
- "Replace our RSA-OAEP field encryption with post-quantum encryption and migrate existing rows."
- "Sign our webhooks with ML-DSA and verify them in the receiver."
- "Add end-to-end encryption between the Tauri webview and the Rust backend."

The skill tells the agent to explain what changed, where keys live, what you need to configure in production, and that pqckit is pre-release and not independently audited.
