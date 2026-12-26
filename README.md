# Exec Policy Engine

> **ESTADO: DESCONTINUADO / ARCHIVADO (2026-12-26)** — proyecto cancelado: no se encontraron socios/inversores; se conserva como referencia histórica, sin mantenimiento.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.85%2B-blue)](https://www.rust-lang.org)
[![forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbidden-red.svg)](https://doc.rust-lang.org/reference/attributes.html)

**Starlark-DSL policy engine for command execution control.**

Evaluates shell commands against a configurable set of prefix-match rules with
sandbox levels. Built for agent sandboxing where you need fine-grained control
over which commands can run and with what level of isolation.

## Features

- **Starlark-inspired DSL** — simple `action(pattern=..., reason=...)` syntax
- **Four rule actions** — `allow`, `deny`, `sandbox(level1|level2)`, `prompt`
- **Three policy modes** — permissive (allow all), standard (prompt unknown), strict (deny unknown)
- **Longest-prefix matching** — most specific rule wins
- **Sandbox config** — Landlock/seccomp flags, read/write path lists, resource limits
- **TOML governance** — load policy from `governance.toml` with full config
- **Constraint system** — max command length, max args, forbidden substrings
- **`#![forbid(unsafe_code)]`** throughout

## Quickstart

```bash
cargo add exec-policy-engine
```

```rust
use exec_policy_engine::{ExecPolicyEngine, default_standard};

let engine = ExecPolicyEngine::new(default_standard());

let decision = engine.evaluate("cargo check").await;
assert!(decision.is_allowed());

let decision = engine.evaluate("rm -rf /").await;
assert!(decision.is_denied());
```

### DSL policy

```text
# Allow safe commands
allow(pattern="cargo check")
allow(pattern="cargo test")

# Deny dangerous commands
deny(pattern="rm -rf", reason="irreversible deletion")

# Require confirmation
prompt(pattern="git push", reason="push needs approval")

# Run with sandbox
sandbox(pattern="npm install")
sandbox(pattern="pip install", level="level2")
```

## Modules

| Module | Description |
|--------|-------------|
| `engine` | Core `ExecPolicyEngine` with async prefix-rule evaluation |
| `decision` | `ExecDecision`, `PrefixRule`, `Constraint` types |
| `parser` | Starlark-inspired DSL parser + serializer |
| `governance` | TOML configuration loading |
| `types` | `PolicyMode`, `SandboxLevel`, `RuleAction`, `Command` |

## License

MIT
