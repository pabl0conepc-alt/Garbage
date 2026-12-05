---
project: "Garbage"
created: "2026-11-30T04:18:32+00:00"
status: running
---

## Defaults
token_budget: 80000
autonomy: full_auto
max_retries: 2
max_parallel: 10
fallback_mode: auto

## Agent Instructions
agent_model: sonnet (ignored: OpenCode forbids model override)
agent_type: general-purpose -> OpenCode agent 'general'
use_worktrees: false (worktree isolation unavailable for this run)

## Branch
branch_name: feat/backlog-orchestration
branch_base: orchestration/tudo

## Repositories
primary_repo: Garbage


## Conventions
conventions_collected: true
