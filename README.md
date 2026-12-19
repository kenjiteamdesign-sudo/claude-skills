# claude-skills

Agent Skills for Claude (claude.ai, the desktop app, Claude Code) and other agents that read `SKILL.md`.

## skill-scout

**Stop naming skills by hand. Stop installing risky or bloated ones.**

skill-scout runs at the start of a task, and again when you ask for changes. It:

1. **Picks the right installed skills automatically.** One short line, then it gets on with the work.
2. **Searches outside only when needed**, in order of trust: Claude's official directory → Anthropic → the vendor's own repository → community indexes (skills.sh, SkillsMP, …).
3. **Vets every outside skill before anything is installed.** It fetches into an empty folder, runs nothing, scans for data exfiltration, download-and-run, hooks and other auto-execution, permission bypasses, hidden instructions (including invisible Unicode), obfuscation and bloat, checks published scan results, and then reads every file. Nothing is installed without your OK.
4. **Proposes a new skill only when it is worth it.** Five conditions (it recurs, the procedure is fixed, Claude doesn't already know it, nothing existing covers it, it makes a measurable difference), plus quality rules that keep skills short.

### Install

| Where | How |
|---|---|
| Claude Code | `claude plugin marketplace add kenjiteamdesign-sudo/claude-skills`, then `claude plugin install skill-scout@kenjiteamdesign-skills` |
| Any agent (skills CLI) | `npx skills add kenjiteamdesign-sudo/claude-skills` |
| Claude app / claude.ai | Zip the `skills/skill-scout` folder and add it under Customize → Skills |

### The audit script on its own

`skills/skill-scout/scripts/skill_audit.py` is a dependency-free static scanner (Python 3 standard library only). It never executes, imports or follows anything it scans.

```bash
python3 -I skills/skill-scout/scripts/skill_audit.py <skill folder | .zip | .skill | single file>
```

Exit code: 2 = HIGH, 1 = MEDIUM, 0 = no static findings. A clean result is not proof of safety: read SKILL.md and every script before you trust a skill.

It catches all 19 attack patterns in its test fixtures. Across more than 30 real skills from Anthropic and others, the only HIGH results came from comments that describe attacks.

## 日本語

[README.ja.md](README.ja.md)
