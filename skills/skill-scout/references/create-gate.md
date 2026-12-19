# Should a new skill exist? (and the quality rules if so)

A skill is loaded every time it is used, and similar skills piling up cause misfires. Create one only when the same kind of work clearly gets better every time.

## 1. Try the cheaper options first

Take the first option, from the top, that is enough:

0. Nothing: Claude already does this well
1. One line of instruction (project instructions, CLAUDE.md or user preferences; e.g. "always show prices including tax")
2. Use an existing skill, or adjust it slightly
3. Put a template or reference file in the project
4. A new skill (SKILL.md only)
5. A new skill with scripts, only when the same processing must run reliably every time

## 2. Conditions for a new skill (propose one only if all hold)

| Condition | How to tell |
|---|---|
| It recurs | The same kind of work will come up three or more times (the user says so, or it is obvious from the work) |
| The procedure is fixed | The same steps, rules or format every time |
| Claude doesn't know it or gets it wrong | The user's own rules, brand or company conventions, a tool's quirks, past corrections |
| Nothing existing covers it | No installed or official skill can stand in |
| It makes a difference | The difference test below shows a concrete improvement |

If any condition fails, don't create the skill; offer the matching cheaper option in one line.

## 3. Quality rules when creating

- One skill, one job, with no overlap with other skills.
- Aim for about 150 lines of SKILL.md body and never exceed 300. Move long material to references/ and say in SKILL.md when to read it.
- Leave out what Claude already knows. Cut generic advice ("be thorough", "write high-quality output", "follow best practices"). Write only what is specific to this user and this work: rules, numbers, formats, common mistakes.
- Number the steps and give each one a clear "done when".
- Turn repeated calculations, conversions and checks into scripts (standard library first, no network access, tested). Keep judgement calls out of scripts.
- In the description, state what the skill does, when to use it and when not to, in the words the user actually uses.
- One or two examples at most. No README, CHANGELOG or unused files.

## 4. Pre-release checks (every time)

1. Run `python3 -I <this skill's folder>/scripts/skill_audit.py <new skill>`: no HIGH under SECURITY, a reason for every MEDIUM, and no FAIL under QUALITY (a WARN is fine with a reason).
2. Difference test: for two typical requests, write down concretely what Claude does without the skill and what the skill changes. If the changes are generic, don't create it. Also think of one request that should not trigger the skill, and check that the description won't misfire on it.
3. Tell the user in one line what gets better, and save only after they agree.

For a skill that is used often or tied to important results, consider a full evaluation with skill-creator.
