# claude-skills

Claude 用の自作スキル集です。

## skill-scout

作業を始めるときや、改善・変更を頼んだときに、使うスキルを自動で選びます。手元にない専門作業があれば外部のスキルを探し、安全チェックを通ったものだけを提案します。新しいスキルは、作る価値があると判定できたときだけ提案します。

| ファイル | 役割 |
|---|---|
| `skill-scout/SKILL.md` | 手順の本体 |
| `skill-scout/references/vetting.md` | 外部スキルの安全チェック手順 |
| `skill-scout/references/create-gate.md` | 新しく作るかの判定と品質ルール |
| `skill-scout/scripts/skill_audit.py` | 静的チェック（外部送信・自動実行・難読化・隠し指示・肥大化）。標準ライブラリのみで、調べる対象は実行しない |

チェック用スクリプトは単体でも使えます。

```bash
python3 -I skill-scout/scripts/skill_audit.py <スキルのフォルダ または .zip / .skill>
```

終了コードは 2 = 危険の可能性大、1 = 要確認、0 = 静的には指摘なし。指摘がなくても安全の証明にはならないので、SKILL.md とスクリプトは必ず読んでください。

## 入れ方

- Claude（アプリ・claude.ai）: `skill-scout` フォルダを zip にして、Customize → Skills からアップロード
- Claude Code: `skill-scout` フォルダを `~/.claude/skills/` に置く
