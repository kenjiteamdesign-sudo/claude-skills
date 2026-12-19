# claude-skills（日本語）

Claude（claude.ai・デスクトップアプリ・Claude Code）や、SKILL.md を読むほかの AI エージェント向けのスキル集です。

## skill-scout

作業の始めや、改善・変更を頼んだときに自動で動きます。

1. **導入済みスキルから合うものを自動で選ぶ。** 1行だけ出して、すぐ本題に入ります。
2. **必要なときだけ外部を探す。** 探す順番は Claude 公式の一覧 → Anthropic → サービス提供元の公式 → コミュニティ（skills.sh、SkillsMP など）です。
3. **外部のスキルは入れる前に必ず検査する。** 空のフォルダに取得して中身は実行せず、外部送信・ダウンロード実行・フックなどの自動実行・権限の迂回・隠し指示（見えない文字を含む）・難読化・肥大化を調べます。公開されている検査結果も確認し、最後に全ファイルを読みます。OK なしには何も入れません。
4. **新しいスキルは作る価値があるときだけ提案する。** 5つの条件（繰り返す・手順が決まっている・Claude が知らない・既存で足りない・差が出る）と、スキルを短く保つ品質ルールがあります。

スキル本体は英語ですが、日本語の依頼でも発動し、返答はユーザーの言語で行います。

### 入れ方

| 使う場所 | 方法 |
|---|---|
| Claude Code | `claude plugin marketplace add kenjiteamdesign-sudo/claude-skills` → `claude plugin install skill-scout@kenjiteamdesign-skills` |
| ほかのエージェント（skills CLI） | `npx skills add kenjiteamdesign-sudo/claude-skills` |
| Claude アプリ・claude.ai | `skills/skill-scout` フォルダを zip にして、Customize → Skills から追加 |

### チェック用スクリプトだけを使う

```bash
python3 -I skills/skill-scout/scripts/skill_audit.py <スキルのフォルダ / .zip / .skill / ファイル1つ>
```

終了コードは 2 = 危険の可能性大、1 = 要確認、0 = 静的には指摘なし。指摘がなくても安全の証明にはならないので、SKILL.md とスクリプトは必ず読んでください。
