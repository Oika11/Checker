# Формат базы сигнатур (schema 1)

Файл `production.json` (UTF-8, ≤ 10 МБ) и необязательная detached-подпись `production.json.sig` (base64, ECDSA P-256 / SHA-256 над байтами JSON).

```json
{
  "SchemaVersion": 1,
  "DatabaseVersion": "2026.11.28-120000",
  "CreatedAt": "2026-11-28T12:00:00+00:00",
  "ValidUntil": "2027-02-28T00:00:00+00:00",
  "IsTestDatabase": false,
  "Signatures": [
    {
      "SignatureId": "SIG-0001",
      "DisplayName": "…",
      "Sha256": "64 hex",
      "FileSize": 123456,
      "Category": "Mod menu",
      "Game": "GTA V",
      "SupportedVersions": ["1.0.3407.0"],
      "SourceUrl": "https://… (внутренний тикет / материалы расследования)",
      "EvidenceReference": "CASE-2026-0042",
      "VerificationMethod": "Получен из материалов кейса, классифицирован двумя администраторами",
      "VerifiedBy": "admin-name",
      "VerifiedAt": "2026-11-28T12:00:00+00:00",
      "LastReviewedAt": "2026-11-28T12:00:00+00:00",
      "Status": "Verified",
      "ServerPolicyReference": "Правила, п. 4.1",
      "FalsePositiveNotes": "",
      "Revision": 1,
      "RevocationReason": null
    }
  ],
  "Allowlist": [ { "RuleId": "", "DisplayName": "", "Sha256": "", "Provenance": "", "VerifiedBy": "", "VerifiedAt": null, "Status": "Verified" } ],
  "History": [ { "At": "", "Actor": "", "Action": "Add|Edit|Revoke|Dedupe|Create", "TargetId": "", "Details": "" } ]
}
```

Статусы: `Draft`, `PendingReview`, `Verified`, `Rejected`, `Revoked`. Участвуют в обнаружении только `Verified` с заполненными
`SignatureId`, `Sha256`, `SourceUrl`, `EvidenceReference`, `VerificationMethod`, `VerifiedBy`, `VerifiedAt`.

Правила загрузки:
* `IsTestDatabase: true` всегда отклоняется.
* База с любой Verified-записью без действительной подписи доверенным ключом отклоняется.
* Неподписанная база без Verified-записей принимается (честная пустая база).
* Подписанная база не может быть вытеснена неподписанной, даже более новой.
* Обновления кладутся в `%LocalAppData%\CheatChecker\signatures\production.json` (+ `.sig`). Исполняемый код в обновлениях не поддерживается.

Не поддерживается в schema 1: YARA, комбинированные правила, структурные PE-признаки.
