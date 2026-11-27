# Архитектура

```
App (WPF, MVVM, DI)
 ├─ Scanners ── ScanOrchestrator → IScanner[]: Discovery, GameFiles, Custom, Integrity, ProcessModules, Logs
 │              GameIntegrityService (+ Baseline Manager), EvidenceFactory, VirusTotalClient
 ├─ Windows ─── FileHashService (stream SHA-256), AuthenticodeVerifier (WinVerifyTrust),
 │              PeInspector (System.Reflection.PortableExecutable + разбор импорта/экспорта),
 │              GameDiscoveryService (реестр/манифесты лаунчеров), GameProcessInspector (Process.Modules)
 ├─ Signatures ─ SignatureProvider (подписанная база, ECDSA P-256), SignatureEngine (exact match),
 │              ManifestProvider (подписанные эталоны), SignatureAdminService, SignatureValidator
 ├─ Evidence ── (namespace CheatChecker.Correlation) DetectionClassifier, EvidenceCorrelator,
 │              EvidenceCollector, ScanCoverageTracker, AdminAssistant
 ├─ Reporting ─ HTML/JSON/TXT, ShortReport (Discord Markdown), PathAnonymizer, CaseComparer
 ├─ Storage ─── SqliteCaseRepository
 └─ Core ────── модели, перечисления, интерфейсы
```

## Интерфейсы (Core)

`IScanner`, `IGameDiscoveryService`, `IFileHashService`, `IAuthenticodeVerifier`, `IGameIntegrityService`, `IManifestProvider`,
`ISignatureProvider`, `ISignatureVerifier`, `IEvidenceCollector`, `IEvidenceCorrelator`, `IDetectionClassifier`,
`IReportExporter`, `IScanCoverageTracker`, `ICaseRepository`.

## Поток проверки

1. `ScanOrchestrator` загружает базу (`SignatureProvider`) → `SignatureEngine.Use()` оставляет только полные Verified-записи.
2. Сканеры выполняются последовательно, каждый в собственном try/catch; результат — `ModuleCoverage`.
3. `EvidenceFactory` превращает факты о файле в `Evidence` через `DetectionClassifier`.
4. `EvidenceCorrelator` группирует доказательства по SHA-256 (или пути) и дедуплицирует повторные наблюдения.
5. `AdminAssistant` добавляет детерминированные пояснения и рекомендации.
6. Сессия сохраняется в SQLite и экспортируется по запросу.

## Почему отдельные namespace

Проект `CheatChecker.Evidence` использует namespace `CheatChecker.Correlation`, чтобы не конфликтовать с типом `Core.Evidence`.
