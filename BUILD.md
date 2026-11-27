# Сборка

Требования: Windows x64, .NET 10 SDK.

```powershell
./scripts/build.ps1            # restore, build, test, publish, SHA-256
./scripts/build.ps1 -SkipTests
```

Результат: `artifacts/publish/CheatChecker.exe` и `checksums.txt`.
Параметры публикации: `Release`, `win-x64`, `--self-contained true`, `PublishSingleFile=true`, `IncludeNativeLibrariesForSelfExtract=true`, `PublishTrimmed=false`.

Без локального SDK собирайте через GitHub Actions: workflow **CI** публикует артефакт `CheatChecker-win-x64`.
