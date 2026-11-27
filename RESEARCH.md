# Исследование и обоснование решений

Дата составления: 2026-11-28. Источники указаны по официальной документации. Ссылки в этой сессии не открывались повторно, поэтому дата проверки означает дату составления документа, а не повторную онлайн-проверку каждой ссылки. Отметки «требует проверки» нужно снять после интеграционного теста.

| Решение | Источник | Ограничения |
|---|---|---|
| Проверка Authenticode через `WinVerifyTrust` + `WINTRUST_ACTION_GENERIC_VERIFY_V2`, отзыв только из кэша (`WTD_CACHE_ONLY_URL_RETRIEVAL`) | https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust | Проверяется только встроенная подпись. Файлы, подписанные через каталог (многие системные файлы Windows), показываются как «Нет встроенной подписи». Без сети статус отзыва может быть неизвестен. |
| Подход как у Sigcheck (подпись + хеш + версия) | https://learn.microsoft.com/en-us/sysinternals/downloads/sigcheck | Sigcheck не встраивается и не вызывается: его функции реализованы через документированные API. |
| Список модулей процесса как у ListDLLs / Process Explorer | https://learn.microsoft.com/en-us/sysinternals/downloads/listdlls , https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer | Используется `System.Diagnostics.Process.Modules` (Toolhelp/PSAPI). Защищённые процессы и процессы с более высокими правами дают «Нет доступа». Модули, скрытые от этих API, не видны: память процессов не читается, по замыслу. |
| Разбор PE | https://learn.microsoft.com/en-us/windows/win32/debug/pe-format ; `System.Reflection.PortableExecutable` | Импорт и экспорт ограничены 2048 записями. Повреждённые структуры помечаются как Corrupted без падения. |
| SHA-256 потоково, проверка изменения файла во время чтения | .NET `IncrementalHash` | Файлы больше 512 МБ в сканере файлов не хешируются (пропуск фиксируется в покрытии). |
| Single-file self-contained | https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview | Нативные библиотеки (SQLite) распаковываются во временную папку при первом запуске (`IncludeNativeLibrariesForSelfExtract`). |
| VirusTotal API v3, только `GET /api/v3/files/{sha256}` | https://docs.virustotal.com/reference/overview , https://docs.virustotal.com/docs/false-positive | Публичный API имеет жёсткие лимиты; детекты не являются доказательством. Файлы не загружаются. |
| GitHub Actions, attestation | https://docs.github.com/en/actions , https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations | Actions закреплены по мажорной версии (`@v4`), а не по SHA: требуется доработка. |
| Подпись базы: ECDSA P-256 / SHA-256, detached `.sig` | .NET `System.Security.Cryptography.ECDsa` | Защищает от правки JSON на проверяемом ПК, но не от подмены самого EXE (см. THREAT_MODEL.md). |

## Обнаружение игры: использованные источники (требует проверки на реальной машине)

| Источник | Ключ / путь | Статус |
|---|---|---|
| Rockstar Games Launcher (GTA V Legacy) | `HKLM\SOFTWARE\WOW6432Node\Rockstar Games\Grand Theft Auto V` → `InstallFolder` | Распространённый ключ, на реальной установке не проверялся |
| Rockstar Games Launcher | `HKLM\SOFTWARE\WOW6432Node\Rockstar Games\Launcher` → `InstallFolder` | Не проверялся |
| Steam GTA V Legacy (AppID 271590) | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 271590` → `InstallLocation` | Стандартный ключ удаления Steam, не проверялся |
| Steam GTA V Enhanced (AppID 3240220) | аналогично | AppID нужно сверить со страницей Steam |
| Epic Games | `%ProgramData%\Epic\EpicGamesLauncher\Data\Manifests\*.item` (`DisplayName`, `InstallLocation`) | Не проверялся |
| RAGE Multiplayer | `HKCU\Software\RAGE-MP` → `rage_mp_path`, `ragemp_v.exe` | Не проверялся. https://rage.mp/ , https://wiki.rage.mp/ |
| Ручной выбор | Диалог выбора папки | Работает всегда |

Пути Majestic RP не используются: подтверждённой документации о них нет.

## Журналы

Публичной документации по формату журналов GTA V / RAGE MP, достаточной для доказательного использования, не найдено. Модуль журналов фиксирует только их наличие и не интерпретирует содержимое.

## Лицензии зависимостей

См. THIRD_PARTY_NOTICES.md (все зависимости под MIT).
