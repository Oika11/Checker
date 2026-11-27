# CheatChecker — инструкции для ассистентов

* Стек: C# / .NET 10 / WPF / MVVM (CommunityToolkit.Mvvm), DI, System.Text.Json, SQLite, xUnit. Решение: `CheatChecker.slnx`.
* Никогда не добавлять выдуманные хеши, тестовые сигнатуры или фиктивные обнаружения в `signatures/production.json`.
* Классификация — только через `DetectionClassifier` (src/CheatChecker.Evidence). Не добавлять эвристики по имени/пути/подписи/энтропии.
* Red (`Detection`) в UI — только для подтверждённых совпадений сигнатур (проверяется тестом UiTests).
* Приватные ключи, API-ключи и отчёты игроков не коммитить. Подписанные JSON — без конвертации переводов строк (`.gitattributes`).
* После изменений: `dotnet build CheatChecker.slnx -c Release` и `dotnet test CheatChecker.slnx -c Release`. Локально SDK может отсутствовать — CI на windows-latest является источником истины.
* Обновлять `DEVELOPMENT_STATUS.md` и `TEST_REPORT.md` только фактическими данными.
