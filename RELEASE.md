# Выпуск

1. Обновите `Version` в `Directory.Build.props`, `CHANGELOG.md`, `RELEASE_NOTES.md`.
2. `git tag v1.0.0 && git push origin v1.0.0`.
3. Workflow **Release** повторно выполнит все тесты (при падении релиз не создаётся), опубликует EXE, `checksums.txt`, SBOM (если доступен) и attestation, затем создаст **pre-release**.
4. Снимите отметку pre-release вручную только после интеграционной проверки на реальной GTA V / RAGE MP и наполнения подписанной базы.

Authenticode-подпись EXE: при наличии сертификата добавьте шаг `signtool sign /fd SHA256 /tr <timestamp> /td SHA256` с сертификатом из секретов GitHub. Сейчас EXE не подписан.
