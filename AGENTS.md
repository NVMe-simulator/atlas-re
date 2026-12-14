# Atlas RE 0.7

Если просят обновить оформление отчёта, используй инструкцию по `refresh` в `SKILL.md` и команду `./run.py refresh DIR --out NEW_DIR`. Все данные для этого пути берутся из проверенной папки с `simulator.json`.

Полный сценарий atlas-re находится в SKILL.md. Три корневых Markdown-файла служат источником проектных конфигов для scripts/sync.py. Проверяемый формат подсистем и доказательств задают atlas_re/model.py и atlas_re/validator.py.

Код, тесты и инструкции относятся к `NVMe-simulator/atlas-re`. Готовые отчёты отправляй целиком в отдельный репозиторий `NVMe-simulator/atlas-results`. Для передачи на хосте используй `./run.py validate devices/<имя> --to-results` из корня atlas-re. Порядок работы описан в [CONTRIBUTING.md](CONTRIBUTING.md#как-отправить-отчёт-в-atlas-results). Без прямого поручения пользователя не выполняй push. Образы, ключи и рабочие каталоги остаются локально.
