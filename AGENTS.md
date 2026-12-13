# Atlas RE 0.7

Полный сценарий atlas-re находится в SKILL.md. Три корневых Markdown-файла служат источником проектных конфигов для scripts/sync.py. Проверяемый формат подсистем и доказательств задают atlas_re/model.py и atlas_re/validator.py.

Код, тесты и инструкции относятся к `NVMe-simulator/atlas-re`. Все готовые досье отправляй целиком в отдельный репозиторий `NVMe-simulator/atlas-results`. Для передачи на хосте используй `./run.py validate devices/<имя> --to-results` из корня atlas-re. Порядок работы описан в [CONTRIBUTING.md](CONTRIBUTING.md#как-отправить-досье-в-atlas-results). Без прямого поручения пользователя не выполняй push. Образы, ключи и рабочие каталоги остаются локально.
