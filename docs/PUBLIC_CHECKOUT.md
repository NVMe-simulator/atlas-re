# Проверка с чистого checkout

Входные прошивки и `.atlas-re/` остаются у исследователя. Для готовых папок из `devices/` используйте [отдельный репозиторий atlas-results](../CONTRIBUTING.md#как-отправить-досье-в-atlas-results). Его наличие не требуется для проверки инструмента. Для тестов Python установите Git, Python 3.11 или 3.12, 7-Zip, `cpp` и `prlimit`. Для реального импорта дополнительно нужны Docker и Compose v2. Агент и физический SSD для этих тестов не требуются. Полный набор команд CI находится в [check.yml](../.github/workflows/check.yml).

## Осмотр без Docker

Для осмотра, сравнения и извлечения данных достаточно Python 3.11+ и базовых зависимостей. Для ISO и 7z установите также 7-Zip. Пакет выполняет разбор локально. Для запуска в контейнере с выбранными входными файлами используйте команды из [README](../README.md#запуск-в-терминале).

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/atlas-re inspect examples/fixture.elf --summary
```

Так же работают `extract`, `compare`, `validate`, `refresh` и `batch --inspect-only`. Установка через `pip` копирует код. Чтобы проверить изменения прямо в рабочем дереве, запустите `ATLAS_NATIVE=1 .venv/bin/python run.py inspect examples/fixture.elf --summary`. С тем же префиксом работает `run.py check --quick 'test_decoder_my_family.py'` после создания обработчика. Для импортов Ghidra и специальных внешних обработчиков используйте полное окружение Atlas. Явный выбор `ATLAS_IMAGE` или `ATLAS_NATIVE=0` сохраняет запуск через Docker.

## Запуск с агентом

Откройте корень проекта в клиенте с поддержкой проектных ролей и MCP. Команда `./run.py doctor` проверит окружение без скачивания. Статус `NEEDS_BUILD` означает, что при первом запуске Docker соберёт образ. В Codex проверьте наличие проектного `PreToolUse` в `/hooks`.

Положите файл в `inputs/` и укажите новую папку результата. Отправьте одну строку в чат своего клиента.

| Клиент | Пример сообщения |
|---|---|
| Codex | `$atlas-re inputs/firmware.iso --out devices/my_ssd` |
| Claude Code, OpenCode, Antigravity | `/atlas-re inputs/firmware.iso --out devices/my_ssd` |
| Kimi Code | `/skill:atlas-re inputs/firmware.iso --out devices/my_ssd` |

Вместо файла можно указать официальный URL или плоскую папку с банками одного выпуска. Если разбор прервётся, повторите запрос с тем же путём. Для другого выпуска выберите отдельную папку. По умолчанию ориентир на исследование составляет 60 минут. Задать другой бюджет можно через `--time-budget-minutes N`, ограничить число функций через `--function-budget N`. [Сценарий работы и условия остановки](../SKILL.md).

## Команды для своих файлов

Терминал сохраняет статические данные. Для независимого ревью операций запустите агента. Без `--summary` команды анализа выдают JSON.

| Задача | Команда или флаг |
|---|---|
| Осмотреть один файл без запуска Ghidra | `./run.py inspect inputs/update.cab --summary` |
| Обработать несколько банков одной версии | `./run.py inputs/banks --out devices/combined` |
| Проверить независимые версии | `./run.py batch inputs/releases --inspect-only --out devices/check` |
| Сохранить досье по каждой версии | `./run.py batch inputs/releases --out devices/batch`, для продолжения добавьте `--resume` |
| Потребовать листинги вне известных загрузчиков | `--require-firmware` возвращает код 2, если условие не выполнено |
| Задать число попыток декомпиляции на модуль | `--decompile all` или `--decompile N`, по умолчанию 12 |

Для чтения досье доступны [просмотрщик и скрипт Python](../examples/README.md). При наличии экспериментов или локального теста команда `./run.py replay DIR` повторяет измерения. [Сверка с моделью](EXPERIMENTS.md#сверить-свою-модель) передаёт ей только входы.

## Тесты Python и пример досье

Обновить старое досье [можно без прошивки](../CONTRIBUTING.md#как-обновить-готовое-досье). В нативном окружении для локальных макросов C нужны `cpp` и `prlimit`. Образ Atlas включает обе программы.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install '.[ghidra,replay,test]'
.venv/bin/python scripts/sync.py --check
.venv/bin/python scripts/check_public_tree.py
.venv/bin/python -m unittest discover -s tests
.venv/bin/atlas-re decoders
.venv/bin/atlas-re validate examples/device_fixture
.venv/bin/python -I examples/read_dossier.py examples/device_fixture --address m000 0x1000
```

В учебном ELF по адресу `0x1000` лежат две ARM-инструкции. Проверьте начальные байты `0100a0e3`. В [индексе досье](../examples/device_fixture/simulator.json) установлен режим `static`. Пример чтения не зависит от пакета Atlas. При наличии только системного Python и Docker можно проверить досье через `./run.py validate examples/device_fixture`.

## Импорт и вклад нового участника

```bash
./run.py check
./run.py examples/fixture.elf --out devices/demo --require-code --decompile all
./run.py validate devices/demo
```

`check` запускает проверки конфигурации и модульные тесты, затем регистрирует во временной копии обработчик одного образа и обработчик формата с двумя выпусками. Проверяются совпадение байтов и реакция на повреждения. Далее проверяются импорт в Ghidra, разные области загрузки, сохранение проекта после остановки процесса, проверка по частям и повтор после исправлений. Последний этап проверяет поиск операций на учебной программе. В тесте используются контрольные вердикты. Семантическую проверку настоящего отчёта выполняет отдельная роль. [Как добавить свой формат](../CONTRIBUTING.md).

## Проверка модели очереди

```bash
.venv/bin/python -I examples/maxio-service-window/run.py > /tmp/atlas-service-observed.json
cmp /tmp/atlas-service-observed.json examples/maxio-service-window/expected.json
```

[Пример Maxio](../examples/maxio-service-window/README.md) проверяет порядок выдачи запросов на модели Python и синтетических событиях. Для дополнительного сравнения с инструкциями нужен локальный файл соответствующего выпуска или его досье.

## Локальный корпус

[Инструкция для реальных пакетов](COMPATIBILITY.md) содержит команды и ограничения. Короткий тест на тех же файлах проверяет распаковку, диапазоны и гипотезы до запуска Ghidra.

```bash
./run.py batch inputs/corpus12 --inspect-only --out devices/check12 --baseline tests/corpus/baselines/corpus12.json
```

Дополнительная команда `python3 tests/corpus/corpus12.py inputs/corpus12` требует сохранить восемь конкретных открытых выпусков. Для остальных четырёх она принимает подтверждённый код либо проверенную диагностику возможного шифрования. [Правила регрессии](COMPATIBILITY.md#регрессия).

## Что попадает в Git

В `atlas-re` входят код, тесты, инструкции и синтетические примеры. Для передачи конкретного досье в `NVMe-simulator/atlas-results` выполните `./run.py validate devices/my_ssd --to-results` и отправьте ветку из клона результатов. Проверки ниже предназначены для кода `atlas-re`.

После добавления нужных файлов в индекс выполните проверки из корня проекта.

```bash
git diff --cached --check
git diff --cached --stat
python3 scripts/check_public_tree.py --since origin/main
```

Без `--since` скрипт проверяет только индекс Git. С этим флагом он дополнительно проверяет все коммиты из `origin/main..HEAD`. Если ваш PR направлен в другую ветку, укажите её вместо `origin/main`. Используйте полную копию истории. Изменения файлов вне индекса останутся за пределами проверки.

При ошибке рядом с путём выводится `index` или хеш коммита, в котором найдено нарушение. Если файл попал в прошлый коммит, удаление в следующем не исключит его из истории. Не отправляйте такую ветку. Перенесите проверенные файлы в новую ветку от чистой базы и повторите проверку.

Разрешённые бинарные примеры привязаны к пути и SHA-256. В JSON проверяются в том числе фрагменты с `member_offset` и `hex` из локальных отчётов. Перед отправкой просмотрите состав изменений и [происхождение материалов](../THIRD_PARTY.md). Скрипт не может распознать любые секреты и чужие данные.
