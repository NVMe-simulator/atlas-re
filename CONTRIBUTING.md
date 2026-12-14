# Как участвовать в Atlas RE

Изменения инструмента, тесты и документацию присылайте в **atlas-re**. Отчёты по конкретным прошивкам публикуйте в [**atlas-results**](https://github.com/NVMe-simulator/atlas-results). Для каждого репозитория откройте отдельный pull request.

| Задача | С чего начать |
| --- | --- |
| Поделиться разбором SSD | [Проверить и отправить отчёт](#как-отправить-отчёт-в-atlas-results) |
| Обновить оформление без прошивки | [Пересобрать отчёт](#как-обновить-готовый-отчёт) |
| Научить Atlas читать новый формат | [Создать обработчик и тесты](#создать-обработчик-и-тесты) |
| Находить в коде счётчики, пороги и другие условия | [Правила поиска](atlas_re/analysis/operand_patterns.py) и [примеры тестов](tests/analysis/test_operand_patterns.py) |
| Проверить алгоритм симулятора | [Сравнить модель с инструкциями контроллера](docs/EXPERIMENTS.md#сверить-свою-модель) |
| Проверить поддержку нескольких прошивок | [Проверить изменения на своих файлах](#регрессия-для-коллеги) |

Все команды ниже запускайте из корня `atlas-re`. [Как настроить окружение](docs/PUBLIC_CHECKOUT.md).

<a name="как-отправить-досье-в-atlas-results"></a>

## Как отправить отчёт в atlas-results

Назовите папку по модели и версии прошивки, например `crucial_mx500_m3cr023`. В командах ниже замените `my_ssd` на имя своей папки в `devices/`.

Если у вас ещё нет копии `atlas-results`, клонируйте репозиторий рядом с `atlas-re`.

```bash
git clone https://github.com/NVMe-simulator/atlas-results.git ../atlas-results
```

Создайте ветку в `atlas-results` и скопируйте отчёт. Atlas проверит все файлы перед копированием. Ранее сохранённый отчёт с другим содержимым останется на месте.

```bash
git -C ../atlas-results switch -c results/my_ssd
./run.py validate devices/my_ssd --to-results
git -C ../atlas-results add -A -- devices/my_ssd
git -C ../atlas-results diff --cached --stat
```

Проверьте, что в коммит попадёт **вся папка одного отчёта**. Оставьте исходные образы, ключи, логи и проекты Ghidra у себя. В отчёте могут быть фрагменты кода и данных производителя. Перед публикацией убедитесь, что ими можно делиться.

```bash
git -C ../atlas-results commit -m "Add SSD report for my_ssd"
git -C ../atlas-results push -u origin results/my_ssd
```

Откройте pull request в [atlas-results](https://github.com/NVMe-simulator/atlas-results/pulls). Укажите модель, версию, что удалось выяснить и какие вопросы остались. Если Atlas остановился на этапе распаковки, приложите отчёт с причиной остановки.

<a name="как-обновить-готовое-досье"></a>

## Как обновить готовый отчёт

Для обновления достаточно папки с `simulator.json`. Прошивка и проект Ghidra не нужны. Чтобы Codex ещё и подобрал имена переменных по смыслу, отправьте ему сообщение.

```text
$atlas-re refresh ../atlas-results/devices/my_ssd --out devices/my_ssd
Используй только сохранённый отчёт. Во всех операциях назови переменные
и поля по их роли. Для внешних функций объясни аргументы, результат
и побочные эффекты. Отметь, что неизвестно. Сохрани статусы, примеры
и ссылки на инструкции. Проверь совпадение машинного кода.
```

Если имена уже есть, хватит двух команд. Выберите свободную папку для результата.

```bash
./run.py refresh ../atlas-results/devices/my_ssd --out devices/my_ssd
./run.py validate devices/my_ssd
```

Для отчёта с инструкциями сравните обе версии. Совпадение кода подтвердит поле `same_archived_code`. [Как уточнить имена через `--names`](docs/FORMAT.md#имена-в-псевдокоде).

```bash
./run.py compare ../atlas-results/devices/my_ssd devices/my_ssd --require-same-code --limit 0
```

**Если заменяете опубликованный отчёт**, создайте ветку в `atlas-results`. Убедитесь, что старая папка сохранена в Git и в ней нет местных правок. Временно перенесите её за пределы обоих репозиториев и повторите [копирование и проверку изменений](#как-отправить-отчёт-в-atlas-results), начиная с `validate`. При ошибке верните старую папку.

## Создать обработчик и тесты

В своей ветке `atlas-re` замените `my_family` на имя формата в нижнем регистре.

```bash
./run.py new-decoder my_family
./run.py check --quick test_decoder_my_family.py
```

Atlas создаст обработчик `atlas_re/decoders/my_family.py`, зарегистрирует его в `atlas_re/decoders/__init__.py` и добавит тест `tests/decoders/test_decoder_my_family.py`.

1. Замените учебную сигнатуру и поля заголовка признаками своего формата.
2. Соберите в тесте минимальный пример из искусственных данных. Проверьте исправный файл, обрезанный файл и похожий файл другого формата.
3. Повторите тест и включите в PR все три файла. Если доступны две версии прошивки, опишите результат для обеих.

В [учебном обработчике](examples/decoder/family.py) видно, как проверить заголовок, длину и контрольную сумму. Если нужный раздел уже найден, передайте `new-decoder` параметр `--section ИМЯ_КОНТЕЙНЕРА`. Для [файла с кодом без заголовка](examples/decoder/raw.py.in) используйте `--raw`. [Где искать остальные части кода](docs/ARCHITECTURE.md#где-менять-код).

## Перед отправкой кода

Запустите `./run.py check --quick` для быстрой проверки или `./run.py check` для полного прогона с Ghidra. Оба варианта работают без реального SSD и прошивок производителя.

Если меняли инструкции агента, редактируйте корневые `SKILL.md`, `PROMPT_REVERSER.md` или `PROMPT_SKEPTIC.md`. Выполните `python3 scripts/sync.py` и добавьте обновлённые профили в тот же коммит.

После `git add` проверьте состав изменений и [историю ветки](docs/PUBLIC_CHECKOUT.md#что-попадает-в-git).

```bash
git diff --cached --check
git diff --cached --stat
python3 scripts/check_public_tree.py --since origin/main
```

В PR приведите пример, на котором видно изменение поведения, и команду для проверки. [GitHub Actions](.github/workflows/check.yml) запускает тесты на Python 3.11 и 3.12, проверяет отчёт в браузере и импорт в Ghidra.

## Дополнительные проверки

<a name="регрессия-для-коллеги"></a>

<details>
<summary>Проверить изменения на нескольких прошивках</summary>

Сохраните результат осмотра до правки обработчика. После правки запустите вторую команду. В `devices/after/batch.json` поле `comparison` покажет, какие модули, форматы и адреса изменились.

```bash
./run.py batch inputs/releases --match '*.cab' --inspect-only --out devices/before
./run.py batch inputs/releases --match '*.cab' --inspect-only --out devices/after --baseline devices/before/baseline.json
```

Для [проверки конкретного выпуска](tests/corpus/README.md) создайте запись по готовому отчёту. Сверьте смещения и адреса с исходным пакетом перед добавлением записи в [общий список](tests/corpus/compatibility.json).

```bash
python3 tests/corpus/new_case.py devices/new --id vendor-model-revision --model "Model revision" > inputs/case.json
python3 tests/corpus/compatibility.py --manifest inputs/case.json --input inputs/update.cab
```

</details>

<a name="разобрать-несколько-разделов-вместе"></a>

<details>
<summary>Разобрать несколько разделов вместе</summary>

```bash
./run.py extract inputs/update.cab --targets --out inputs/work
```

Откройте [targets.json](docs/FORMAT.md#локальный-каталог-для-работы-с-фрагментами) в `inputs/work/`. Положите полученные файлы в `decoded/` под именами из списка. Оставьте `stored/`, `tags/` и сам список без изменений. Можно проверить только те разделы, которые уже готовы.

```bash
./run.py inspect inputs/update.cab --decoded-dir inputs/work
./run.py inputs/update.cab --decoded-dir inputs/work --out devices/partial
```

</details>

<a name="проверка-кандидата-для-sk-hynix"></a>

<details>
<summary>Сверить раздел SK hynix с сохранёнными метками</summary>

Выберите номер раздела из своего отчёта. Вторая команда проверяет фрагмент, который начинается с сектора 184.

```bash
./run.py check-sectors devices/bc501 inputs/ftl.bin --member m016
./run.py check-sectors devices/bc501 inputs/last.bin --member m016 --start-sector 184
```

Совпадение поддерживает [гипотезу о формате меток](docs/COMPATIBILITY.md#что-известно-о-тегах-sk-hynix). Адреса и назначение кода нужно проверить отдельно.

</details>
