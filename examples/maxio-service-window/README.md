# SCY / Maxio ATH1CABC

Пример показывает, как порядок событий внутри такта меняет порядок выдачи запросов. Пока порт занят, первый запрос с тегом 3 ждёт в очереди. Затем на каждом такте порт освобождается, поступает следующий запрос и планировщик проверяет очередь.

| Порядок событий | Когда выдаётся тег 3 |
|---|---|
| `ack/arrival/poll` | После последнего нового запроса |
| `ack/poll/arrival` | Первым |

## Проверить модель на Python

Из корня проекта с установленными [зависимостями](../../docs/PUBLIC_CHECKOUT.md#тесты-python-и-пример-отчёта) выполните две команды.

```bash
python -I examples/maxio-service-window/run.py > /tmp/atlas-service-observed.json
cmp /tmp/atlas-service-observed.json examples/maxio-service-window/expected.json
```

Без аргументов запускается [модель очереди](../../atlas_re/replays/queue.py) на синтетических сериях из 1, 8, 64 и 256 запросов. В режиме `model_only` поле `firmware_comparisons` равно нулю. При совпадении всех восьми сценариев `cmp` ничего не выводит.

## Сравнить с локальным файлом

Если у вас есть `ATH1CABC.bin` или отчёт по этому выпуску с `replay/evidence.json`, передайте один из них.

```bash
python -I examples/maxio-service-window/run.py --member inputs/ATH1CABC.bin
python -I examples/maxio-service-window/run.py devices/scy_smm7beg25600d_ath1cabc
```

После проверки хешей и размеров скрипт сравнит модель с исполнением инструкций в Unicorn после каждого события. Проверяются таблица дескрипторов, заголовок очереди, флаг готовности, состояние порта и порядок MMIO-записей. Результат `compared_to_firmware` относится только к заданным состояниям и порядку событий. Из него нельзя вывести времена операций NAND или порядок реальных прерываний.
