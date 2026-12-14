# Atlas RE

Atlas RE разбирает файлы обновлений SSD и собирает данные для симулятора. Физический диск не нужен. [Учебный отчёт](examples/device_fixture/README.md) можно открыть без установки.

## Запуск в терминале

Нужны Linux, Python 3.11+ и Docker с Compose v2. При первом запуске Atlas соберёт образ с Ghidra. Доступен и [осмотр без Docker](docs/PUBLIC_CHECKOUT.md#осмотр-без-docker).

Запустите учебный пример из корня проекта.

```bash
./run.py inspect examples/fixture.elf --summary
./run.py examples/fixture.elf --out devices/demo --summary --require-code
./run.py validate devices/demo
```

Первая команда покажет `EM_ARM` и адрес `0x1000`. Вторая сохранит листинги в `devices/demo`, третья проверит их целостность.

## Разбор с агентом

Откройте проект в [Codex](docs/PUBLIC_CHECKOUT.md#запуск-с-агентом) и укажите свой файл и новую папку. Для продолжения повторите сообщение.

```text
$atlas-re inputs/firmware.iso --out devices/my_ssd
```

Агент ищет алгоритмы FTL, сборки мусора, SLC-кэша, выравнивания износа и планирования запросов. Выводы проходят независимую проверку.

При признаках шифрования Atlas [покажет энтропию и частоту повторов](docs/COMPATIBILITY.md#когда-atlas-останавливается). Если доступного кода нет, агент объяснит причину остановки. Открытые модули он разберёт отдельно. Сжатие может давать похожую картину.

Начните с `devices/my_ssd/README.md`. Оттуда можно перейти к псевдокоду операций, пояснениям к вызовам и исходным инструкциям. [Как обновить отчёт без прошивки и Ghidra](CONTRIBUTING.md#как-обновить-готовый-отчёт).

## Куда отправлять результат

Код и тесты отправляйте в **atlas-re**. Готовые отчёты публикуйте в [**atlas-results**](https://github.com/NVMe-simulator/atlas-results). [Клонируйте репозитории рядом](CONTRIBUTING.md#как-отправить-отчёт-в-atlas-results) и выполните из `atlas-re` следующую команду.

```bash
./run.py validate devices/my_ssd --to-results
```

Atlas проверит отчёт и скопирует всю папку в `../atlas-results/devices/my_ssd`. Коммит и push делайте в `atlas-results`. Для просмотра откройте `examples/explorer.html` и выберите папку с [индексом `simulator.json`](docs/FORMAT.md).

## Как добавить формат

```bash
./run.py new-decoder my_family
./run.py check --quick test_decoder_my_family.py
```

[Руководство участника](CONTRIBUTING.md) · [Карта кода](docs/ARCHITECTURE.md#где-менять-код) · [Поддержка и ограничения](docs/COMPATIBILITY.md) · [MIT](LICENSE) · [Происхождение материалов](THIRD_PARTY.md)
