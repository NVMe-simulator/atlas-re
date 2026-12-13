# Примеры Atlas RE

Учебные примеры входят в `atlas-re`. Для досье своих устройств используйте [atlas-results](../CONTRIBUTING.md#как-отправить-досье-в-atlas-results).

[device_fixture](device_fixture/README.md) — готовое досье `STATIC_ONLY` для синтетического ARM ELF. По адресу `0x1000` две инструкции возвращают 1. Откройте индекс без установки зависимостей.

```bash
python3 -I examples/read_dossier.py examples/device_fixture --address m000 0x1000
```

Для проверки целостности и нового запуска Ghidra из корня проекта выполните команды ниже. Сгенерированная папка пойдёт в `devices/`.

```bash
./run.py validate examples/device_fixture
./run.py examples/fixture.elf --out devices/demo --decompile all --require-code
./run.py lookup devices/demo m000 0x1000 --size 8
```

- [Разбор двух выпусков учебного формата](../CONTRIBUTING.md) использует этот же маленький ELF.
- [Чтение результатов в симуляторе](../docs/FORMAT.md) охватывает статические материалы, исследованные операции, диагностические папки и автономные тесты.
- [Очередь SCY/Maxio](maxio-service-window/README.md) показывает, как порядок событий меняет очерёдность выдачи запросов. Проверка модели работает без прошивки.
