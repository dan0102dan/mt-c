# MagiTrickle Web UI

Svelte 5, TypeScript, Vite и Bun 1.4.5. Bun используется для установки зависимостей,
сборки, локального mock API, unit-тестов и Playwright. Версии зависимостей закреплены
в `bun.lock`; `bunfig.toml` запускает CLI зависимостей через Bun.

## Установка и сборка

```sh
bun install --frozen-lockfile
bun run check
bun run build
```

## Разработка

В отдельных терминалах:

```sh
bun run dev:backend
bun run dev:frontend
```

## Проверки

```sh
bun run test:unit
bun x --bun --no-install playwright install chromium
bun run test:e2e --grep-invert @entware_kn
VITE_ENTWARE_KN=1 bun run test:e2e --grep @entware_kn
```

Unit-тесты исполняются параллельно по файлам с отдельным глобальным состоянием.
Playwright в CI использует четыре worker на runner; обычные тесты дополнительно
делятся на четыре shard. Тесты Keenetic запускаются отдельным job. Все тесты сохраняют
собственные browser context, API-моки и временные файлы.

Локально Playwright запускает Vite dev server. CI задаёт `PW_PREVIEW_DIR=dist`
и проверяет готовую сборку, которую затем включают в пакеты. Для такого же запуска
локально сначала соберите нужный вариант:

```sh
VITE_ENTWARE_KN=0 bun run build
PW_PREVIEW_DIR=dist bun run test:e2e --grep-invert @entware_kn --workers=4
```

Вариант `VITE_ENTWARE_KN=1` требует отдельной сборки и выбора `--grep @entware_kn`.
