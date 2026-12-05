# Платформы и совместимость пакетов

Пакет выбирается по платформе, пакетной архитектуре и ветке прошивки.
Несколько моделей могут использовать один пакет. Совпадения названия CPU
недостаточно: важны ABI, порядок байтов, libc и версии зависимостей.

## Охват сборок

Матрица объявлена в `config/openwrt/*.config` и `config/entware/*.config`.
Для OpenWrt каждый файл задаёт поддерживаемые выпуски и точный SDK
(`OPENWRT_RELEASES`, `OPENWRT_TARGET`, `OPENWRT_SUBTARGET`). Сгенерировать
текущую матрицу можно из корня репозитория:

```sh
python3 tools/ci/build-matrix.py
```

Состояние на 6 декабря 2026 года:

| Платформа | Сочетания в матрице | Формат |
|---|---:|---|
| OpenWrt 24.10.8 | 36 архитектур | `.ipk` |
| OpenWrt 25.12.6 | 35 архитектур | `.apk` |
| OpenWrt snapshot | 2 архитектуры MIPS64 | `.apk` |
| Entware | 5 архитектур | `.ipk` |
| Entware с интеграцией Keenetic | 3 варианта `_kn` | `.ipk` |
| **Всего** | **81 пакет** | |

Для обеих стабильных веток объявлены все архитектуры из официальных
каталогов пакетов: [24.10.8](https://downloads.openwrt.org/releases/24.10.8/packages/)
и [25.12.6](https://downloads.openwrt.org/releases/25.12.6/packages/).
Это охват архитектур сборкой; установка на каждой физической модели
проверяется отдельно.

Entware охватывает `aarch64-3.10`, `armv7-3.2`, `mips-3.4`,
`mipsel-3.4` и `x64-3.2`. Варианты `_kn` для AArch64, MIPS и MIPSEL
добавляют интеграцию с Keenetic RCI и NDM. Обычные варианты предназначены
для generic Entware. Для работы маршрутизации прошивка должна предоставлять
нужные возможности ядра, iptables/ipset и права на управление сетью.

## Добавленные семейства устройств

Следующие примеры взяты из официальных `profiles.json`. Они показывают,
какие модели используют добавленную пакетную архитектуру; это не перечень
индивидуально протестированных роутеров.

| Новая архитектура | Примеры устройств и источник |
|---|---|
| Entware `x64-3.2` | Linux x86-64 с установленным [Entware x64](https://bin.entware.net/x64-k3.2/): в том числе совместимые NAS и мини-ПК |
| OpenWrt `powerpc_8548` | [TP-Link TL-WDR4900 v1, WatchGuard Firebox T10/T15, Sophos RED 15w Rev.1](https://downloads.openwrt.org/releases/25.12.6/targets/mpc85xx/p1010/profiles.json) |
| OpenWrt `powerpc_464fp` | [NETGEAR WNDR4700/WNDR4720, Cisco Meraki MX60/MR24](https://downloads.openwrt.org/releases/25.12.6/targets/apm821xx/nand/profiles.json); [WD My Book Live](https://downloads.openwrt.org/releases/25.12.6/targets/apm821xx/sata/profiles.json) использует тот же ABI |
| OpenWrt `powerpc64_e5500` | [WatchGuard Firebox M300; NXP T4240RDB в ветке 25.12](https://downloads.openwrt.org/releases/25.12.6/targets/qoriq/generic/profiles.json) |
| OpenWrt `armeb_xscale` | [Gateworks Avila GW2348-4 / Cambria GW2358-4, USRobotics USR8200, D-Link DSM G600 A](https://downloads.openwrt.org/releases/25.12.6/targets/ixp4xx/generic/profiles.json) |

Для `mips64_mips64r2` и `mips64el_mips64r2` дополнительно включены обе
стабильные ветки. Их SDK `malta/be64` и `malta/le64` опубликованы и в
релизах, хотя у этих релизных подцелей нет `profiles.json`. Существующие
snapshot-сборки сохранены. Malta — прежде всего плата разработки и цель
QEMU; эти четыре дополнительных пакета не считаются четырьмя новыми
семействами домашних роутеров.

## Что означает успешная сборка

Каждое задание матрицы обязано создать пакет. Отсутствующий SDK,
несовпадение архитектуры или отсутствующий результат завершают задание
ошибкой. Неподдерживаемые сочетания версий не создаются: `mips_4kec` и
`riscv64_riscv64` относятся к 24.10, `riscv64_generic` — к 25.12.
На 25.12 устройства Realtek с прежним `mips_4kec` используют `mips_24kc`.

CI проверяет SHA256 SDK, собственную архитектуру OpenWrt SDK, метаданные
пакета, ELF-класс, процессор и порядок байтов исполняемого файла.
Entware дополнительно требует соответствующий `/opt/lib` загрузчик:
для ARMv7 это `ld-linux.so.3`, для x86-64 — `ld-linux-x86-64.so.2`.

Две проверки в Router Emulator загружают OpenWrt на Cudy TR3000 v1
(24.10) и Cudy WR3000P v1 (25.12), устанавливают реальные пакеты и
проверяют обновление и работу сервиса. Для остальных архитектур CI
подтверждает сборку и статические свойства пакета. Успешная компиляция
сама по себе не подтверждает работу на каждой модели или на произвольной
сторонней прошивке.
