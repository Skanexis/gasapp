#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Сборка Rust-ядра под iOS: XCFramework + биндинги Swift.
#
# Использование:
#   tools/build-rust-ios.sh [--debug]
#
# Требуется macOS с установленным Xcode: lipo и xcodebuild входят в него
# и не имеют аналогов на других платформах.
#
# Собираются три среза:
#   aarch64-apple-ios       устройства
#   aarch64-apple-ios-sim   симулятор на Apple Silicon
#   x86_64-apple-ios        симулятор на Intel
#
# Два симуляторных среза объединяются через lipo в один fat-архив,
# потому что XCFramework не принимает два отдельных среза для одной
# платформы — он различает платформы, а не архитектуры.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATES="$ROOT/crates"
BUILD="$ROOT/ios/build"
XCFRAMEWORK="$ROOT/ios/GasAppCore.xcframework"
SWIFT_OUT="$ROOT/ios/GasApp/Generated"
# Ядро расширения уведомлений (crates/gasapp-notify) — отдельной библиотекой:
# iOS даёт расширению около 24 МБ памяти на всё.
NOTIFY_XCFRAMEWORK="$ROOT/ios/GasAppNotifyCore.xcframework"
NOTIFY_OUT="$ROOT/ios/GasAppNotify/Generated"

# Минимальная версия iOS — та же, что у приложения (project.yml).
# Без неё rustc компонует библиотеку под iOS 10, а C-код (zstd,
# SQLCipher, OpenSSL) собирается под версию SDK — и компоновщик не
# находит `___chkstk_darwin`, которого в iOS 10 не было.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"

# ⚡ SQLCipher затирает каждый освобождённый кусок памяти
# (`cipher_memory_security`, crates/gasapp-storage) — это остаётся. Но заодно
# он запирал в памяти каждое выделение (`mlock`): два системных вызова на
# любую мелочь, и все соединения с базой ждали друг друга — чтение на экран
# стояло за приёмом. Запирание защищает от выгрузки памяти на диск, а
# iPhone память приложений на диск не выгружает, только сжимает (WWDC 2018,
# «iOS Memory Deep Dive»): здесь оно не давало ничего. Замер на компьютере:
# открытие базы 8,6 -> 1,6 мс, набор хранилища в 14 потоков 65 -> 5 с.
#
# 🔐 Только здесь. Движку ботов на сервере и Android запирание остаётся:
# подкачка в файл там бывает. Появится версия для iPad (у моделей с M1
# подкачка есть) — вернуть.
export LIBSQLITE3_FLAGS="${LIBSQLITE3_FLAGS:-} -DOMIT_MEMLOCK"

DEVICE_TARGET="aarch64-apple-ios"
SIM_TARGETS=(aarch64-apple-ios-sim x86_64-apple-ios)

PROFILE="release"
CARGO_PROFILE_FLAG="--release"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) PROFILE="debug"; CARGO_PROFILE_FLAG=""; shift ;;
    *) echo "неизвестный аргумент: $1" >&2; exit 2 ;;
  esac
done

# --- Проверка окружения -----------------------------------------------------

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: сборка под iOS возможна только на macOS" >&2
  echo "  требуются lipo и xcodebuild из состава Xcode" >&2
  exit 1
fi

for tool in lipo xcodebuild; do
  command -v "$tool" > /dev/null 2>&1 || {
    echo "error: не найден $tool — установите Xcode" >&2
    exit 1
  }
done

echo "профиль : $PROFILE"
echo "таргеты : $DEVICE_TARGET ${SIM_TARGETS[*]}"
echo

# --- Сборка срезов ----------------------------------------------------------

for target in "$DEVICE_TARGET" "${SIM_TARGETS[@]}"; do
  rustup target add "$target" > /dev/null 2>&1 || true
  echo "сборка $target"
  # --features vendored-openssl: как и в NDK, в SDK iOS нет OpenSSL,
  # а он нужен SQLCipher. Без флага сборка падала на поиске openssl.
  # shellcheck disable=SC2086
  cargo build $CARGO_PROFILE_FLAG \
    --manifest-path "$CRATES/Cargo.toml" -p gasapp-ffi --target "$target" \
    --features vendored-openssl
  # Отдельным вызовом: вместе cargo собрал бы Tor приложения с набором
  # возможностей расширения.
  # shellcheck disable=SC2086
  cargo build $CARGO_PROFILE_FLAG \
    --manifest-path "$CRATES/Cargo.toml" -p gasapp-notify --target "$target"
done

# --- Объединение симуляторных срезов ----------------------------------------

rm -rf "$BUILD" "$XCFRAMEWORK" "$NOTIFY_XCFRAMEWORK"
mkdir -p "$BUILD/sim" "$BUILD/device"

for lib in libgasapp.a libgasapp_notify.a; do
  cp "$CRATES/target/$DEVICE_TARGET/$PROFILE/$lib" "$BUILD/device/$lib"

  SIM_INPUTS=()
  for target in "${SIM_TARGETS[@]}"; do
    SIM_INPUTS+=("$CRATES/target/$target/$PROFILE/$lib")
  done
  lipo -create "${SIM_INPUTS[@]}" -output "$BUILD/sim/$lib"
done

echo
echo "срезы симулятора объединены:"
lipo -info "$BUILD/sim/libgasapp.a"

# --- Генерация биндингов Swift ----------------------------------------------
#
# Заголовки и modulemap обязаны попасть в XCFramework: без них Xcode
# не сможет слинковать статическую библиотеку.

echo
echo "генерация биндингов Swift"
rm -rf "$SWIFT_OUT" "$NOTIFY_OUT"
mkdir -p "$SWIFT_OUT" "$NOTIFY_OUT/include"

# Генератор собирается для самого Mac и тянет те же зависимости ядра
# (SQLCipher → OpenSSL), а системного OpenSSL в macOS нет — отсюда
# vendored-openssl и здесь.
#
# Запуск из crates/: `uniffi-bindgen` внутри зовёт `cargo metadata`
# в **текущем** каталоге (как в build-rust-android.sh), и из корня
# репозитория падал с «could not find Cargo.toml».
(
  cd "$CRATES" || exit 1
  cargo run -p gasapp-ffi --features vendored-openssl \
    --bin uniffi-bindgen -- \
    generate --library "$BUILD/device/libgasapp.a" \
    --language swift --out-dir "$SWIFT_OUT"
  cargo run -p gasapp-ffi --features vendored-openssl \
    --bin uniffi-bindgen -- \
    generate --library "$BUILD/device/libgasapp_notify.a" \
    --language swift --out-dir "$NOTIFY_OUT"
)

# Заголовок и модуль расширения — рядом с его биндингами: на них указывает
# SWIFT_INCLUDE_PATHS (ios/project.yml).
mv "$NOTIFY_OUT"/*.h "$NOTIFY_OUT/include/"
cat "$NOTIFY_OUT"/*.modulemap > "$NOTIFY_OUT/include/module.modulemap"
rm -f "$NOTIFY_OUT"/*.modulemap

# Заголовки уезжают в XCFramework, .swift остаётся в проекте.
mkdir -p "$BUILD/headers"
find "$SWIFT_OUT" -name '*.h' -exec mv {} "$BUILD/headers/" \;

# UniFFI генерирует отдельные modulemap для каждого модуля; Xcode ожидает
# один файл с фиксированным именем.
if compgen -G "$SWIFT_OUT/*.modulemap" > /dev/null; then
  cat "$SWIFT_OUT"/*.modulemap > "$BUILD/headers/module.modulemap"
  rm -f "$SWIFT_OUT"/*.modulemap
fi

# --- Сборка XCFramework -----------------------------------------------------

xcodebuild -create-xcframework \
  -library "$BUILD/device/libgasapp.a" -headers "$BUILD/headers" \
  -library "$BUILD/sim/libgasapp.a"    -headers "$BUILD/headers" \
  -output "$XCFRAMEWORK"

xcodebuild -create-xcframework \
  -library "$BUILD/device/libgasapp_notify.a" \
  -library "$BUILD/sim/libgasapp_notify.a" \
  -output "$NOTIFY_XCFRAMEWORK"

echo
echo "готово: $XCFRAMEWORK"
echo "        $SWIFT_OUT"
echo "        $NOTIFY_XCFRAMEWORK"
echo "        $NOTIFY_OUT"
echo
echo "⚠️  Воспроизводимая сборка под iOS недостижима (ADR-020):"
echo "    Xcode встраивает пути и метки времени, которые мы не контролируем."
echo "    Для iOS уровень проверяемости — открытый код и спецификация,"
echo "    но не побайтовое сравнение с опубликованным артефактом."
