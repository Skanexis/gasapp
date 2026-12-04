# APK для Android на сайте (gasapp.eu/download/)

Пока GasApp нет в Google Play, Android-версия раздаётся файлом с сайта.
Страница `/download/` собирается `tools/build-site.py`; сам файл лежит
отдельно, в `/var/www/gasapp-files/` на **gasapp-lb**, и отдаётся по
адресу `https://gasapp.eu/files/…` (`nginx/site.conf`, `location /files/`).

Отдельно — потому что выкладка сайта идёт с `rsync --delete`: файл в
каталоге сайта стирался бы при каждом обновлении.

Экран «Обновите GasApp» в сборке `foss` открывает именно эту страницу
(`android/…/core/UpdateGate.kt`).

## 1. Файл и его суммы

Из сборки Codemagic **Android → signed APK + AAB** скачать артефакт
`app-foss-release.apk` и переименовать в `gasapp-<версия>.apk`.

🖥 WSL:

```bash
source ~/.gasapp-env
APK=/mnt/c/Users/be4ho/Downloads/gasapp-1.3.apk
sha256sum "$APK" | cut -d' ' -f1                  # → sha256
du -m "$APK" | cut -f1                             # → size_mb
"$ANDROID_HOME"/build-tools/*/apksigner verify --print-certs "$APK" | grep -m1 'SHA-256'
```

Отпечаток сертификата (последняя строка) печатает и сама сборка
Codemagic на шаге «Подпись APK». Он должен совпадать от версии к версии:
другой отпечаток — другой ключ, и Android не поставит такой файл поверх
прежнего.

## 2. Файл на сервер

```bash
scp "$APK" gasapp-lb:
ssh -t gasapp-lb 'sudo install -d -m 755 /var/www/gasapp-files &&
    sudo install -m 644 -o root -g root ~/gasapp-1.3.apk /var/www/gasapp-files/ &&
    rm ~/gasapp-1.3.apk && ls -l /var/www/gasapp-files/'
```

## 3. Страница

В `tools/build-site.py` заполнить `ANDROID_APK`: `file`, `size_mb`,
`sha256`, `cert_sha256` (строчными буквами, без двоеточий). Ссылка без
сумм сборку сайта роняет — так задумано.

Закоммитить и выложить сайт вместе с настройками nginx:

```bash
bash /mnt/c/Users/be4ho/Desktop/WORK/AEGIS/server/deploy/update-servers.sh --site
```

## 4. Проверка

```bash
curl -sI https://gasapp.eu/files/gasapp-1.3.apk | grep -iE '^(HTTP|content-type|content-length)'
curl -s https://gasapp.eu/files/gasapp-1.3.apk | sha256sum
```

✅ `200`, `application/vnd.android.package-archive`, сумма — как на
странице.

Старые версии из `/var/www/gasapp-files/` удалять после выхода новой:
страница ссылается только на одну.
