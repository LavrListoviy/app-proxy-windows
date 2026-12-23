# Развёртывание AppProxy агентом

Цель развёртывания — настроить существующее Windows-приложение для работы через отдельный Hysteria 2 или VLESS, создать ярлык и проверить фильтрацию. [Инструкция для человека](docs/INSTALL.md)

## Что проверить перед установкой

1. Определи абсолютный путь к установленному `.exe` и убедись, что приложение закрыто. Принудительный запуск Sandboxie действует на весь каталог `.exe` и его подкаталоги. Если это общая папка с несколькими чужими программами, выясни допустимую область, прежде чем запускать настройку.
2. Проверь Windows x64, Windows PowerShell 5.1, активный физический адаптер с IPv4 и стандартную установку Sandboxie Plus в `%ProgramFiles%\Sandboxie-Plus`. Следующие команды читают состояние системы и ничего в ней не меняют.

   ```powershell
   $windowsPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
   & $windowsPowerShell -NoProfile -Command '$PSVersionTable.PSVersion'
   Get-CimInstance Win32_Processor | Select-Object -First 1 Architecture
   Get-Service SbieSvc, SbieDrv
   Get-NetAdapter -Physical | Select-Object Name, Status
   ```

3. Если Sandboxie Plus отсутствует, установи x64-версию из официального источника в стандартный каталог. Подтверждение UAC при установке драйвера выполняет пользователь, если Windows его запросит. [Релизы Sandboxie Plus](https://github.com/sandboxie-plus/Sandboxie/releases/latest)
4. Используй отдельное имя профиля и свободный локальный TCP-порт, по умолчанию `21873`. Скрипт сам проверяет порт. `-Chromium` добавляй для приложений на Chromium или Electron. `-LoopbackTcpPorts` указывай, когда приложению действительно нужен локальный сервер или браузерный возврат. Для жёсткой привязки к конкретному Ethernet или Wi-Fi задай `-InterfaceAlias` по имени адаптера. [Поддерживаемые параметры и транспорты](docs/INSTALL.md)

## Установка

1. Запусти `Setup.ps1` из корня репозитория в интерактивном Windows PowerShell под тем же пользователем, который будет запускать приложение. Имя профиля и путь ниже — примеры.

   ```powershell
   $windowsPowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
   & $windowsPowerShell -NoProfile -ExecutionPolicy RemoteSigned -File .\Setup.ps1 `
     -AppPath 'C:\Tools\MyApp\MyApp.exe' -Name MyApp
   ```

2. На строке `Paste your hysteria2:// or vless:// connection link` дай пользователю вставить свою ссылку непосредственно в скрытое поле терминала. Если терминал агента не поддерживает безопасный интерактивный ввод, открой пользователю обычный Windows PowerShell для этой команды. Продолжай после завершения установки. Ссылку, UUID и пароль не передавай через чат, командную строку, переменные окружения, временные файлы или логи. Установщик сам сохранит ссылку с DPAPI в профиле пользователя.
3. `Setup.ps1` скачивает закреплённый релиз `sing-box`, сверяет SHA-256 и создаёт `AppProxy_MyApp` в Sandboxie. При ошибке проверки хеша скачай релиз заново или сверь закреплённую версию и хеш с официальным источником. [Релизы sing-box](https://github.com/SagerNet/sing-box/releases)

## Проверка результата

1. Выполни проверку под тем же пользователем. Она проверяет настройки Sandboxie, запускает туннель, пробует прямое соединение с работающим локальным контрольным сокетом и делает HTTPS-запрос через прокси из песочницы. Ожидаемое сообщение — `Direct TCP is blocked and HTTPS through the dedicated proxy works.`

   ```powershell
   $installedStart = Join-Path $env:LOCALAPPDATA 'AppProxy\profiles\MyApp\Start.ps1'
   & $windowsPowerShell -NoProfile -ExecutionPolicy RemoteSigned -File $installedStart -Mode Check
   ```

2. После успешной проверки запусти **AppProxy - MyApp** из меню «Пуск» или вызови тот же `Start.ps1` с `-Mode Launch`. Проверь, что открылось нужное окно. Если приложение требует вход, дай пользователю завершить его и затем проверь рабочую сетевую функцию приложения. Сам факт появления окна подтверждает запуск, а успешный `Check` подтверждает работу маршрута для тестового HTTPS-запроса.
3. Если нужно проверить остановку, до начала пользовательской работы выполни `-Mode Stop`. Убедись, что выбранный порт перестал слушать, затем повтори `Check`, чтобы восстановить туннель. `Check` поднимает прокси заново, поэтому его успех после `Stop` означает, что повторный запуск сработал.

   ```powershell
   & $windowsPowerShell -NoProfile -ExecutionPolicy RemoteSigned -File $installedStart -Mode Stop
   Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 21873 -State Listen -ErrorAction SilentlyContinue
   & $windowsPowerShell -NoProfile -ExecutionPolicy RemoteSigned -File $installedStart -Mode Check
   ```

4. При сбое разделяй запуск туннеля, сетевую проверку песочницы и поведение самого приложения. Если WFP только что включён, может понадобиться перезапуск Sandboxie. При ошибке прокси проверь активность закреплённого интерфейса и формат ссылки. Если приложение игнорирует системный и процессный прокси, настрой его собственный HTTP/SOCKS5 на `127.0.0.1:21873`, если оно это поддерживает. Отдельный системный браузер находится под тем же ограничением только при запуске внутри этой песочницы.

## Изменения и передача проекта

- Храни в репозитории исходники, инструкцию и тесты с вымышленными ссылками. Профили из `%LOCALAPPDATA%\AppProxy`, VPN-ссылки, ключи, архивы зависимостей и логи остаются на машине пользователя.
- Настройки привязаны к каталогу приложения. Для замены ссылки закрой приложение, вызови `Stop` и повтори `Setup.ps1` с исходными параметрами профиля. При переезде приложения на другой путь согласуй смену области принудительного запуска.
- Перед публикацией изменений выполни `tests\Test-Links.ps1`. Если доступна версия `sing-box` из `Setup.ps1`, повтори тест с `-SingBoxPath <путь>`. Оба теста используют вымышленные данные. Полная проверка на целевой машине требует рабочей пользовательской ссылки.
