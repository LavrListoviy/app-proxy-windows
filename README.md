# AppProxy для Windows

Запускает выбранное Windows-приложение через отдельный **Hysteria 2** или **VLESS**. `sing-box` открывает локальный HTTP/SOCKS5-прокси. Sandboxie Plus ограничивает сетевой доступ приложения и его дочерних процессов, а ярлык проверяет фильтр перед запуском.

- [Пошаговая установка для человека](docs/INSTALL.md)
- [Развёртывание для агента](AGENTS.md)

Нужны Windows 10 или 11 x64, Windows PowerShell 5.1, Sandboxie Plus и собственная ссылка подключения. VLESS поддерживает TLS и REALITY с TCP, WebSocket, обычным gRPC и HTTPUpgrade. Полный список совместимых параметров и примеры есть в инструкции установки.

```powershell
.\Setup.ps1 -AppPath 'C:\Tools\MyApp\MyApp.exe' -Name MyApp
```

Введи свою ссылку в скрытом поле PowerShell и запускай **AppProxy - MyApp** из меню «Пуск». Ключ хранится в локальном профиле Windows с шифрованием DPAPI.
