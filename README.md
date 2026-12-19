# PoE Proxy Check

Локальное WPF-приложение для SOCKS5. Вставка прокси запускает проверку. Кнопка «Проверить» повторяет замер для видимых строк. По умолчанию видны обе игры. Значение поля видно открытым текстом и хранится в памяти окна.

Поддерживаемые форматы SOCKS5

```text
host:port
login:password@host:port
host:port:login:password
socks5://login:password@host:port
socks5h://login:password@host:port
```

- Для игрового шлюза измеряется время от команды SOCKS5 CONNECT до ответа, включая разрешение домена на стороне прокси и открытие TCP.
- Для обновлятора выполняется запрос адреса CDN. Сайты и CDN проверяются HTTPS HEAD с проверкой сертификата. В таблице показан код ответа, в том числе при HTTP 403 или 404.

Каталог игровых шлюзов от 19 декабря 2026. По 18 строк для PoE 1 и 19 для PoE 2.

- [PoE 1 gateway_list.txt](https://patch.poecdn.com/3.30.0.9.2/gateway_list.txt)
- [PoE 2 gateway_list.txt](https://patch-poe2.poecdn.com/1.0.0.5.3/gateway_list.txt)
- [Региональный обновлятор GGG](https://ru.pathofexile.com/forum/view-thread/3884288)

Для сборки нужен .NET 10 SDK. Запуск из папки проекта через `dotnet run -c Release`. Команда `dotnet publish -c Release` создаёт локальную сборку для Windows с .NET 10 Desktop Runtime.
