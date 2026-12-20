# Подлинник: серверная часть

Сервис аутентификации документов по QR-кодам с цифровой подписью. Организация выдаёт документ, сервис подписывает его реквизиты и формирует QR-код. Любой человек проверяет код и узнаёт, подлинный ли документ.

Интерфейс: [boroha-front](https://github.com/tacodev777/boroha-front)

## Возможности

1. Подпись реквизитов тремя алгоритмами: RSA-2048, ECDSA P-256, ГОСТ Р 34.10-2012 (Стрибог-256).
2. Проверка онлайн по реестру организации и офлайн, без базы данных, по ключу, вшитому в код.
3. Защита от повторов: подписанные nonce и срок действия.
4. Аннулирование документов, журнал проверок и статистика.
5. Выгрузка QR-кода и PDF-справки с кодом.
6. Закрытые ключи в базе шифруются AES-GCM.
7. Ограничение частоты запросов, документация API (OpenAPI, Scalar).

## Стек

.NET 10, ASP.NET Core, EF Core, PostgreSQL, ZXing.Net, ImageSharp, PDFsharp, BouncyCastle.

## Архитектура

Монолит на Clean Architecture.

| Слой | Содержимое |
|---|---|
| Domain | сущности `Document`, `SigningKey`, `VerificationLog`, контракты репозиториев, исключения |
| Application | сервисы выдачи, проверки и управления подписями, формат `QrPayload` (QRDA/1), абстракции криптографии, QR, PDF |
| Infrastructure | EF Core и PostgreSQL, RSA и ECDSA (`System.Security.Cryptography`), ГОСТ и Стрибог (BouncyCastle), QR (ZXing.Net, ImageSharp), PDF (PDFsharp), AES-GCM для закрытых ключей |
| Api | контроллеры, фильтр кода доступа, обработчик ошибок, ограничитель частоты, OpenAPI и Scalar |

## Размер QR-кода

Типовой документ (реквизиты около 90 символов), уровень коррекции M.

| Алгоритм | Подпись, байт | Версия QR (ключ в реестре) | Версия QR (ключ внутри) |
|---|---:|---:|---:|
| RSA-2048 | 256 | 22 | 28 |
| ECDSA P-256 | 64 | 18 | 20 |
| ГОСТ Р 34.10-2012 | 64 | 18 | 20 |

## Запуск

Нужны .NET SDK 10 и Docker.

1. База данных: `docker compose -f deploy/docker-compose.yml up -d`
2. Приложение: `cd src/QrDocAuth.Api && dotnet run`
3. Адрес `http://localhost:5236`, документация API на `/scalar`.

В режиме Development код доступа организации `dev-issuer-key`, значения для разработки лежат в `appsettings.Development.json`.

Фронтенд собирается в репозитории [boroha-front](https://github.com/tacodev777/boroha-front). Содержимое его папки `dist` кладётся в `src/QrDocAuth.Api/wwwroot`, после этого сервис раздаёт интерфейс сам.

### Запуск в контейнерах

```bash
ACCESS_CODE=мой-код MASTER_KEY=$(openssl rand -base64 32) \
  docker compose -f deploy/docker-compose.yml --profile app up --build
```

Приложение откроется на `http://localhost:8080`. В промышленной среде `Auth__ApiKey` и `KeyProtection__MasterKey` (32 байта в base64) обязательны, иначе приложение не запустится.

## Тесты

```bash
cd src
dotnet test
```

Интеграционные тесты поднимают PostgreSQL через Testcontainers, нужен запущенный Docker.

## Бенчмарки и эксперименты

Папка `benchmarks`: BenchmarkDotNet (размер QR, надёжность чтения, скорость операций), атаки на подпись и нагрузочный тест.

```bash
dotnet run -c Release --project benchmarks/QrDocAuth.Benchmarks -- sizes|reliability|attacks|bench|bench-prepared
dotnet run -c Release --project benchmarks/QrDocAuth.LoadTest -- http://localhost:5236 dev-issuer-key 10
```

Для нагрузочного теста сервер запускается в Release с `RateLimit__VerifyPerMinute=0`.

## Ограничения

Система демонстрационная и не является сертифицированным средством криптографической защиты информации. ГОСТ Р 34.10-2012 реализован через BouncyCastle, а не через сертифицированное СКЗИ. Офлайн-проверка не видит отзыв документа и ключа, а при ключе, вшитом в код, подтверждает целостность, но не происхождение.
