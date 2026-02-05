# Site Analyzer (OWASP Top 10)

Минималистичный CLI-инструмент для безопасного пассивного анализа базовых проблем из OWASP Top 10.
Инструмент не эксплуатирует уязвимости и не выполняет destructive-проверки.

> Используйте только на сайтах, на проверку которых у вас есть разрешение.

## Возможности
- Безопасные проверки: заголовки, HTTPS, CORS, cookies, утечки информации, admin/health/debug endpoints
- Понятный отчет с бизнес-объяснениями
- JSON-отчет для интеграции
- Таймауты и защита от зависаний

## Установка
Python 3.9+.

## Запуск
```
python site_analyzer.py https://example.com --json report.json
```

## Что проверяется (базовый уровень)
- Отсутствие HTTPS
- Отсутствие security headers
- Слабая конфигурация CORS
- Небезопасные cookies (HttpOnly, Secure, SameSite)
- Утечки информации в headers
- Открытые admin/health/debug endpoints
- Открытый directory listing
- Ошибочные status codes (5xx)
- Отсутствие признаков rate limiting (наблюдение)

## Пример отчета (CLI)
```
Target: https://example.com
Security score: 82/100

Issues:
1. [Medium] Отсутствуют важные security headers
   - Не найдены заголовки: content-security-policy, x-frame-options.
   - Business impact: Браузер не получает часть защитных инструкций.
   - Recommendation: Добавьте ключевые security headers в конфигурацию сервера.
   - Reference: https://owasp.org/www-project-secure-headers/
```

## Ссылки
- https://owasp.org/www-project-top-ten/
- https://owasp.org/www-project-secure-headers/
- https://owasp.org/www-project-api-security/
