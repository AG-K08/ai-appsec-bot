# План выхода на первые деньги за 7 дней (AI AppSec Bot)

## Принципы легальной работы
1. **Только публичный код и явное согласие:** Статический анализ публичных GitHub-репозиториев легален. Любой аудит приватного репо или работающего домена/API выполняется **только после письменного подтверждения владельца**.
2. **Публичный email + Opt-Out:** В Outbound 2.0 используем только явно указанные в профиле GitHub email (`strict_profile_email=True`), добавляем ссылку на лендинг и строку отписки (`reply "stop"`).
3. **Налоги и вывод средств (РБ):** Регулярный доход от IT-услуг оформляется через **НПД («Профдоход»)**; обмен USDT в BYN — через резидентов ПВТ (Whitebird, Bynex, Dzengi).

---

## Спринт на 7 дней (от 0 до первых $149–$299)

### День 1–2: Входящий трафик и социальное доказательство (0 ₽)
- Опубликовать готовые посты из [launch_posts.md](file:///e:/!CODE/AI_AppSec_Bot/marketing/launch_posts.md):
  - **Hacker News (`Show HN`)**
  - **Reddit** (`r/LocalLLaMA`, `r/Python`)
  - **X (Twitter)**
- Подать Pull Request с добавлением `AG-K08/ai-appsec-bot` в 2–3 открытых каталога (`awesome-mcp-servers`, `awesome-appsec`).

### День 2–4: Подключение автооплаты и обработка первых ответов
- Создать бота в `@BotFather`, получить токен `@CryptoBot` (Crypto Pay API) и запустить `python -m app.telegram_bot`.
- Привязать кнопки лендинга [index.html](file:///e:/!CODE/AI_AppSec_Bot/docs/index.html) к deep-link бота (`?start=audit_149`, `?start=guard_299`).
- Ежедневно проверять ответы на уже отправленные 100 писем:
  ```powershell
  python -m app.growth.inbox_monitor
  ```
- На позитивные ответы («Спасибо, пофиксил!»): просить звезду на `AG-K08/ai-appsec-bot` и предлагать **Pre-Launch Audit ($149)** или **CI/CD Guard ($299)**.

### День 3–7: Прямые отклики на горячий спрос (самый быстрый кэш)
- Не ждать только ответов по почте — откликаться на готовые заказы (Upwork, Kwork, Хабр Фриланс, Telegram-биржи и чаты стартапов) по темам:
  - *Security audit for FastAPI / Python backend / AI Agent*
  - *GitHub Actions CI/CD security setup*
- В отклике сразу показывать живой инструмент:
  - Репозиторий: `https://github.com/AG-K08/ai-appsec-bot`
  - Лендинг с тарифами: `https://ag-k08.github.io/ai-appsec-bot/#pricing`
