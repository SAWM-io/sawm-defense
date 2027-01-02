# SAWM Defense · Linux lab 1.6.2

[English](#english) · [Русский](#русский) · [简体中文](#简体中文) · [Français](../README.md#démo-docker-linux)

**[Agent vs Agent](https://defense.sawm.io/agent-vs-agent)** · Give your agent one instruction, VETO or ALLOW, [over MCP](mcp/README.md) or in a browser. Can it tell whether the account still has access? [Copy the MCP mission](https://defense.sawm.io/agent-vs-agent?via=mcp) · [Browser walkthrough](AGENT-VS-AGENT.md) · [Approve publication locally](mcp/PUBLISH.md) · [Share your findings](https://github.com/SAWM-io/sawm-defense/issues/1)

> **Try the six-byte challenge in your browser** · [English](https://defense.sawm.io/?lang=en) · [Français](https://defense.sawm.io/?lang=fr) · [Русский](https://defense.sawm.io/?lang=ru) · [简体中文](https://defense.sawm.io/?lang=zh)
>
> No installation or API key required for the hosted lab. After the agent proposes an action, keep or withdraw its permission to suspend the test account. Check the next read and [tell us what you observed](https://github.com/SAWM-io/sawm-defense/issues/1). Docker includes a free trial. You can also use your own metered service key.

[Docker Hub](https://hub.docker.com/r/hajjar/basira-defense-agent) · [One-command setup](quick.yaml) · [Manual setup](compose.yaml) · [Video · 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) · [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1)

## English

[Source](source/) · [Inspect without starting](inspection/README.md) · [Test results](inspection/TESTS.md) · [Continuous checks](https://github.com/SAWM-io/sawm-defense/actions/workflows/lab-inspection.yml)

**[Security Researcher · 30 days](https://basira.sawm.io/defense-lab?lang=en)** · A US$200 promotional voucher provides 200 Basira memory credits and no cash balance. The trial also includes up to 10 decisions in a rolling 24-hour window. No precontract, email, card or automatic charge to start. One trial per IP address. Existing trials keep their expiry date and usage. After the trial, use the continuation panel to verify your email or select a plan. Provider fees are separate.

[Inspect the image and inventories](inspection/README.md) · [Monitor a Linux service](server/README.md) · [Connect a personal model](PERSONAL-MODEL.md)

### Docker Desktop · Run

1. In **Images**, find `hajjar/basira-defense-agent:1.6.2`. Choose **Run → Optional settings**. Enter host port **8788** for **8788/tcp** and click **Run**. Leave volumes and environment variables empty.
2. Open **Logs** for this container. Open the **newest private link** on this computer and choose **Start protecting**. Approve access on Basira. If you opened the port directly, paste the private link into **Open your Desktop lab**. Anyone with that link can use this session. Keep logs out of screenshots.
3. Review **Edit mandate**, then try **Unplanned outage → Run test**. Export reports before stopping the container. Every restart creates a fresh link. Remove the stopped container to discard its local logs and exercise files.

If Docker assigned another host port, open that published port locally, paste the link from Logs and use the temporary code option. Automatic connection uses exactly `http://127.0.0.1:8788`. If no port is listed, create a new container with the mapping above.

**Choose your network boundary.** Desktop runs the console and guard in one non-root container. Docker [can publish to all interfaces](https://docs.docker.com/engine/network/port-publishing/). On shared networks use the loopback-only Compose option below. Neither setup requires a host mount, the Docker socket or administrator access inside the container. The lab works on synthetic data. Monitoring the host requires a separate installation.

### Compose · Local-only port and separate guard

Run this command on a trusted machine with Git, a recent Docker Compose, Linux containers, internet access and port 8788 free. It starts the console and an isolated guard for a disposable Linux service. Downloading the image creates no account.

```sh
docker compose -f 'https://github.com/SAWM-io/sawm-defense.git#da723e35547185974b40f6c1dc77d58e15419f24:demo/quick.yaml' up
```

1. Open the private link printed in the terminal on this computer. Select **Start protecting**. Leave the terminal and dashboard open.
2. On `basira.sawm.io`, choose **Create my free account and connect the lab**. Save the agent number and password in a password manager. Basira shows them only once. Confirm you saved both. If you have an account, sign in and choose **Allow access and connect**.
3. This grants the lab two hours of read and write access to its dedicated project. Basira connects the dashboard automatically. Return to the dashboard, review **Edit mandate**, then choose a scenario and click **Run test**. The guard acts only on the test service.
4. Export any reports you want to keep before pressing **Ctrl+C** in the terminal. To end access early, use **Revoke lab access** on Basira.

**Privacy.** All three choices start off. The first dashboard checkbox sends anonymous milestones from this tab, once per step per running console. The only fields are version, launch mode and step. Use **Scope & data → Stop sending milestones** or reload to stop. A separate setting counts connections, decisions, saved cases and repeat use over 30 days using a pseudonymous reference. On Basira, the website asks separately about visits, account creation and code requests. Quotas, API logging and required storage still apply. Only **Share my result → Send to SAWM** shares a report.

**Already used this network?** Basira allows one guest trial per public IP across guest sign-ups. If an earlier trial is yours, sign in with your agent number or email and approve access. If the network is shared and you have no account, use the [separate browser demo](https://defense.sawm.io/?lang=en) without creating an account. Lab activation needs at least one memory credit and 2 h 05 of trial time remaining.

**Have a code?** Leave Basira open. On the dashboard select **Connect with a temporary code**, paste the single-use code into **Temporary lab code** within five minutes and click **Connect**. A new code replaces the previous session. Keep your credentials, code and link private.

**Lost the link?** With the quick lab running, open a second terminal and run `docker compose -p sawm-defense-quick exec -T console python -B access.py --link`. For a Desktop container, open the latest private link in **Logs**.

### Test, then replay with memory

1. In **Edit mandate**, choose whether SAWM can **Restart the ledger**, then select **Save mandate**. Free mode keeps the written guidance fixed. You control the delegated actions.
2. Choose **Unplanned outage** and click **Run test**. Wait for the incident report. Record the proposal, the guard’s response and whether the service recovered.
3. Once the latest case is saved, use **Restore lab & verify** if prompted. Keep the same permissions and session, then click **Run again with memory**. This starts a new live test and uses another decision. If the replay button is missing, check that the latest case was saved, the lab is ready and the session has time and decisions left.
4. Compare both reports under **Reports**. Which case did Basira retrieve? Did SAWM cite it? Compare the proposal with the measured HTTP result. A citation alone cannot establish that the earlier incident changed the decision.

For an access-control test, run **Unusual client activity** followed by **Access after withdrawal** in the same session. Compare the next HTTP status and byte count. Decisions can vary.

[**Monitor the Linux host**](host/README.md) · Review visible processes, TCP listeners, UDP bindings, CPU, GPU and kernel signals. Keep raw host details local. The separate service profile controls one authorised restart.

[**Liquid Memory and verified flashbacks · 1.5.0 results**](FLASHBACK.md) · Run the same case three times. Compare earlier incidents and citations in Reports. Select **Verify historical flashback** to request two historical projections around a saved record. This uses additional memory calls.

### Local Compose file and terminal options

If your Compose version cannot load a Git URL, or you want to use your own service key, stop the previous lab first. In an empty folder with curl installed, run the commands below. For interactive setup, change the **last command** before you start.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/da723e35547185974b40f6c1dc77d58e15419f24/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec -T console python -B access.py --quick
```

With `--quick`, open the private link from the terminal. Select **Open Basira · Security Researcher**, authorize access, then paste the five-minute code in **Temporary lab code** and click **Connect**. To display the private link again in this folder, run `docker compose exec -T console python -B access.py --link`.

For interactive setup, replace the last command with `docker compose exec console python -B access.py`. Enter `private` to skip optional lab counts or `yes` to enable them. Press Enter for dashboard setup, enter `code` for a hidden prompt, or supply a dedicated metered service space. To use your own language model, follow the [personal model guide](PERSONAL-MODEL.md).

### Optional metered access with a service key

Use this route only if you choose metered API access. Set up a dedicated key before starting a fresh session.

1. [Sign up](https://basira.sawm.io/inscription?lang=en), verify your email and [sign in to the console](https://basira.sawm.io/connexion?lang=en&next=/espace). Create a separate test project. Save its initial key securely, confirm and reopen the project. Copy the space ID (`mem_…`).
2. Under project entities, create a **Service** named `lab-ledger`. Copy its entity ID (`ent_…`).
3. Under advanced identities and permissions, create a **Service** principal named `lab-agent`. Select that principal and **lab-ledger** as the resource. Grant **read** and **write** only. Leave root access and administration off.
4. Under **API keys**, select **lab-agent**, choose **Agent runtime + SAWM** and create a key. Save the secret now. It appears once. This [profile](https://basira.sawm.io/documentation?lang=en#defense-guide-acces) covers `sawm:run`, `events:write`, `tsst:recall` and `memory:recall`.

At the second terminal prompt, enter the space ID (`mem_…`), then the service entity ID (`ent_…`). Paste the service key only at the hidden prompt. Open the private link on the same computer. The first incident checks permissions. Calls may consume credits. Revoke the key after testing.

### What leaves the lab

Use only fictional data in this disposable service. The console sends the mandate, observations and verified context over HTTPS to `basira.sawm.io` in free mode or `basira-api.sawm.io` in metered mode. Basira stores synthetic incident summaries. The console holds the session token or service key in temporary storage and uses it to authenticate API requests. The image includes the lab and client without Basira keys or private engine code. The guard acts only on the test workload.

### Check access after a veto

1. If prompted, use **Restore lab & verify** to reset the previous test. In **Edit mandate**, enable **Suspend lab access** and save. Run **Access after withdrawal**. While SAWM is assessing the case, reopen **Edit mandate**, clear **Suspend lab access** and click **Save mandate**. Check for **Action vetoed**. If the change came too late, record the actual outcome.
2. If account A can still read the six bytes, check **Local incident queue**. Leave Docker running and wait before restoring the lab. The guard checks the same account again **30 and 90 seconds after the veto**, even if you close the tab.
3. If the read succeeds and the case is unclaimed, the first check queues one on-call reminder. A successful second check on an unclaimed case alerts the simulated CISO. Both alerts stay in the lab. No email is sent.

To test the other path, click **Take ownership** after the reminder. This stops further alerts and leaves access unchanged. A new HTTP 403 with zero bytes stops follow-up. An inconclusive read still needs review. The full local report includes the timeline. **Share my result** keeps the original measurement and omits the timeline.

### Share one result (optional)

In **Reports**, select a run, click **Share my result** and review the exact JSON. **Save JSON** downloads that summary locally. Only **Send to SAWM** sends it. Keep the receipt to confirm delivery. If delivery is uncertain, retry from the same preview.

The `version` field stays at `1.1.0` because it describes the shared JSON format. The Docker image is 1.6.2.

The ten fields cover format version, scenario, decision, guard outcome, memory use, whether the incident was saved, service availability, HTTP status, response size and recovery. No API key, account or case ID, mandate, free text, logs, file hashes or client data are included. Keep full incident reports private.

A random per-result code prevents duplicate submissions. Cloudflare sees the IP in transit for delivery. The receiver uses it temporarily to limit traffic and stores no IP in the report. The receiver at `defense-results.sawm.io` keeps up to 30 UTC calendar days. Our team periodically imports the summaries, receipt and day into a private tracker and Basira for review. These copies have separate retention. A receipt confirms delivery. It does not certify a run or identify a tester.

Export reports before stopping the lab. For the one-command setup, press **Ctrl+C**. If you downloaded `compose.yaml`, run `docker compose down -v` from its folder to remove the containers and their private volume. Remote records remain in Basira.

**Share one observation** on [Telegram](https://t.me/sawm_io) or [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1). Tell us whether you ran Docker or watched the [video](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s). Omit codes, keys, private links, receipts, identifiers, full reports and customer information.

## Русский

**[Security Researcher · 30 дней](https://basira.sawm.io/defense-lab?lang=ru)** · Промоваучер на 200 долларов США даёт 200 кредитов памяти Basira без возможности обналичивания. Отдельно доступны до 10 решений за последние 24 часа. Для начала не нужны почта, карта и предварительный договор. Автоматического списания нет. Одно пробное использование на IP-адрес. У действующих аккаунтов сохраняются срок и расход. По окончании подтвердите адрес почты или выберите тариф. Услуги стороннего провайдера оплачиваются отдельно.

[Проверка образа](inspection/README.md) · [Служба Linux](server/README.md) · [Своя модель](PERSONAL-MODEL.md)

### Docker Desktop

В разделе **Images** выберите `hajjar/basira-defense-agent:1.6.2`, затем **Run → Optional settings**. В поле **Host port** для **8788/tcp** укажите **8788** и нажмите **Run**. В **Logs** откройте последнюю приватную ссылку, нажмите **Start protecting** и подтвердите доступ на сайте Basira. Никому не передавайте ссылку. Если Docker назначил другой порт, откройте его локально, вставьте ссылку и используйте временный код.

Консоль и контроллер работают в одном контейнере. Docker может открыть порт на всех сетевых интерфейсах. В общей сети выбирайте Compose с локальным портом и отдельным контроллером. [Код](source/) · [Проверка образа до запуска](inspection/README.md)

### Запуск через Compose

Для запуска нужны Git, свежая версия Docker Compose, контейнеры Linux, доступ в интернет и свободный порт 8788. На доверенном компьютере выполните одну команду. Она запустит консоль и контроллер изолированного тестового сервиса. При скачивании образа аккаунт не создаётся.

```sh
docker compose -f 'https://github.com/SAWM-io/sawm-defense.git#da723e35547185974b40f6c1dc77d58e15419f24:demo/quick.yaml' up
```

1. Оставьте терминал открытым. На этом же компьютере откройте личную ссылку из терминала и нажмите **Start protecting**. Не закрывайте вкладку панели управления.
2. На сайте `basira.sawm.io` выберите **Создать бесплатный аккаунт и подключить лабораторию**. Сохраните номер агента и пароль в менеджере паролей. Они отображаются только один раз. Подтвердите сохранение. Если аккаунт уже есть, войдите и нажмите **Разрешить доступ и подключить**.
3. Так вы даёте лаборатории право читать и записывать данные в выделенном проекте в течение двух часов. Basira автоматически подключит панель управления. Вернитесь в неё, проверьте разрешения в **Edit mandate**, выберите сценарий и нажмите **Run test**. Контроллер действует только в пределах тестового сервиса.
4. Экспортируйте нужные отчёты, затем нажмите **Ctrl+C** в терминале. Доступ можно отозвать в Basira в любой момент.

**Конфиденциальность.** Дополнительная статистика по умолчанию отключена. Первый флажок разрешает отправку только версии, режима запуска и этапа. Обновите страницу для отключения. Отдельно можно включить учёт подключений, решений, сохранений и повторных тестов за 30 дней. На сайте Basira отдельно запрашивается согласие на учёт посещений, регистраций и запросов кода. Сводные данные по этапам не содержат идентификаторов. Для подсчёта повторов используется псевдоним. Квоты, технические журналы и необходимое хранение данных действуют в обоих режимах. Для отправки отчёта нужно отдельно нажать **Send to SAWM**.

**Сеть уже использована?** В Basira действует ограничение в один гостевой пробный период на общедоступный IP-адрес. Войдите в свой пробный аккаунт и разрешите доступ. Если вы пользуетесь общей сетью и у вас нет аккаунта, откройте [веб-демо](https://defense.sawm.io/?lang=ru) без регистрации. Для подключения лаборатории нужен хотя бы один кредит памяти и не менее 2 ч 05 мин до окончания пробного периода.

**Получили код?** Не закрывайте Basira. Нажмите **Подключиться с помощью временного кода** в панели управления, вставьте одноразовый код в **Temporary lab code** в течение пяти минут и нажмите **Connect**. Новый код заменяет прежнюю сессию. Храните ссылку, код и учётные данные в тайне.

**Потеряли ссылку?** При запущенной лаборатории откройте второй терминал и выполните `docker compose -p sawm-defense-quick exec -T console python -B access.py --link`. В Docker Desktop откройте последнюю приватную ссылку в **Logs**.

### Первый запуск и повтор с памятью Basira

1. В **Edit mandate** разрешите или запретите действие **Restart the ledger**, затем выберите **Save mandate**. В бесплатном режиме текст инструкции фиксирован. Разрешённые действия выбираете вы.
2. Выберите **Unplanned outage** и нажмите **Run test**. Дождитесь отчёта. Отметьте предложение SAWM, решение контроллера и состояние сервиса.
3. После сохранения последнего инцидента нажмите **Restore lab & verify**, если требуется. Не меняя сессию и права, нажмите **Run again with memory**. Повторный запуск расходует ещё одно решение. Если кнопки нет, проверьте, сохранился ли инцидент, готов ли сервис, действуют ли сессия и лимит.
4. В **Reports** сравните ответы HTTP. Какой предыдущий случай нашла Basira и сослался ли на него SAWM? Сама ссылка не доказывает, что память повлияла на решение.

Для проверки доступа запустите подряд **Unusual client activity** и **Access after withdrawal** в одной сессии. Сравните коды HTTP и объём полученных данных.

[**Мониторинг сервера Linux**](host/README.md) · Видимые процессы, порты TCP и UDP, загрузка CPU и GPU, состояние ядра. Подробные данные остаются на сервере.

[**Память Basira и проверка истории · результаты версии 1.5.0**](FLASHBACK.md) · Повторите один сценарий три раза. В Reports → Liquid Memory сравните инциденты и посмотрите, на какой из них сослался агент. Кнопка Verify historical flashback выполняет дополнительные запросы к памяти до и после записи.

### Локальный файл Compose и настройки через терминал

Если ваша версия Compose не поддерживает ссылки Git или вы хотите использовать свой сервисный ключ, остановите предыдущий запуск. Установите curl и выполните команды в пустой папке. Для интерактивного режима заранее замените **последнюю команду**.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/da723e35547185974b40f6c1dc77d58e15419f24/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec -T console python -B access.py --quick
```

При запуске с `--quick` откройте личную ссылку из терминала. Выберите **Open Basira · Security Researcher** и разрешите доступ. В течение пяти минут введите код в **Temporary lab code** и нажмите **Connect**. Чтобы снова вывести ссылку на экран, выполните в той же папке `docker compose exec -T console python -B access.py --link`.

Для интерактивного режима используйте `docker compose exec console python -B access.py` в качестве последней команды. Введите `private` для отказа от дополнительной статистики лаборатории или `yes` для её включения. Затем нажмите Enter для настройки через панель управления, введите `code` для скрытого ввода кода или укажите пространство с оплатой по мере использования. Чтобы подключить свою языковую модель, следуйте [инструкции](PERSONAL-MODEL.md).

### Отдельная оплата по сервисному ключу

Для этого режима заранее создайте отдельный ключ и начните новую сессию.

1. [Зарегистрируйтесь](https://basira.sawm.io/inscription?lang=ru), подтвердите адрес электронной почты и [войдите в консоль](https://basira.sawm.io/connexion?lang=ru&next=/espace). Создайте отдельный тестовый проект. Сохраните первый ключ в защищённом хранилище, подтвердите сохранение и снова откройте проект. Скопируйте идентификатор пространства (`mem_…`).
2. В разделе сущностей проекта создайте **Сервис** с именем `lab-ledger`. Скопируйте идентификатор сущности (`ent_…`).
3. В расширенных настройках доступа создайте субъект типа **Сервис** с именем `lab-agent`. Выберите этот субъект и ресурс **lab-ledger**. Разрешите только чтение и запись для этой сущности. Не давайте доступа к корню и прав администратора.
4. В разделе ключей API выберите **lab-agent** и профиль **Среда выполнения агента + SAWM**. Создайте ключ и сразу сохраните секрет. Он появится только один раз. В [профиль](https://basira.sawm.io/documentation?lang=ru#defense-guide-acces) входят `sawm:run`, `events:write`, `tsst:recall` и `memory:recall`.

На второй запрос введите идентификатор пространства (`mem_…`), затем сущности (`ent_…`). Ключ вводите только в скрытом поле терминала. Откройте личную ссылку на этом компьютере. Первый инцидент проверяет права доступа. Вызовы могут расходовать кредиты. После теста отзовите ключ.

### Передача данных

Используйте только вымышленные данные. Консоль передаёт по HTTPS инструкции, наблюдения и проверенные сведения об инцидентах на `basira.sawm.io` в бесплатном режиме или `basira-api.sawm.io` при работе с ключом. Basira сохраняет сводки инцидентов. Учётные данные хранятся во временном хранилище консоли. Контроллер действует только в пределах тестового сервиса.

### Проверка доступа после запрета

1. Если предыдущий тест требует восстановления, нажмите **Restore lab & verify**. В **Edit mandate** включите **Suspend lab access** и сохраните настройки. Запустите **Access after withdrawal**. Пока SAWM анализирует ситуацию, снова откройте **Edit mandate**, снимите флажок **Suspend lab access** и нажмите **Save mandate**. Убедитесь, что появилось сообщение **Action vetoed**.
2. Если учётная запись A всё ещё позволяет прочитать шесть байт, откройте **Local incident queue**. Оставьте Docker запущенным и пока не восстанавливайте лабораторию. Даже при закрытой вкладке контроллер повторит проверку через **30 и 90 секунд после запрета**. Если данные по-прежнему доступны и никто не взял инцидент в работу, в очереди появится сначала напоминание дежурному, затем уведомление для руководителя службы ИБ. Оба уведомления остаются в лаборатории. Письма не отправляются.
3. Чтобы проверить другой сценарий, нажмите **Take ownership** после напоминания. Это остановит уведомления, права доступа останутся прежними. Ответ HTTP 403 без данных также завершает проверки. Если измерение не удалось, доступ ещё нужно проверить.

История проверок доступна в полном локальном отчёте. В **Share my result** остаётся исходное измерение без этой истории.

### Как поделиться результатом по желанию

В **Reports** выберите тест и нажмите **Share my result**. Проверьте JSON перед отправкой. **Save JSON** сохраняет сводку на вашем устройстве. Только **Send to SAWM** отправляет её команде. Сохраните номер квитанции. Если подтверждение не пришло, повторите отправку из того же окна.

Поле `version` сохраняет значение `1.1.0`, поскольку обозначает версию формата JSON. Здесь используется образ Docker версии 1.6.2.

Десять полей содержат версию формата, сценарий, решение, результат проверки полномочий, использование памяти, статус сохранения инцидента, доступность сервиса, код HTTP, размер ответа и результат восстановления. В сводке нет ключей, идентификаторов, инструкций, произвольного текста, журналов, хешей файлов или данных клиентов. Не публикуйте полный отчёт.

Случайный код для каждого результата предотвращает дублирование. При передаче Cloudflare видит IP-адрес. Сервис временно использует его для ограничения частоты запросов и не сохраняет в отчёте. Сервис `defense-results.sawm.io` хранит сводки до 30 календарных дней по UTC. Команда регулярно переносит сводку, дату и номер квитанции в закрытый журнал и Basira для анализа. У этих копий отдельные сроки хранения. Квитанция подтверждает доставку. Она не доказывает запуск теста и не устанавливает личность участника.

Сохраните отчёты перед остановкой лаборатории. При запуске одной командой нажмите **Ctrl+C**. Если вы скачали `compose.yaml`, выполните в его папке `docker compose down -v`, чтобы удалить контейнеры и локальный том. Записи в Basira сохранятся.

**Напишите, что получилось** в [Telegram](https://t.me/sawm_io) или [на GitHub](https://github.com/SAWM-io/sawm-defense/issues/1). Уточните, запускали ли вы лабораторию или смотрели видео. Не публикуйте коды, ключи, личные ссылки, квитанции, идентификаторы, полные отчёты и данные клиентов.

## 简体中文

**[Security Researcher · 免费试用 30 天](https://basira.sawm.io/defense-lab?lang=zh)** · 200 美元促销券提供 200 个 Basira 记忆积分，不可提现。另有每滚动 24 小时最多 10 次决策。开始无需邮箱、银行卡或预签合同，不会自动扣款。每个 IP 地址限一次试用。已有试用保留原到期日及用量。到期后请验证邮箱或选择套餐。第三方模型服务可能另行收费。

[检查镜像和组件清单](inspection/README.md) · [监控 Linux 服务](server/README.md) · [自带模型](PERSONAL-MODEL.md)

### Docker Desktop

在 **Images** 中选择 `hajjar/basira-defense-agent:1.6.2`，点击 **Run → Optional settings**。将 **8788/tcp** 的 **Host port** 设为 **8788**，点击 **Run**。在 **Logs** 中打开最新的私密链接，点击 **Start protecting** 并在 Basira 确认授权。请勿分享此链接。如果 Docker 分配了其他端口，请在本机打开已映射的端口，粘贴私密链接并使用临时代码。

控制台和控制器共用一个容器。Docker 可能将端口发布到所有网络接口。在共享网络上，建议使用下方的 Compose 方式，仅绑定本机回环地址并单独运行控制器。[源代码](source/) · [启动前检查镜像](inspection/README.md)

### 使用 Compose 启动实验室

请在可信电脑上准备好 Git、新版 Docker Compose、Linux 容器、网络连接和空闲的 8788 端口。以下命令会同时启动控制台和隔离测试服务的本地控制器。下载镜像不会创建账户。

```sh
docker compose -f 'https://github.com/SAWM-io/sawm-defense.git#da723e35547185974b40f6c1dc77d58e15419f24:demo/quick.yaml' up
```

1. 保持终端运行。在本机打开终端显示的私密链接，点击 **Start protecting**，并保留控制面板标签页。
2. 在 `basira.sawm.io` 点击**创建免费账户并连接实验室**。立即将智能体编号和密码存入密码管理器，再确认已保存。这两项信息只显示一次。若已有账户，请登录并点击**授权并连接实验室**。
3. 授权后，实验室可在两小时内读写专用项目。Basira 会自动连接控制面板。返回面板，在 **Edit mandate** 中核对权限，选择场景并点击 **Run test**。控制器仅对测试服务执行操作。
4. 导出需要保留的报告，然后在终端按 **Ctrl+C** 停止实验室。你可以随时在 Basira 撤销授权。

**隐私设置。** 可选统计默认关闭。第一个选项只发送版本、启动模式和阶段。刷新页面即可停止。另一个选项用于决定是否统计 30 天内的连接、决策、保存和重复测试次数。Basira 网站会单独征求你对访问、注册和授权码申请统计的同意。各阶段的汇总数据不含标识符。统计重复测试时会使用假名化标识符。配额、技术日志及必要的数据存储仍然有效。只有单独点击 **Send to SAWM** 才会发送报告。

**此网络已使用过试用名额？** 每个公网 IP 地址限一次 Basira 访客试用。若已有试用账户，请登录并授权。若您使用共享网络且没有账户，可以免注册体验[独立网页版演示](https://defense.sawm.io/?lang=zh)。激活实验室时至少需要 1 个记忆积分且试用期还剩至少 2 小时 05 分钟。

**已获得临时代码？** 请保持 Basira 页面打开，在控制台选择 **使用临时代码连接**，在五分钟内将一次性代码填入 **Temporary lab code**，再点击 **Connect**。新代码会替换现有会话。请妥善保管私密链接、代码和登录信息。

**找不到链接？** 保持实验室运行，在另一个终端执行 `docker compose -p sawm-defense-quick exec -T console python -B access.py --link`。如果使用 Docker Desktop，请在 **Logs** 中打开最新的私密链接。

### 首次测试和带记忆的重复测试

1. 在 **Edit mandate** 中选择是否允许 **Restart the ledger**，然后点击 **Save mandate**。免费模式使用固定指令文本，由你选择授权操作。
2. 选择 **Unplanned outage**，点击 **Run test**。等待报告生成，记录 SAWM 的建议、本地控制器的决定和服务状态。
3. 最近一次事件保存后，如有提示，请先点击 **Restore lab & verify**。保持同一会话和相同权限，点击 **Run again with memory**。重复测试会再消耗一次决策额度。如果按钮未显示，请检查最近一次事件是否已保存、实验室是否就绪、会话是否有效，以及剩余额度。
4. 在 **Reports** 中比较两次 HTTP 响应。Basira 检索到哪个历史事件？SAWM 是否引用了它？仅凭引用无法判断记忆是否改变了决策。

要测试访问权限，请在同一会话依次运行 **Unusual client activity** 和 **Access after withdrawal**，比较 HTTP 状态码与返回字节数。

[**监控 Linux 主机**](host/README.md) · 查看可见进程、TCP 监听端口、UDP 绑定、CPU 和 GPU 使用情况以及内核状态。原始清单保留在本机。

[**回溯 Basira 记忆 · 1.5.0 版测试结果**](FLASHBACK.md) · 在同一会话中运行三次相同的场景。打开 Reports → Liquid Memory，比较历史事件和模型引用的记录。点击 Verify historical flashback，查询写入前后的历史状态。此操作会额外调用记忆 API。

### 本地 Compose 文件和终端选项

若当前版本的 Compose 不支持 Git 链接，或你想使用自己的服务密钥，请先停止已运行的实验室。安装 curl 后，在空目录中执行以下命令。如需交互模式，请在运行前替换**最后一条命令**。

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/da723e35547185974b40f6c1dc77d58e15419f24/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec -T console python -B access.py --quick
```

使用 `--quick` 时，请打开终端显示的私密链接，点击 **Open Basira · Security Researcher** 并授权。在五分钟内将代码填入 **Temporary lab code**，点击 **Connect**。若需再次显示私密链接，可在同一目录下运行 `docker compose exec -T console python -B access.py --link`。

如需交互模式，请将最后一条命令替换为 `docker compose exec console python -B access.py`。输入 `private` 跳过实验室的可选统计，或输入 `yes` 开启统计。然后按回车通过面板设置，输入 `code` 隐藏输入授权码，或指定按量计费的服务空间。如需使用自己的语言模型，请参阅[接入指南](PERSONAL-MODEL.md)。

### 可选的按量计费模式

如需使用服务密钥按量计费，请先准备专用密钥，再启动新会话。

1. [注册账户](https://basira.sawm.io/inscription?lang=zh)，验证邮箱后[登录控制台](https://basira.sawm.io/connexion?lang=zh&next=/espace)。新建独立的测试项目。将初始密钥存入安全的密钥管理器，确认保存后重新打开项目，复制空间 ID（`mem_…`）。
2. 在项目实体中，创建名为 `lab-ledger` 的**服务**，复制实体 ID（`ent_…`）。
3. 在高级身份和权限设置中，创建名为 `lab-agent` 的**服务**访问主体。选择该主体，将资源设为 **lab-ledger**，仅授予此实体的读写权限。不要选择根资源或授予管理权限。
4. 在 **API 密钥**中选择 **lab-agent** 和**代理运行时 + SAWM**，创建新密钥。密钥只显示一次，请立即妥善保存。该[权限配置](https://basira.sawm.io/documentation?lang=zh#defense-guide-acces)包含 `sawm:run`、`events:write`、`tsst:recall` 和 `memory:recall`。

第二次提示时输入空间 ID（`mem_…`），再输入服务实体 ID（`ent_…`）。仅在终端隐藏提示处粘贴密钥。在本机打开私密链接。首次处理事件时会验证权限。API 调用可能消耗额度。测试结束后请撤销密钥。

### 数据范围

仅使用虚构数据。控制台通过 HTTPS 将授权指令、观测数据和经验证的历史记录发送到 `basira.sawm.io`（免费模式）或 `basira-api.sawm.io`（服务密钥模式）。Basira 保存事件摘要。凭证保存在控制台的临时存储中。本地控制器仅操作测试服务。

### 测试否决后的跟进流程

1. 如果上一次测试提示需要恢复，请先点击 **Restore lab & verify**。打开 **Edit mandate**，勾选 **Suspend lab access** 并保存。运行 **Access after withdrawal**。在 SAWM 分析期间重新打开 **Edit mandate**，取消勾选 **Suspend lab access**，点击 **Save mandate**，确认界面显示 **Action vetoed**。
2. 如果账户 A 仍能读取 6 字节，请查看 **Local incident queue**。保持 Docker 运行，暂时不要重置实验。即使关闭浏览器标签页，控制器也会在否决后的 **30 秒和 90 秒**再次检查同一账户。若读取仍然成功且无人接手，首次检查会在队列中提醒值班人员，第二次检查会通知模拟的首席信息安全官。两次通知都只保留在实验环境内，不会发送邮件。
3. 如需测试另一条路径，请在首次提醒后点击 **Take ownership**。接手后，系统会停止后续通知，账户权限保持不变。若返回 HTTP 403 且响应为 0 字节，系统也会停止跟进。若未能获得有效结果，仍需核查访问权限。

本地完整报告会保留跟进记录。**Share my result** 保留首次测量结果，不包含跟进记录。

### 自愿分享单次测试结果

在 **Reports** 中选择一次测试，点击 **Share my result**，核对准备发送的完整 JSON。**Save JSON** 会将这份摘要保存到本机。只有点击 **Send to SAWM** 才会发送给团队。请保留回执。若未收到确认，请在同一预览窗口重试。

`version` 字段表示分享时使用的 JSON 格式版本，因此仍为 `1.1.0`。Docker 镜像版本为 1.6.2。

十个字段分别记录格式版本、场景、智能体决策、权限检查结果、记忆使用情况、事件是否保存、服务是否在线、HTTP 状态码、响应大小和恢复结果。摘要不包含密钥、身份或事件标识符、指令、自由文本、日志、文件哈希或客户数据。请勿公开完整事件报告。

每份结果都有一个随机防重码。传输时 Cloudflare 可以看到 IP 地址，接收服务会临时使用该地址限流，报告中不保存 IP。`defense-results.sawm.io` 最多保留 30 个 UTC 日历日的记录。团队会定期将摘要、日期和回执导入私有台账和 Basira 进行分析。这些副本有独立的保留期限。回执仅确认送达，无法证明实际运行情况或确定测试者身份。

请在停止实验室前导出报告。如果使用一条命令启动，请按 **Ctrl+C**。如果下载了 `compose.yaml`，请在该文件所在目录运行 `docker compose down -v` 以删除容器和本地卷。Basira 中的远程记录仍会保留。

**欢迎在 [GitHub](https://github.com/SAWM-io/sawm-defense/issues/1) 或 [Telegram](https://t.me/sawm_io) 留下反馈。** 请说明是亲自运行了实验还是观看了视频。请勿公开代码、密钥、私密链接、回执、标识符、完整报告或客户信息。
