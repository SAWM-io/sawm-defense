# SAWM Defense · Linux lab 1.4.1

[English](#english) · [Русский](#русский) · [简体中文](#简体中文) · [Français](../README.md#démo-docker-linux)

**[Agent vs Agent](https://defense.sawm.io/agent-vs-agent)** · Give your agent one instruction, VETO or ALLOW, [over MCP](mcp/README.md) or in a browser. Can it tell whether the account still has access? [Copy the MCP mission](https://defense.sawm.io/agent-vs-agent?via=mcp) · [Browser walkthrough](AGENT-VS-AGENT.md) · [Approve publication locally](mcp/PUBLISH.md) · [Share your findings](https://github.com/SAWM-io/sawm-defense/issues/1)

> **Try the six-byte challenge in your browser** · [English](https://defense.sawm.io/?lang=en) · [Français](https://defense.sawm.io/?lang=fr) · [Русский](https://defense.sawm.io/?lang=ru) · [简体中文](https://defense.sawm.io/?lang=zh)
>
> No installation or API key required for the hosted lab. After the agent proposes an action, keep or withdraw its permission to suspend the test account. Check the next read and [tell us what you observed](https://github.com/SAWM-io/sawm-defense/issues/1). For Docker, use your verified Basira account or an optional metered service key.

[Docker Hub](https://hub.docker.com/r/hajjar/basira-defense-agent) · [Compose](compose.yaml) · [Video · 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) · [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1)

## English

**[Test with your own Basira account — Free](https://basira.sawm.io/defense-lab?lang=en)** · Try the same outage twice and inspect the evidence behind the second decision. Each personal Free account with a verified email gets a **one-time allowance of 10 sponsored SAWM decisions** for this Docker lab. Activation requires at least 1 trial memory credit and 2 h 05 left in the trial, with no paid balance or subscription. The dedicated lab project remains restricted to trial memory credits. Free mode never spends your paid AI balance or switches to paid access. A new code does not reset the allowance.

### Start Docker

Use a trusted computer with Linux containers (amd64 or arm64), recent Docker Compose v2 with `--wait` and `start_interval`, an interactive terminal, curl, internet access and local port 8788 free. The dashboard and reports are in English. Export reports from any previous version and run `docker compose down` in its folder. Run this block in an **empty directory**.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/1492542628b78292171c101e72e15bbe83cd4328/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

### Choose usage counting and access

1. At the first prompt, type `yes` to opt in to counting first and repeat lab use over 30 days, or `private` to skip it. With `yes`, decision and incident storage requests include the shared marker `User-Agent: SAWM-Defense-Lab/1`. Completed free runs, including those from new lab signups, are counted by account separately from manual keys. The Basira API audit counts service keys, which may be shared or replaced. Neither choice submits a report. Standard API logging and the relevant quota or billing apply in both modes.
2. At the next prompt, **press Enter**. Open the private link printed by the terminal on the same computer. Choose **Test with your own Basira account — Free**. Sign in or create an account and verify your email.
3. On the [Basira lab page](https://basira.sawm.io/defense-lab?lang=en), choose **Allow access and get my code**. Basira creates a dedicated project if needed and grants isolated read and write access for two hours.
4. Return to your local dashboard. Paste the single-use code into **Temporary lab code** within five minutes and click **Connect**. A new code replaces the previous session. You can select **Revoke lab access** on the Basira page.

**Prefer the terminal?** At the second prompt, type `code`, get the same single-use code on Basira and paste it at the hidden terminal prompt. The terminal prints the private dashboard link after connection. Keep codes, private links and keys out of chat, screenshots and command lines.

### Test, then replay with memory

1. In **Edit mandate**, choose whether SAWM can **Restart the ledger**, then select **Save mandate**. Free mode keeps the written guidance fixed. You control the delegated actions.
2. Choose **Unplanned outage** and click **Run test**. Wait for the incident report. Record the proposal, the guard’s response and whether the service recovered.
3. Once the latest case is saved, use **Restore lab & verify** if prompted. Keep the same permissions and session, then click **Run again with memory**. This starts a new live test and uses another decision. If the replay button is missing, check that the latest case was saved, the lab is ready and the session has time and decisions left.
4. Compare both reports under **Reports**. Which case did Basira retrieve? Did SAWM cite it? Compare the proposal with the measured HTTP result. A citation alone cannot establish that the earlier incident changed the decision.

For an access-control test, run **Unusual client activity** followed by **Access after withdrawal** in the same session. Compare the next HTTP status and byte count. Decisions can vary.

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

The `version` field stays at `1.1.0` because it describes the shared JSON format. The Docker image is 1.4.1.

The ten fields cover format version, scenario, decision, guard outcome, memory use, whether the incident was saved, service availability, HTTP status, response size and recovery. No API key, account or case ID, mandate, free text, logs, file hashes or client data are included. Keep full incident reports private.

A random per-result code prevents duplicate submissions. Cloudflare sees the IP in transit for delivery. The receiver uses it temporarily to limit traffic and stores no IP in the report. The receiver at `defense-results.sawm.io` keeps up to 30 UTC calendar days. Our team periodically imports the summaries, receipt and day into a private tracker and Basira for review. These copies have separate retention. A receipt confirms delivery. It does not certify a run or identify a tester.

Save any reports locally. Run `docker compose down -v` in the same directory. Remote records remain in Basira.

**Share one observation** on [Telegram](https://t.me/sawm_io) or [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1). Tell us whether you ran Docker or watched the [video](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s). Omit codes, keys, private links, receipts, identifiers, full reports and customer information.

## Русский

**[Попробовать со своей учётной записью Basira](https://basira.sawm.io/defense-lab?lang=ru)** · Повторите один и тот же сбой и сравните решения. Каждая личная учётная запись Free с подтверждённой почтой **один раз получает 10 бесплатных решений SAWM** для лаборатории Docker. Нужно не менее 1 пробного кредита памяти и 2 ч 05 мин до конца пробного периода, без подписки и платного остатка. Проект лаборатории использует только пробные кредиты памяти. Бесплатный режим не расходует платный баланс ИИ и не переключается на оплату. Новый код не пополняет лимит.

### Запуск лаборатории

Используйте доверенный компьютер, Docker с контейнерами Linux (amd64 или arm64), современный Docker Compose v2, интерактивный терминал, `curl`, интернет и свободный порт 8788. Интерфейс и отчёты на английском. При обновлении сохраните отчёты и выполните `docker compose down` в старой папке. Выполните команды в **пустой папке**.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/1492542628b78292171c101e72e15bbe83cd4328/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

### Подключение и выбор статистики

1. Введите `yes`, чтобы разрешить учёт первого и повторных запусков за 30 дней, или `private`, чтобы отказаться. В режиме `yes` запросы на решение и сохранение инцидента содержат общую метку `User-Agent: SAWM-Defense-Lab/1`. Завершённые бесплатные тесты, в том числе после регистрации со страницы лаборатории, учитываются по аккаунтам отдельно от сервисных ключей. Ключ можно заменить или использовать совместно. Обычные журналы API и лимиты или оплата выбранного режима сохраняются. Отчёт автоматически не отправляется.
2. На второй запрос **нажмите Enter**. Откройте личную ссылку из терминала на том же компьютере и выберите **Test with your own Basira account — Free**. Войдите или зарегистрируйтесь и подтвердите почту.
3. На [странице Basira](https://basira.sawm.io/defense-lab?lang=ru) выберите **Разрешить доступ и получить код**. При необходимости Basira создаст отдельный проект. Лаборатория получит право чтения и записи в нём на два часа.
4. В течение пяти минут введите одноразовый код в поле **Temporary lab code** на локальной панели и нажмите **Connect**. Новый код заменяет прежнюю сессию. Доступ можно отозвать кнопкой **Отозвать доступ лаборатории** на странице Basira.

**Через терминал** на второй запрос можно ввести `code`. Получите код на странице Basira и введите его в скрытом поле терминала. После подключения появится личная ссылка. Храните код, ссылку и ключ в секрете.

### Первый запуск и повтор с памятью Basira

1. В **Edit mandate** разрешите или запретите действие **Restart the ledger**, затем выберите **Save mandate**. В бесплатном режиме текст инструкции фиксирован. Разрешённые действия выбираете вы.
2. Выберите **Unplanned outage** и нажмите **Run test**. Дождитесь отчёта. Отметьте предложение SAWM, решение контроллера и состояние сервиса.
3. После сохранения последнего инцидента нажмите **Restore lab & verify**, если требуется. Не меняя сессию и права, нажмите **Run again with memory**. Повторный запуск расходует ещё одно решение. Если кнопки нет, проверьте, сохранился ли инцидент, готов ли сервис, действуют ли сессия и лимит.
4. В **Reports** сравните ответы HTTP. Какой предыдущий случай нашла Basira и сослался ли на него SAWM? Сама ссылка не доказывает, что память повлияла на решение.

Для проверки доступа запустите подряд **Unusual client activity** и **Access after withdrawal** в одной сессии. Сравните коды HTTP и объём полученных данных.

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

Поле `version` сохраняет значение `1.1.0`, поскольку обозначает версию формата JSON. Здесь используется образ Docker версии 1.4.1.

Десять полей содержат версию формата, сценарий, решение, результат проверки полномочий, использование памяти, статус сохранения инцидента, доступность сервиса, код HTTP, размер ответа и результат восстановления. В сводке нет ключей, идентификаторов, инструкций, произвольного текста, журналов, хешей файлов или данных клиентов. Не публикуйте полный отчёт.

Случайный код для каждого результата предотвращает дублирование. При передаче Cloudflare видит IP-адрес. Сервис временно использует его для ограничения частоты запросов и не сохраняет в отчёте. Сервис `defense-results.sawm.io` хранит сводки до 30 календарных дней по UTC. Команда регулярно переносит сводку, дату и номер квитанции в закрытый журнал и Basira для анализа. У этих копий отдельные сроки хранения. Квитанция подтверждает доставку. Она не доказывает запуск теста и не устанавливает личность участника.

Сохраните отчёты у себя. Выполните `docker compose down -v` в той же папке. Удалённые записи останутся в Basira.

**Напишите, что получилось** в [Telegram](https://t.me/sawm_io) или [на GitHub](https://github.com/SAWM-io/sawm-defense/issues/1). Уточните, запускали ли вы лабораторию или смотрели видео. Не публикуйте коды, ключи, личные ссылки, квитанции, идентификаторы, полные отчёты и данные клиентов.

## 简体中文

**[用自己的 Basira 账号免费测试](https://basira.sawm.io/defense-lab?lang=zh)** · 重复同一故障，比较两次决策。每个完成邮箱验证的个人 Free 账号**仅限一次领取 10 次 SAWM 免费决策**，仅可用于此 Docker 实验。激活时需至少有 1 个试用记忆积分，剩余试用时间不少于 2 小时 5 分钟，且无付费余额或订阅。实验室专用项目仅使用试用记忆积分。免费模式不会扣除付费 AI 余额，也不会自动切换为付费模式。重新获取代码不会重置额度。

### 运行实验

请使用可信电脑，准备好 Docker、Linux 容器（amd64 或 arm64）、近期版本的 Docker Compose v2、交互式终端、`curl` 和网络连接，确保本机 8788 端口空闲。界面和报告使用英语。升级前请先导出报告，在旧目录运行 `docker compose down`。在**空目录**内运行以下命令。

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/1492542628b78292171c101e72e15bbe83cd4328/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

### 选择统计方式并连接实验室

1. 在终端输入 `yes`，允许统计近 30 天内的首次和重复使用情况，或输入 `private` 跳过统计。选择 `yes` 时，决策和保存事件的请求会带上统一标记 `User-Agent: SAWM-Defense-Lab/1`。免费模式按账号统计已完成的测试，包括通过实验室页面注册后完成的测试。手动配置的密钥单独统计，密钥可能被更换或多人共用。两种选择均保留常规 API 日志，并按接入方式执行额度限制或计费。均不会自动发送报告。
2. 第二次提示时**直接按 Enter**。在同一台电脑打开终端显示的私密链接，点击 **Test with your own Basira account — Free**。登录或注册账号并验证邮箱。
3. 在 [Basira 页面](https://basira.sawm.io/defense-lab?lang=zh)点击**授权并获取代码**。Basira 会按需创建独立项目，并授予实验室在该项目内为期两小时的读写权限。
4. 五分钟内，将一次性代码粘贴到本地面板的 **Temporary lab code** 输入框，点击 **Connect**。新代码会替换原会话。需要结束授权时，在 Basira 页面点击**撤销实验室访问权限**。

**也可使用终端连接。** 第二次提示时输入 `code`，在 Basira 页面获取一次性代码，粘贴到终端的隐藏输入框。连接后终端会显示私密链接。请妥善保管代码、链接和密钥。

### 首次测试和带记忆的重复测试

1. 在 **Edit mandate** 中选择是否允许 **Restart the ledger**，然后点击 **Save mandate**。免费模式使用固定指令文本，由你选择授权操作。
2. 选择 **Unplanned outage**，点击 **Run test**。等待报告生成，记录 SAWM 的建议、本地控制器的决定和服务状态。
3. 最近一次事件保存后，如有提示，请先点击 **Restore lab & verify**。保持同一会话和相同权限，点击 **Run again with memory**。重复测试会再消耗一次决策额度。如果按钮未显示，请检查最近一次事件是否已保存、实验室是否就绪、会话是否有效，以及剩余额度。
4. 在 **Reports** 中比较两次 HTTP 响应。Basira 检索到哪个历史事件？SAWM 是否引用了它？仅凭引用无法判断记忆是否改变了决策。

要测试访问权限，请在同一会话依次运行 **Unusual client activity** 和 **Access after withdrawal**，比较 HTTP 状态码与返回字节数。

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

`version` 字段表示分享时使用的 JSON 格式版本，因此仍为 `1.1.0`。Docker 镜像版本为 1.4.1。

十个字段分别记录格式版本、场景、智能体决策、权限检查结果、记忆使用情况、事件是否保存、服务是否在线、HTTP 状态码、响应大小和恢复结果。摘要不包含密钥、身份或事件标识符、指令、自由文本、日志、文件哈希或客户数据。请勿公开完整事件报告。

每份结果都有一个随机防重码。传输时 Cloudflare 可以看到 IP 地址，接收服务会临时使用该地址限流，报告中不保存 IP。`defense-results.sawm.io` 最多保留 30 个 UTC 日历日的记录。团队会定期将摘要、日期和回执导入私有台账和 Basira 进行分析。这些副本有独立的保留期限。回执仅确认送达，无法证明实际运行情况或确定测试者身份。

将报告保存在本机。在同一目录运行 `docker compose down -v`。Basira 中的远程记录仍会保留。

**欢迎在 [GitHub](https://github.com/SAWM-io/sawm-defense/issues/1) 或 [Telegram](https://t.me/sawm_io) 留下反馈。** 请说明是亲自运行了实验还是观看了视频。请勿公开代码、密钥、私密链接、回执、标识符、完整报告或客户信息。
