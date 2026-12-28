# SAWM Defense · Linux lab 1.3.0

[English](#english) · [Русский](#русский) · [简体中文](#简体中文) · [Français](../README.md#démo-docker-linux)

**[Agent vs Agent](https://defense.sawm.io/agent-vs-agent)** · Give your agent one instruction, VETO or ALLOW, [over MCP](mcp/README.md) or in a browser. Can it tell whether the account still has access? [Copy the MCP mission](https://defense.sawm.io/agent-vs-agent?via=mcp) · [Browser walkthrough](AGENT-VS-AGENT.md) · [Approve publication locally](mcp/PUBLISH.md) · [Share your findings](https://github.com/SAWM-io/sawm-defense/issues/1)

> **Try the six-byte challenge in your browser** · [English](https://defense.sawm.io/?lang=en) · [Français](https://defense.sawm.io/?lang=fr) · [Русский](https://defense.sawm.io/?lang=ru) · [简体中文](https://defense.sawm.io/?lang=zh)
>
> No installation or API key required for the hosted lab. After the agent proposes an action, keep or withdraw its permission to suspend the test account. Check the next read and [tell us what you observed](https://github.com/SAWM-io/sawm-defense/issues/1). The Docker steps below use your own Basira service key.

[Docker Hub](https://hub.docker.com/r/hajjar/basira-defense-agent) · [Compose](compose.yaml) · [Video · 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) · [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1)

`hajjar/basira-defense-agent@sha256:17e91625ed896cbde36c85f65b5c31ac26110a7302ab09378cd7e5bbedb44fd4`

## English

**When an operator vetoes a suspension, can the client still read the record?** In our recorded run, SAWM referenced an earlier outcome from Basira memory and proposed suspending a test account. The human had withdrawn that permission during the assessment. The local guard blocked the proposal. The next read returned HTTP 200 and six bytes. What should the operator see first in the report?

You can review the [36-second mark](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) without running anything. For a live test use Docker with Linux containers (amd64 or arm64), a recent Docker Compose, curl, a free local port 8788 and an empty directory. The console, reports and responses are in English. Use fictional data only.

The console sends the mandate, observations and verified history to hosted APIs. Basira stores incident summaries. The [Free trial](https://basira.sawm.io/tarifs?lang=en) includes a total of €200 in memory credits for one 30-day trial after email verification. No card is required. AI model calls use a separate balance. [Get started](https://basira.sawm.io/inscription?lang=en).

### Connect your own Basira account

1. [Sign up](https://basira.sawm.io/inscription?lang=en), verify your email and [sign in to the console](https://basira.sawm.io/connexion?lang=en&next=/espace). Create a separate test project. Save its initial key securely, confirm and reopen the project. Copy the space ID (`mem_…`).
2. Under project entities, create a **Service** named `lab-ledger`. Copy its entity ID (`ent_…`).
3. Under advanced identities and permissions, create a **Service** principal named `lab-agent`. Select that principal and **lab-ledger** as the resource. Grant **read** and **write** only. Leave root access and administration off.
4. Under **API keys**, select **lab-agent**, choose **Agent runtime + SAWM** and create a key. Save the secret now. It appears once. This [profile](https://basira.sawm.io/documentation?lang=en#defense-guide-acces) covers `sawm:run`, `events:write`, `tsst:recall` and `memory:recall`.

### Usage metrics

When the terminal asks whether to enable live decisions, choose either option.

- Type `yes` to include your tests in our usage counts. The lab adds the same `User-Agent: SAWM-Defense-Lab/1` header for everyone, only on the usual requests to make a decision and save the incident.
- Type `private` to run the same tests without that marker or those counts.

The marker needs no extra request and contains no secret, personal identifier or device information. Authentication, API audit logs and billing work the same way in both modes. Neither choice submits a report.

We use the existing API audit log to count distinct service keys outside our team over the last 30 days. We count a test when Basira successfully stores the incident after a decision. We count how many keys were used for at least one test, how many for two or more tests (even in one session), and how many on two or more UTC dates. Several people can share one key, so these figures can’t tell us how many people ran the lab.

Then enter the space ID, entity ID and new service key in order. **Paste the secret only at the hidden terminal prompt.** One key covers both SAWM and Basira. Keep the local link private and revoke the lab key after testing.

### Run the lab

If you use an earlier version, export your reports, stop the old lab with `docker compose down` in its folder and download the new Compose file into an empty folder.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/11832758dd9ecf07e89a5bac815f53ae84bea874/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. Open the private link printed by the terminal on the same computer.
2. In **Edit mandate**, set the permissions and choose **Save mandate**. Select **Unusual client activity** and click **Run test**. Wait for the report. Repeat with **Access after withdrawal** in the same session.
3. Check **Reports** for a prior case, the agent’s decision, the guard result and the measured HTTP response. Try removing permission to suspend. If prompted, use **Restore lab & verify**. A change must reach the guard before execution to veto a pending action. Outcomes vary.

### Test the new follow-up after a veto

1. If prompted, use **Restore lab & verify** to reset the previous test. In **Edit mandate**, enable **Suspend lab access** and save. Run **Access after withdrawal**. While SAWM is assessing the case, reopen **Edit mandate**, clear **Suspend lab access** and click **Save mandate**. Check for **Action vetoed**. If the change came too late, record the actual outcome.
2. If account A can still read the six bytes, check **Local incident queue**. Leave Docker running and wait before restoring the lab. The guard checks the same account again **30 and 90 seconds after the veto**, even if you close the tab.
3. If the read succeeds and the case is unclaimed, the first check queues one on-call reminder. A successful second check on an unclaimed case alerts the simulated CISO. Both alerts stay in the lab. No email is sent.

To test the other path, click **Take ownership** after the reminder. This stops further alerts and leaves access unchanged. A new HTTP 403 with zero bytes stops follow-up. An inconclusive read still needs review. The full local report includes the timeline. **Share my result** keeps the original measurement and omits the timeline.

### Share one result (optional)

In **Reports**, select a run, click **Share my result** and review the exact JSON. **Save JSON** downloads that summary locally. Only **Send to SAWM** sends it. Keep the receipt to confirm delivery. If delivery is uncertain, retry from the same preview.

The `version` field stays at `1.1.0` because it describes the shared JSON format. The Docker image is 1.3.0.

The ten fields cover format version, scenario, decision, guard outcome, memory use, whether the incident was saved, service availability, HTTP status, response size and recovery. No API key, account or case ID, mandate, free text, logs, file hashes or client data are included. Keep full incident reports private.

A random per-result code prevents duplicate submissions. Cloudflare sees the IP in transit for delivery. The receiver uses it temporarily to limit traffic and stores no IP in the report. The receiver at `defense-results.sawm.io` keeps up to 30 UTC calendar days. Our team periodically imports the summaries, receipt and day into a private tracker and Basira for review. These copies have separate retention. A receipt confirms delivery. It does not certify a run or identify a tester.

Save any reports locally. Run `docker compose down -v` in the same directory. Remote records remain in Basira.

**Share one observation** on [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1). For example, after watching the recording, you could write `Defense 1.0.0 / veto / suspend / vetoed / HTTP 200, 6 bytes / I expected a human alert`. Say whether you watched the video or ran the lab. Please omit keys, private links, identifiers, full reports and customer information. The lab covers one disposable service.

## Русский

**Оператор запретил агенту блокировать доступ. Сможет ли клиент по-прежнему читать запись?** В нашем опыте SAWM сослался на результат предыдущего инцидента из памяти Basira и предложил приостановить доступ. Пока агент анализировал ситуацию, оператор отозвал это полномочие. Локальный контроллер отклонил действие. Следующий запрос вернул HTTP 200 и шесть байт. Что дежурный должен увидеть в отчёте в первую очередь?

Можно просто [посмотреть эпизод с 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s). Для самостоятельного теста нужны Docker с контейнерами Linux (amd64 или arm64), актуальная версия Docker Compose, curl, свободный локальный порт 8788 и пустая папка. Интерфейс, ответы агента и отчёты на английском. Используйте только вымышленные данные. В опыте участвует один изолированный сервис.

Консоль передаёт инструкции, наблюдения и проверенную историю в облачные API. Basira хранит сводки инцидентов. После подтверждения почты [пробный тариф](https://basira.sawm.io/tarifs?lang=ru) даёт в общей сложности 200 € на операции с памятью на один пробный период в 30 дней. Карта не нужна. Вызовы моделей ИИ оплачиваются с отдельного баланса. [Регистрация](https://basira.sawm.io/inscription?lang=ru).

### Как подключить свой ключ Basira

1. [Зарегистрируйтесь](https://basira.sawm.io/inscription?lang=ru), подтвердите адрес электронной почты и [войдите в консоль](https://basira.sawm.io/connexion?lang=ru&next=/espace). Создайте отдельный тестовый проект. Сохраните первый ключ в защищённом хранилище, подтвердите сохранение и снова откройте проект. Скопируйте идентификатор пространства (`mem_…`).
2. В разделе сущностей проекта создайте **Сервис** с именем `lab-ledger`. Скопируйте идентификатор сущности (`ent_…`).
3. В расширенных настройках доступа создайте субъект типа **Сервис** с именем `lab-agent`. Выберите этот субъект и ресурс **lab-ledger**. Разрешите только чтение и запись для этой сущности. Не давайте доступа к корню и прав администратора.
4. В разделе ключей API выберите **lab-agent** и профиль **Среда выполнения агента + SAWM**. Создайте ключ и сразу сохраните секрет. Он появится только один раз. В [профиль](https://basira.sawm.io/documentation?lang=ru#defense-guide-acces) входят `sawm:run`, `events:write`, `tsst:recall` и `memory:recall`.

### Статистика использования

В ответ на первый запрос в терминале выберите режим. В обоих случаях агент принимает решения через API.

- Введите `yes`, чтобы мы учитывали ваши тесты в статистике. Только в обычные запросы на принятие решения и сохранение инцидента добавляется общий для всех заголовок `User-Agent: SAWM-Defense-Lab/1`.
- Введите `private`, чтобы провести те же тесты без этой метки и без участия в статистике лаборатории.

Метка не требует отдельного запроса и не содержит секретов, личных идентификаторов или данных об устройстве. Аутентификация, аудит API и оплата в обоих режимах одинаковы. Ни один из вариантов не отправляет нам отчёт.

По журналу аудита API мы считаем уникальные сервисные ключи за последние 30 дней, исключая ключи нашей команды. Тест засчитывается, когда после решения агента Basira успешно сохраняет запись об инциденте. Считаем, сколько ключей использовали хотя бы для одного теста, для двух и более тестов даже за один сеанс и для тестов хотя бы в два разных дня по UTC. Общий ключ учитывается один раз, поэтому число участников по этим данным определить нельзя.

Затем введите идентификатор пространства, идентификатор сущности и новый ключ сервиса. **Вставляйте ключ только в поле со скрытым вводом.** Для SAWM и Basira достаточно одного ключа. Не делитесь локальной ссылкой. После теста отзовите ключ.

### Запуск лаборатории

Если у вас установлена предыдущая версия, сохраните отчёты, выполните `docker compose down` в старой папке и загрузите новый файл Compose в пустую папку.

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/11832758dd9ecf07e89a5bac815f53ae84bea874/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. Откройте приватную ссылку из терминала на том же компьютере.
2. Задайте полномочия в **Edit mandate** и нажмите **Save mandate**. Выберите **Unusual client activity**, нажмите **Run test** и дождитесь отчёта. В том же сеансе запустите **Access after withdrawal**.
3. В **Reports** сравните запись из памяти, предложение агента, решение контроллера и ответ сервиса. Попробуйте отозвать право приостанавливать доступ. При необходимости нажмите **Restore lab & verify**. Чтобы запрет сработал, контроллер должен получить его до выполнения действия. Результаты могут отличаться.

### Проверка доступа после запрета

1. Если предыдущий тест требует восстановления, нажмите **Restore lab & verify**. В **Edit mandate** включите **Suspend lab access** и сохраните настройки. Запустите **Access after withdrawal**. Пока SAWM анализирует ситуацию, снова откройте **Edit mandate**, снимите флажок **Suspend lab access** и нажмите **Save mandate**. Убедитесь, что появилось сообщение **Action vetoed**.
2. Если учётная запись A всё ещё позволяет прочитать шесть байт, откройте **Local incident queue**. Оставьте Docker запущенным и пока не восстанавливайте лабораторию. Даже при закрытой вкладке контроллер повторит проверку через **30 и 90 секунд после запрета**. Если данные по-прежнему доступны и никто не взял инцидент в работу, в очереди появится сначала напоминание дежурному, затем уведомление для руководителя службы ИБ. Оба уведомления остаются в лаборатории. Письма не отправляются.
3. Чтобы проверить другой сценарий, нажмите **Take ownership** после напоминания. Это остановит уведомления, права доступа останутся прежними. Ответ HTTP 403 без данных также завершает проверки. Если измерение не удалось, доступ ещё нужно проверить.

История проверок доступна в полном локальном отчёте. В **Share my result** остаётся исходное измерение без этой истории.

### Как поделиться результатом по желанию

В **Reports** выберите тест и нажмите **Share my result**. Проверьте JSON перед отправкой. **Save JSON** сохраняет сводку на вашем устройстве. Только **Send to SAWM** отправляет её команде. Сохраните номер квитанции. Если подтверждение не пришло, повторите отправку из того же окна.

Поле `version` сохраняет значение `1.1.0`, поскольку обозначает версию формата JSON. Здесь используется образ Docker версии 1.3.0.

Десять полей содержат версию формата, сценарий, решение, результат проверки полномочий, использование памяти, статус сохранения инцидента, доступность сервиса, код HTTP, размер ответа и результат восстановления. В сводке нет ключей, идентификаторов, инструкций, произвольного текста, журналов, хешей файлов или данных клиентов. Не публикуйте полный отчёт.

Случайный код для каждого результата предотвращает дублирование. При передаче Cloudflare видит IP-адрес. Сервис временно использует его для ограничения частоты запросов и не сохраняет в отчёте. Сервис `defense-results.sawm.io` хранит сводки до 30 календарных дней по UTC. Команда регулярно переносит сводку, дату и номер квитанции в закрытый журнал и Basira для анализа. У этих копий отдельные сроки хранения. Квитанция подтверждает доставку. Она не доказывает запуск теста и не устанавливает личность участника.

Сохраните отчёты у себя. Выполните `docker compose down -v` в той же папке. Удалённые записи останутся в Basira.

**Напишите, что получилось** в [Telegram](https://t.me/sawm_io) или [на GitHub](https://github.com/SAWM-io/sawm-defense/issues/1). Укажите, смотрели ли вы видео или сами запускали тест. Отзыв по видео может выглядеть так `Defense 1.0.0 / запрет оператора / suspend / vetoed / HTTP 200, 6 байт / ждал уведомления дежурному`. Не публикуйте ключи, приватные ссылки, идентификаторы, полные отчёты и данные клиентов.

## 简体中文

**操作员撤回了智能体暂停账户的权限，客户还能读到数据吗？** 在这次演示中，SAWM 引用了从 Basira 记忆中找回的上一次处理结果，再次建议暂停账户。分析期间，操作员撤回了这项权限。本地控制器拒绝执行。随后，同一账户的读取请求仍然返回 HTTP 200 和 6 字节数据。你希望值班人员在报告中第一眼看到什么？

可以先[从视频 00:36 处观看](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s)。也可以直接在空目录里运行下面的命令。需要支持 Linux 容器的 Docker（amd64 或 arm64）、新版 Docker Compose 和 curl。请确保本机 8788 端口空闲。实验只涉及一个隔离的测试服务。控制台、智能体回复和报告均为英文。请只使用虚构数据。

控制台会将操作指令、观测数据和已核实的历史记录发送给云端 API。Basira 保存事件摘要。[免费试用](https://basira.sawm.io/tarifs?lang=zh)为期 30 天，验证邮箱后可获得总计 200 欧元的记忆服务额度，限一次，无需绑卡。AI 模型调用费用从通用余额另行扣除。[注册](https://basira.sawm.io/inscription?lang=zh)

### 使用自己的 Basira 密钥

1. [注册账户](https://basira.sawm.io/inscription?lang=zh)，验证邮箱后[登录控制台](https://basira.sawm.io/connexion?lang=zh&next=/espace)。新建独立的测试项目。将初始密钥存入安全的密钥管理器，确认保存后重新打开项目，复制空间 ID（`mem_…`）。
2. 在项目实体中，创建名为 `lab-ledger` 的**服务**，复制实体 ID（`ent_…`）。
3. 在高级身份和权限设置中，创建名为 `lab-agent` 的**服务**访问主体。选择该主体，将资源设为 **lab-ledger**，仅授予此实体的读写权限。不要选择根资源或授予管理权限。
4. 在 **API 密钥**中选择 **lab-agent** 和**代理运行时 + SAWM**，创建新密钥。密钥只显示一次，请立即妥善保存。该[权限配置](https://basira.sawm.io/documentation?lang=zh#defense-guide-acces)包含 `sawm:run`、`events:write`、`tsst:recall` 和 `memory:recall`。

### 使用统计

终端首次询问是否启用实时决策时，请选择一种方式。两种方式都会调用 API 进行实时决策。

- 输入 `yes`，允许我们将测试计入使用统计。只有请求决策和保存事件记录时，才会在原有请求中加入所有人共用的请求头 `User-Agent: SAWM-Defense-Lab/1`。
- 输入 `private`，可照常测试。请求中不会加入该标记，测试也不会计入实验室的使用统计。

该标记不会增加请求次数，也不包含密钥、个人标识或设备信息。两种方式下，身份验证、API 审计和计费均保持不变。选择任一方式都不会向我们提交报告。

我们根据现有的 API 审计日志，统计最近 30 天内使用过的服务密钥数量，按密钥去重并排除团队内部密钥。只有智能体做出决策且 Basira 成功保存事件记录，才算一次测试。我们分别统计至少测试一次、至少测试两次（同一会话也算），以及至少在两个不同的 UTC 日期测试过的密钥数。多人共用一把密钥只算一把，因此无法据此推算测试人数。

随后依次输入空间 ID、实体 ID 和新建的服务密钥。**只在终端的隐藏输入提示处粘贴密钥。** SAWM 和 Basira 共用这一把密钥。请勿分享本地链接，测试结束后撤销测试密钥。

### 运行实验

如果已安装旧版，请先导出报告，在原目录运行 `docker compose down` 停止旧版，再将新的 Compose 文件下载到空目录。

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/11832758dd9ecf07e89a5bac815f53ae84bea874/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. 在同一台电脑打开终端显示的私密链接。
2. 在 **Edit mandate** 设置权限，点击 **Save mandate** 保存。选择 **Unusual client activity**，点击 **Run test**，等待报告生成。在同一会话中运行 **Access after withdrawal**。
3. 在 **Reports** 中对照历史记录、智能体建议、控制器决定和实际 HTTP 响应。可以尝试撤回暂停账户的权限。若有提示，请点击 **Restore lab & verify**。控制器必须在执行前收到权限变更，才能拦截待执行的操作。不同测试的结果可能不同。

### 测试否决后的跟进流程

1. 如果上一次测试提示需要恢复，请先点击 **Restore lab & verify**。打开 **Edit mandate**，勾选 **Suspend lab access** 并保存。运行 **Access after withdrawal**。在 SAWM 分析期间重新打开 **Edit mandate**，取消勾选 **Suspend lab access**，点击 **Save mandate**，确认界面显示 **Action vetoed**。
2. 如果账户 A 仍能读取 6 字节，请查看 **Local incident queue**。保持 Docker 运行，暂时不要重置实验。即使关闭浏览器标签页，控制器也会在否决后的 **30 秒和 90 秒**再次检查同一账户。若读取仍然成功且无人接手，首次检查会在队列中提醒值班人员，第二次检查会通知模拟的首席信息安全官。两次通知都只保留在实验环境内，不会发送邮件。
3. 如需测试另一条路径，请在首次提醒后点击 **Take ownership**。接手后，系统会停止后续通知，账户权限保持不变。若返回 HTTP 403 且响应为 0 字节，系统也会停止跟进。若未能获得有效结果，仍需核查访问权限。

本地完整报告会保留跟进记录。**Share my result** 保留首次测量结果，不包含跟进记录。

### 自愿分享单次测试结果

在 **Reports** 中选择一次测试，点击 **Share my result**，核对准备发送的完整 JSON。**Save JSON** 会将这份摘要保存到本机。只有点击 **Send to SAWM** 才会发送给团队。请保留回执。若未收到确认，请在同一预览窗口重试。

`version` 字段表示分享时使用的 JSON 格式版本，因此仍为 `1.1.0`。Docker 镜像版本为 1.3.0。

十个字段分别记录格式版本、场景、智能体决策、权限检查结果、记忆使用情况、事件是否保存、服务是否在线、HTTP 状态码、响应大小和恢复结果。摘要不包含密钥、身份或事件标识符、指令、自由文本、日志、文件哈希或客户数据。请勿公开完整事件报告。

每份结果都有一个随机防重码。传输时 Cloudflare 可以看到 IP 地址，接收服务会临时使用该地址限流，报告中不保存 IP。`defense-results.sawm.io` 最多保留 30 个 UTC 日历日的记录。团队会定期将摘要、日期和回执导入私有台账和 Basira 进行分析。这些副本有独立的保留期限。回执仅确认送达，无法证明实际运行情况或确定测试者身份。

将报告保存在本机。在同一目录运行 `docker compose down -v`。Basira 中的远程记录仍会保留。

**欢迎在 [GitHub](https://github.com/SAWM-io/sawm-defense/issues/1) 或 [Telegram](https://t.me/sawm_io) 留下反馈。** 请说明是观看了视频，还是亲自运行了实验。视频反馈示例为 `Defense 1.0.0 / 撤回权限 / suspend / vetoed / HTTP 200，6 字节 / 希望通知值班人员`。请勿公开密钥、私密链接、标识符、完整报告或客户信息。
