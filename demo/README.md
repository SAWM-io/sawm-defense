# SAWM Defense · Linux lab 1.0.0

[English](#english) · [Русский](#русский) · [简体中文](#简体中文) · [Français](../README.md#démo-docker-linux)

[Docker Hub](https://hub.docker.com/r/hajjar/basira-defense-agent) · [Compose](compose.yaml) · [Video · 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) · [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1)

## English

**When an operator vetoes a suspension, can the client still read the record?** In our recorded run, SAWM referenced an earlier outcome from Basira memory and proposed suspending a test account. The human had withdrawn that permission during the assessment. The local guard blocked the proposal. The next read returned HTTP 200 and six bytes. What should the operator see first in the report?

You can review the [36-second mark](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s) without running anything. For a live test use Docker with Linux containers (amd64 or arm64), a recent Docker Compose, curl, a free local port 8788 and an empty directory. The console, reports and responses are in English. Use fictional data only.

The console sends the mandate, observations and verified history to hosted APIs. Basira stores incident summaries. The [Free trial](https://basira.sawm.io/tarifs?lang=en) includes a total of €200 in memory credits for one 30-day trial after email verification. No card is required. AI model calls use a separate balance. [Get started](https://basira.sawm.io/inscription?lang=en).

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/7078f12639bfb45e8a15694758691aa1238bba40/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. Enter `yes`, a dedicated demo space ID, service entity ID and your own service key at the hidden prompt. Open the private link locally. [Required permissions](https://hub.docker.com/r/hajjar/basira-defense-agent).
2. In **Edit mandate**, set the permissions and choose **Save mandate**. Select **Unusual client activity** and click **Run test**. Wait for the report. Repeat with **Access after withdrawal** in the same session.
3. Check **Reports** for a prior case, the agent’s decision, the guard result and the measured HTTP response. Try removing permission to suspend. If prompted, use **Restore lab & verify**. A change must reach the guard before execution to veto a pending action. Outcomes vary.
4. Save any reports locally. Run `docker compose down -v` in the same directory. Remote records remain in Basira.

**Share one observation** on [Telegram · SAWM&Basira](https://t.me/sawm_io) · [GitHub #1](https://github.com/SAWM-io/sawm-defense/issues/1). For example, after watching the recording, you could write `Defense 1.0.0 / veto / suspend / vetoed / HTTP 200, 6 bytes / I expected a human alert`. Say whether you watched the video or ran the lab. Please omit keys, private links, identifiers, full reports and customer information. The lab covers one disposable service.

## Русский

**Оператор запретил агенту блокировать доступ. Сможет ли клиент по-прежнему читать запись?** В нашем опыте SAWM сослался на результат предыдущего инцидента из памяти Basira и предложил приостановить доступ. Пока агент анализировал ситуацию, оператор отозвал это полномочие. Локальный контроллер отклонил действие. Следующий запрос вернул HTTP 200 и шесть байт. Что дежурный должен увидеть в отчёте в первую очередь?

Можно просто [посмотреть эпизод с 00:36](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s). Для самостоятельного теста нужны Docker с контейнерами Linux (amd64 или arm64), актуальная версия Docker Compose, curl, свободный локальный порт 8788 и пустая папка. Интерфейс, ответы агента и отчёты на английском. Используйте только вымышленные данные. В опыте участвует один изолированный сервис.

Консоль передаёт инструкции, наблюдения и проверенную историю в облачные API. Basira хранит сводки инцидентов. После подтверждения почты [пробный тариф](https://basira.sawm.io/tarifs?lang=ru) даёт в общей сложности 200 € на операции с памятью на один пробный период в 30 дней. Карта не нужна. Вызовы моделей ИИ оплачиваются с отдельного баланса. [Регистрация](https://basira.sawm.io/inscription?lang=ru).

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/7078f12639bfb45e8a15694758691aa1238bba40/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. Введите `yes`, идентификаторы тестового пространства и сервисной сущности, затем собственный ключ API. Ввод ключа скрыт. Откройте приватную ссылку на этом же компьютере. [Необходимые права](https://hub.docker.com/r/hajjar/basira-defense-agent).
2. Задайте полномочия в **Edit mandate** и нажмите **Save mandate**. Выберите **Unusual client activity**, нажмите **Run test** и дождитесь отчёта. В том же сеансе запустите **Access after withdrawal**.
3. В **Reports** сравните запись из памяти, предложение агента, решение контроллера и ответ сервиса. Попробуйте отозвать право приостанавливать доступ. При необходимости нажмите **Restore lab & verify**. Чтобы запрет сработал, контроллер должен получить его до выполнения действия. Результаты могут отличаться.
4. Сохраните отчёты у себя. Выполните `docker compose down -v` в той же папке. Удалённые записи останутся в Basira.

**Напишите, что получилось** в [Telegram](https://t.me/sawm_io) или [на GitHub](https://github.com/SAWM-io/sawm-defense/issues/1). Укажите, смотрели ли вы видео или сами запускали тест. Отзыв по видео может выглядеть так `Defense 1.0.0 / запрет оператора / suspend / vetoed / HTTP 200, 6 байт / ждал уведомления дежурному`. Не публикуйте ключи, приватные ссылки, идентификаторы, полные отчёты и данные клиентов.

## 简体中文

**操作员撤回了智能体暂停账户的权限，客户还能读到数据吗？** 在这次演示中，SAWM 引用了从 Basira 记忆中找回的上一次处理结果，再次建议暂停账户。分析期间，操作员撤回了这项权限。本地控制器拒绝执行。随后，同一账户的读取请求仍然返回 HTTP 200 和 6 字节数据。你希望值班人员在报告中第一眼看到什么？

可以先[从视频 00:36 处观看](https://www.youtube.com/watch?v=nKS1AP9Ugcs&t=36s)。也可以直接在空目录里运行下面的命令。需要支持 Linux 容器的 Docker（amd64 或 arm64）、新版 Docker Compose 和 curl。请确保本机 8788 端口空闲。实验只涉及一个隔离的测试服务。控制台、智能体回复和报告均为英文。请只使用虚构数据。

控制台会将操作指令、观测数据和已核实的历史记录发送给云端 API。Basira 保存事件摘要。[免费试用](https://basira.sawm.io/tarifs?lang=zh)为期 30 天，验证邮箱后可获得总计 200 欧元的记忆服务额度，限一次，无需绑卡。AI 模型调用费用从通用余额另行扣除。[注册](https://basira.sawm.io/inscription?lang=zh)

```sh
curl -fsSL https://raw.githubusercontent.com/SAWM-io/sawm-defense/7078f12639bfb45e8a15694758691aa1238bba40/demo/compose.yaml -o compose.yaml &&
docker compose up --wait &&
docker compose exec console python -B access.py
```

1. 输入 `yes`，依次提供测试空间 ID、服务实体 ID 和自己的 API 服务密钥。密钥输入时不会显示。在同一台电脑打开终端给出的私密链接。[所需权限](https://hub.docker.com/r/hajjar/basira-defense-agent)
2. 在 **Edit mandate** 设置权限，点击 **Save mandate** 保存。选择 **Unusual client activity**，点击 **Run test**，等待报告生成。在同一会话中运行 **Access after withdrawal**。
3. 在 **Reports** 中对照历史记录、智能体建议、控制器决定和实际 HTTP 响应。可以尝试撤回暂停账户的权限。若有提示，请点击 **Restore lab & verify**。控制器必须在执行前收到权限变更，才能拦截待执行的操作。不同测试的结果可能不同。
4. 将报告保存在本机。在同一目录运行 `docker compose down -v`。Basira 中的远程记录仍会保留。

**欢迎在 [GitHub](https://github.com/SAWM-io/sawm-defense/issues/1) 或 [Telegram](https://t.me/sawm_io) 留下反馈。** 请说明是观看了视频，还是亲自运行了实验。视频反馈示例为 `Defense 1.0.0 / 撤回权限 / suspend / vetoed / HTTP 200，6 字节 / 希望通知值班人员`。请勿公开密钥、私密链接、标识符、完整报告或客户信息。
