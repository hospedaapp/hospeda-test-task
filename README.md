<div align="center">

# ⏱️ hospeda-test-task

**Validador End-to-End do Serviço Task (Filas & Agendamento HTTP) na [Hospeda App Soluções](https://host.hospeda.app)**

[![Go 1.24](https://img.shields.io/badge/Go-1.24%20Stdlib-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![Docker Alpine](https://img.shields.io/badge/Docker-Alpine%20~12MB-2496ED?style=for-the-badge&logo=docker&logoColor=white)](./Dockerfile)
[![Rota Pública](https://img.shields.io/badge/Rota%20P%C3%BAblica-GET%20%2Ftest-b9ef55?style=for-the-badge&logoColor=071b33)](#endpoints-públicos)
[![Hospeda App](https://img.shields.io/badge/Hospeda%20App-Documenta%C3%A7%C3%A3o-071b33?style=for-the-badge)](https://host.hospeda.app/docs)

</div>

---

Projeto de teste oficial em **Go 1.24 (stdlib puro, zero dependências externas)** para validar o funcionamento completo do serviço **Task (Filas & Agendamento HTTP)** rodando dentro de um container na **Hospeda App Soluções**.

## O que a rota pública `GET /test` valida
1. **Configuração & Rede Interna (`task-http:4223`):** resolução DNS e conectividade TCP no gateway interno Docker.
2. **Segurança — Bloqueio Externo (`403 Forbidden`):** confirma que `POST https://host.hospeda.app/hooks/tasks/<QUEUE_ID>` é bloqueado externamente.
3. **Autenticação — Token Inválido (`401/403`):** garante rejeição de chamadas com token Bearer inválido no gateway interno.
4. **`CreateTask` + Entrega Real End-to-End:** enfileira uma tarefa real apontando para `<SELF_PUBLIC_URL>/webhook/receiver`, aguarda o disparo HTTP do motor Task e valida payload, cabeçalhos `X-Task-*` e assinatura `X-Task-Signature` (HMAC-SHA256).
5. **`CreateTask` Agendado (`delaySeconds`) & Deduplicação (`name`):** cria tarefa com atraso futuro e verifica rejeição/deduplicação ao reenviar o mesmo `name`.
6. **`BufferTask` (`?buffer=1`):** valida o modo rápido usando a URL padrão configurada na fila.

## Variáveis de Ambiente na Hospeda App
| Variável | Obrigatória | Exemplo |
| --- | --- | --- |
| `PORT` | Não | `8080` |
| `TASK_INTERNAL_URL` | Não | `http://task-http:4223` |
| `TASK_QUEUE_ID` | **Sim** | `queue-1234567890ab` |
| `TASK_WEBHOOK_TOKEN` | **Sim** | `tsk_...` |
| `SELF_PUBLIC_URL` | Recomendado | `https://meu-test-task.hospeda.app` |
| `TASK_HMAC_SECRET` | Opcional | segredo HMAC configurado na fila |
| `PUBLIC_PANEL_URL` | Não | `https://host.hospeda.app` |
| `TEST_ACCESS_KEY` | Opcional | chave para proteger `/test` (`?key=...` ou header `X-Test-Key`) |

## Endpoints Públicos
- `GET /test` — Dashboard visual com todos os testes, dados criados, status e mensagens de erro detalhadas.
- `GET /test?format=json` — Saída estruturada em JSON (retorna HTTP `200` se tudo passar ou `500` se houver falha).
- `POST /webhook/receiver` — Receptor HTTP chamado pelas tarefas disparadas pela fila.
- `GET /health` — Healthcheck do container.

## Como publicar na Hospeda App
1. Crie uma fila em **Serviços → Task** (opcionalmente defina a URL padrão para `https://<seu-container>/webhook/receiver`).
2. Crie um container via **GitHub/GitLab** apontando para `https://github.com/hospedaapp/hospeda-test-task.git`, porta interna `8080`.
3. Preencha `TASK_QUEUE_ID`, `TASK_WEBHOOK_TOKEN` e `SELF_PUBLIC_URL` na aba **Variáveis (.env)**.
4. Acesse `https://<seu-container>/test` para rodar e inspecionar os testes ao vivo.

---

### Suíte Oficial de Validadores Hospeda App
[`⏱️ Task`](https://github.com/hospedaapp/hospeda-test-task) · [`📡 Pub/Sub`](https://github.com/hospedaapp/hospeda-test-pubsub) · [`🔔 SNS`](https://github.com/hospedaapp/hospeda-test-sns) · [`🪣 Storage S3`](https://github.com/hospedaapp/hospeda-test-storage-s3)
