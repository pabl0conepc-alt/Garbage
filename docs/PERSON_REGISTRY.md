# Cadastro autorizado de pessoas

Guarda dados que a própria pessoa forneceu, ou que alguém autorizado a
tratá-los forneceu, para uma finalidade declarada. Fica em
**Registros → Cadastro** (`#/registry`).

## O que ele não faz

- Não pesquisa nada. Nenhum conector recebe dados do cadastro.
- Não aceita CPF, endereço residencial, familiares ou contatos privados: os
  campos são só nome, e-mail, telefone, organização ou vínculo e observações.
- Fica fora de correlação, grafo, mapa, busca global e índice de texto. O
  registro de atividades guarda só o id do registro e a ação, nunca o dado.
- Os valores nunca vão na URL, então não aparecem no log de requisições.

## Acesso

- Na primeira abertura, defina uma senha (mínimo de 10 caracteres). Ela é
  guardada só como hash scrypt com sal (`registry_auth`); nunca em texto.
- Cinco senhas erradas seguidas bloqueiam o desbloqueio por 5 minutos.
- O desbloqueio devolve um token de sessão que vive só na memória do
  servidor e da página. Expira após 15 minutos sem uso, ao clicar em
  **Bloquear** ou ao reiniciar o servidor.
- A API confere o token (`X-Garbage-Registry-Token`) em todas as rotas, exceto
  status, definição de senha e desbloqueio. Sem token válido a resposta é 401.
- Senha perdida não pode ser recuperada.

## Registro

Obrigatórios: fonte ou documento de origem, data de obtenção, finalidade
(mínimo de 10 caracteres), confirmação de que o tratamento está autorizado e ao
menos um dado. Opcionais: referência da autorização e prazo de retenção.

Cada campo tem uma situação: **fornecido**, **verificado** ou **inferido**. A
lista destaca os campos ainda não verificados. Corrigir um valor volta a
situação para "fornecido", a menos que outra seja escolhida.

## Histórico, revogação, exclusão, retenção

- Toda criação e correção entra no histórico com valor antigo e novo.
- **Revogar autorização** apaga na hora os campos pessoais e o histórico com
  valores antigos. Fica a data e a nota da revogação como prova. Um registro
  revogado não pode ser alterado.
- **Excluir** apaga o registro e todo o histórico. Fica só um marcador anônimo
  ("excluído", data e motivo), sem nenhum dado pessoal.
- Registros com prazo de retenção vencido são excluídos da mesma forma na
  próxima listagem.
- **Exportar dados do titular** gera um JSON com tudo o que existe sobre o
  registro, para atender pedido de acesso (LGPD, art. 18).

## API

| Método | Rota | Token |
| --- | --- | --- |
| GET | `/api/registry/status` | não |
| POST | `/api/registry/setup` (`passphrase`) | não |
| POST | `/api/registry/unlock` (`passphrase`) | não |
| POST | `/api/registry/lock` | sim |
| GET | `/api/registry/people` | sim |
| POST | `/api/registry/people` | sim |
| POST | `/api/registry/search` (`query`) | sim |
| GET, PATCH, DELETE | `/api/registry/people/<id>` | sim |
| POST | `/api/registry/people/<id>/revoke` (`note`) | sim |
| GET | `/api/registry/people/<id>/export` | sim |

## Tabelas

`registry_auth`, `registry_people` e `registry_history`, criadas pela migração
21. Antes de migrar um banco existente, o GARBAGE grava uma cópia
`<banco>.pre-migration-<data>.sqlite3` ao lado do arquivo.
