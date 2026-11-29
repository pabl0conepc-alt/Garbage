# Formulários acessíveis (`web/forms.js`)

Helpers de formulário para o namespace `G`, com validação client-side alinhada
à API local, mensagens por campo, estados de envio e proteção contra duplo
submit. JS clássico autocontido: sem módulos, framework, CDN, fonte remota ou
dados enviados para fora da máquina. O único I/O é o `G.api` que o chamador já
usa dentro de `onSubmit`.

## Integração

O módulo registra `G.forms` e cria `window.GARBAGE` com segurança se carregar
antes do núcleo. Para habilitá-lo numa integração posterior é necessário:

1. incluir `<script src="/forms.js" defer></script>` em `web/index.html`;
2. registrar `"forms.js": "text/javascript; charset=utf-8"` em
   `garbage_intel.api._STATIC_FILES` (o servidor só serve arquivos dessa lista).

Este arquivo **não** altera `app.js`, `index.html`, `style.css` nem a API;
a integração é um passe separado. As mensagens por campo reaproveitam a classe
`.form-error` existente em `style.css`; a classe adicional `.field-error` fica
como gancho para ajustes visuais futuros, sem exigir CSS novo para funcionar.

## API

| Chamada | Retorno / efeito |
| --- | --- |
| `G.forms.readValues(form, fields)` | Lê os controles nomeados; checkbox → boolean, file → `File\|null`, select múltiplo → array, demais → string. |
| `G.forms.validateField(raw, field)` | `{ value, error? }` para um campo; `value` já no formato aceito pela API. |
| `G.forms.validateValues(values, fields)` | `{ values, errors, names }`; `values` contém só campos válidos e definidos. |
| `G.forms.validateField` com `field.validate` | Validador extra do chamador recebe o valor normalizado e devolve mensagem ou nada. |
| `G.forms.setFieldError(form, name, message)` | Cria/reutiliza o nó de erro, marca `aria-invalid="true"` e acrescenta o id ao `aria-describedby`. |
| `G.forms.clearFieldError(form, name)` | Remove a marcação e esconde a mensagem daquele campo. |
| `G.forms.clearErrors(form)` | Limpa todos os erros de campo do formulário. |
| `G.forms.focusFirstError(form)` | Foca o primeiro controle inválido. |
| `G.forms.setFeedback(form, message, tone)` | `tone: "error"` usa `role="alert"`; demais tons usam `role="status"` / `aria-live="polite"`. |
| `G.forms.setBusy(form, busy, busyLabel)` | `aria-busy` no form e no submit, submit desabilitado e rótulo temporário (padrão `Enviando…`). |
| `G.forms.submitGuard()` | Trava reentrante `{ active, start(), end(), run(task) }`. |
| `G.forms.guardSubmit(form, options)` | Registra o handler de `submit`; devolve função para removê-lo. |
| `G.forms.applyApiError(form, error, fields, options)` | Mapeia erro da API para campo ou resumo; devolve o nome do campo ou `null`. |
| `G.forms.validators` | Primitivas `cleanText`, `choice`, `safeReference`, `boundedInt`, `parseInteger`. |

### Esquema de campo

```js
{
  name: "limit",          // obrigatório: nome do controle no formulário
  label: "Limite",        // opcional: usado nas mensagens (padrão: name)
  type: "integer",        // text | reference | choice | integer | checkbox | file
  required: true,         // padrão: false
  maxLength: 100,         // padrão: 20000 (texto) / 2000 (referência)
  minLength: 1,           // opcional
  allowed: ["a", "b"],    // obrigatório quando type === "choice"
  min: 1, max: 100,       // opcional, para type === "integer"
  pattern: /^[A-Z]+$/,    // opcional; patternMessage sobrescreve a mensagem
  validate(value, field), // opcional: checagem extra do domínio
  apiName: "max_new_entities", // opcional: nome na mensagem da API, para mapError
}
```

`type: "checkbox"` e `type: "file"` descrevem o controle; os demais descrevem
a regra de validação. Para um `<select multiple>` basta o atributo `multiple`.

## Validação alinhada à API

As primitivas reproduzem `garbage_intel/validation.py`, inclusive os limites e
a normalização (espelhada com `str.strip()`):

| Primitiva | Contrato da API | Mensagem pt-BR |
| --- | --- | --- |
| `cleanText` | string, sem caracteres de controle, `strip()`, opcional `required`, `max_length` padrão 20000 | `... deve ser um texto`, `... contém caracteres de controle não suportados`, `... não pode ficar vazio`, `... excede N caracteres` |
| `choice` | valor exatamente em `allowed` | `... deve ser uma das opções: ...` |
| `safeReference` | texto até 2000 caracteres; esquema permitido `http`, `https`, `file`, `note`; valor sem esquema é aceito | `... deve usar uma referência http, https, file ou note` |
| `boundedInt` | `int` JS seguro dentro de `min`/`max`; vazio devolve o `default` | `... deve ser um número inteiro`, `... deve ficar entre N e N` |

Campos `integer` convertem strings como `"12"` em número antes de validar,
porque a API exige JSON `int` e controles de formulário fornecem texto. Valores
vazios opcionais ficam `undefined` e são omitidos por `JSON.stringify`.
`pattern` e `validate` são restrições locais do formulário, não da API.

## Acessibilidade

- Erro por campo fica em `<span class="form-error field-error" id="forms-error-N">`,
  posicionado logo após o controle. A mensagem não é `role="alert"` para evitar
  anúncio duplicado: ela é lida via `aria-describedby` quando o campo recebe
  foco. Identificadores já presentes no `aria-describedby` (por exemplo, uma
  dica de preenchimento) são preservados; apenas o id gerado é adicionado ou
  removido.
- `aria-invalid="true"` só é aplicado quando há erro e é removido na limpeza.
- No envio inválido, um resumo `role="alert"` anuncia a falha e o primeiro
  controle inválido recebe o foco.
- Durante o envio, `aria-busy="true"` no `<form>` e no botão, submit
  desabilitado e rótulo alterado. Botões que contêm ícone mantêm os filhos
  intactos para não perder o SVG.
- Mensagens de sucesso e progresso usam `role="status"` com `aria-live="polite"`.
- Todo texto é escrito com `textContent`, nunca HTML, e não há foco automático
  em meio ao envio bem-sucedido.

## Ciclo de submit e duplo envio

`guardSubmit(form, options)` registra um único handler assíncrono:

1. `event.preventDefault()` e verificação da trava compartilhada do form.
   Clique repetido, Enter repetido ou `form.submit()` programático são
   ignorados enquanto a operação está em andamento.
2. Limpeza de erros e feedback, leitura e validação dos campos.
3. Se houver erros: marcação por campo, resumo de erro, foco no primeiro
   inválido e retorno sem chamar `onSubmit`.
4. `await options.onSubmit(values, context)`. O contexto traz `form`,
   `fields`, `setFieldError`, `setFeedback` e `focusFirstError`.
5. Sucesso opcional (`successMessage`) ou erro: `options.onError(error, ctx)`
   pode devolver `true` para suprimir o tratamento padrão; caso contrário
   `applyApiError` decide entre erro de campo e resumo.
6. `finally` restaura rótulo, `disabled`, `aria-busy` e a trava — inclusive se
   `onSubmit` lançar.

A API local responde erros como `{ "error": "...", "code": "..." }`, sem campo
dedicado. `applyApiError` completo o início da mensagem crua (antes da
tradução) com `name` ou `apiName` do campo; se não houver correspondência, a
mensagem traduzida aparece no resumo. Quando disponível, `G.translateError`
é aplicada à mensagem exibida. Para casos especiais, use
`options.mapError(error, fields)`.

## Exemplo

```js
const fields = [
  { name: "name", label: "Nome", required: true, maxLength: 300 },
  { name: "source", label: "Fonte", type: "reference" },
  { name: "limit", label: "Limite", type: "integer", min: 1, max: 100 },
  { name: "notify", label: "Notificar", type: "checkbox" },
];
const detach = G.forms.guardSubmit(form, {
  fields,
  busyLabel: "Salvando…",
  successMessage: "Registro salvo neste workspace.",
  async onSubmit(values) {
    await G.api("/api/algum-recurso", {
      method: "POST",
      body: JSON.stringify(values),
    });
  },
});
```

## Não-objetivos

- Não envia dados nem faz `fetch` por conta própria; não cria endpoints.
- Não substitui validação de servidor: a checagem client-side é apenas
  feedback imediato, e erros da API continuam sendo tratados.
- Não inventa regras de domínio (e-mail, CPF, pessoa, senha, rede externa).
- Não altera `app.js`, `index.html`, `style.css`, `api.py` nem estilos globais.
- Não substitui teste com leitor de tela real.

## Verificação

`node --check web/forms.js` passa. Smoke tests locais (fora do repositório)
cobriram normalização e limites das primitivas, mensagens por campo com
preservação de `aria-describedby`, limpeza de `aria-invalid`, e o ciclo de
submit com duplo clique e falha de validação. Nenhum arquivo de teste foi
adicionado ao repositório.
