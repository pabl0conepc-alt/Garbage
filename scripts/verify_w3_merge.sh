#!/usr/bin/env bash
# Verificação pós-merge das branches orchestration/w3-* em orchestration/wave-3.
# Somente stdlib/local: python3 (unittest, compileall) e node --check.
# Sem rede, sem instalação de dependências, sem alteração de arquivos.
#
# Uso:
#   bash scripts/verify_w3_merge.sh [BASE_REF] [TARGET_REF]
#   BASE_REF   = tip de wave-3 antes da wave 3 (padrão: 0af25b5...)
#   TARGET_REF = ponta a verificar (padrão: HEAD)
#
# Sai 0 se todas as checagens passarem, 1 caso contrário.

set -uo pipefail

BASE="${1:-0af25b567e9cecc0d50fe49abbda4c9b3eced9ef}"
TARGET="${2:-HEAD}"
fail=0

say()  { printf '\n== %s ==\n' "$1"; }
bad()  { printf 'FALHA: %s\n' "$1" >&2; fail=1; }

say "0. pré-condições"
git rev-parse --verify "$BASE^{commit}" >/dev/null 2>&1 || { bad "BASE inválido: $BASE"; exit 1; }
git rev-parse --verify "$TARGET^{commit}" >/dev/null 2>&1 || { bad "TARGET inválido: $TARGET"; exit 1; }
git diff --quiet || bad "worktree com alterações não commitadas"
git diff --cached --quiet || bad "índice com alterações não commitadas"

say "1. inventário do diff BASE..TARGET"
mapfile -t mods < <(git diff --name-only --diff-filter=A "$BASE" "$TARGET" -- 'garbage_intel/*.py')
mapfile -t docs < <(git diff --name-only --diff-filter=A "$BASE" "$TARGET" -- 'docs/W3_*.md')
mapfile -t tests < <(git diff --name-only --diff-filter=A "$BASE" "$TARGET" -- 'tests/test_w3_*.py')
printf 'módulos novos: %s | docs W3_*: %s | testes W3_*: %s\n' "${#mods[@]}" "${#docs[@]}" "${#tests[@]}"
[ "${#mods[@]}" -gt 0 ] || bad "nenhum módulo novo encontrado"
[ "${#docs[@]}" -gt 0 ] || bad "nenhum doc W3_* encontrado"
[ "${#tests[@]}" -gt 0 ] || bad "nenhum teste test_w3_*.py encontrado"

say "2. todo módulo novo tem doc W3_* e teste"
for m in "${mods[@]}"; do
    grep -rqlF --include='W3_*.md' "$m" docs || bad "sem doc W3_* para $m"
    name="$(basename "$m" .py)"
    grep -rqlF --include='test_w3_*.py' "$name" tests || bad "sem teste test_w3_*.py para $m"
done

say "3. todo doc W3_* novo referencia um módulo novo"
for d in "${docs[@]}"; do
    hit=0
    for m in "${mods[@]}"; do
        if grep -qF "$m" "$d"; then hit=1; break; fi
    done
    [ "$hit" -eq 1 ] || bad "$d não referencia nenhum módulo novo"
done

say "4. testes por módulo"
for t in "${tests[@]}"; do
    pattern="$(basename "$t")"
    printf 'python3 -m unittest discover -s tests -p %s -v\n' "$pattern"
    python3 -m unittest discover -s tests -p "$pattern" -v || bad "teste falhou: $t"
done

say "5. compilação Python"
python3 -m compileall -q garbage_intel tests || bad "compileall falhou"

say "6. sintaxe JavaScript (apenas node --check)"
for f in web/*.js tools/*.js; do
    [ -f "$f" ] || continue
    node --check "$f" || bad "node --check falhou: $f"
done

say "7. documentos proibidos permanecem intactos"
for f in README.md DEVELOPMENT_STATUS.md docs/TESTING.md docs/ARCHITECTURE.md \
         docs/API_REFERENCE.md docs/ROADMAP.md docs/DATABASE_SCHEMA.md \
         docs/INSTALLATION.md docs/PLANO_OSINT_CSINT.md; do
    git diff --quiet "$BASE" "$TARGET" -- "$f" || bad "documento proibido alterado: $f"
done

say "resultado"
if [ "$fail" -eq 0 ]; then
    printf 'OK: verificação pós-merge concluída sem falhas.\n'
else
    printf 'FALHAS: corrija os itens acima antes de aceitar o merge.\n' >&2
fi
exit "$fail"
