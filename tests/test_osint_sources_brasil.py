"""Testes dos conectores Brasil — dados abertos de governo, sem rede ao vivo.

O FETCH do módulo é trocado por stubs que devolvem FetchResult com corpos
sintéticos; nada aqui toca a rede.
"""

import hashlib
import json
import os
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources_brasil as br
from garbage_intel.net import FetchResult

CNPJ = "11222333000181"


def _result(url, status, body, headers=None):
    if isinstance(body, (dict, list)):
        raw = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = body
    return FetchResult(url, url, status, headers or {}, raw, hashlib.sha256(raw).hexdigest(), "192.0.2.1", 1, [])


def _stub(body, status=200, headers=None, check=None):
    def fetch(url, **options):
        if check is not None:
            check(url, options)
        return _result(url, status, body, headers)

    return fetch


class _Base(unittest.TestCase):
    def setUp(self):
        self._old_fetch = br.FETCH
        self.addCleanup(setattr, br, "FETCH", self._old_fetch)

    def _set(self, body, status=200, headers=None, check=None):
        br.FETCH = _stub(body, status, headers, check)


class ViacepTests(_Base):
    def test_sucesso(self):
        self._set(
            {"cep": "24400-000", "logradouro": "Rua Exemplo", "bairro": "Mutondo",
             "localidade": "São Gonçalo", "uf": "RJ", "ibge": "3304904", "ddd": "21"},
            check=lambda url, opts: (
                self.assertIn("viacep.com.br", url),
                self.assertEqual(opts.get("allowed_hosts"), ("viacep.com.br",)),
            ),
        )
        out = br.viacep_cep("24400-000")
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "viacep")
        self.assertEqual(out["cidade"], "São Gonçalo")
        self.assertEqual(out["uf"], "RJ")
        self.assertEqual(out["ddd"], "21")

    def test_cep_inexistente(self):
        self._set({"erro": True})
        out = br.viacep_cep("99999999")
        self.assertFalse(out["ok"])
        self.assertIn("não encontrado", out["error"])

    def test_erro_http(self):
        self._set({}, status=500)
        out = br.viacep_cep("24400000")
        self.assertFalse(out["ok"])
        self.assertIn("500", out["error"])

    def test_rate_limit_com_retry_after(self):
        self._set({}, status=429, headers={"retry-after": "30"})
        out = br.viacep_cep("24400000")
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out.get("retry_after"), "30")

    def test_cep_invalido(self):
        for bad in ("", "123", "24400-00a", "123456789"):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                br.viacep_cep(bad)


class BrasilapiTests(_Base):
    def test_cep(self):
        self._set({"cep": "24400000", "street": "Rua Exemplo", "neighborhood": "Mutondo",
                   "city": "São Gonçalo", "state": "RJ", "service": "viacep"})
        out = br.brasilapi_cep("24400-000")
        self.assertTrue(out["ok"])
        self.assertEqual(out["cidade"], "São Gonçalo")

    def test_cnpj(self):
        self._set({"cnpj": CNPJ, "razao_social": "EXEMPLO LTDA", "nome_fantasia": "Exemplo",
                   "descricao_situacao_cadastral": "ATIVA", "municipio": "São Gonçalo", "uf": "RJ"})
        out = br.brasilapi_cnpj(CNPJ)
        self.assertTrue(out["ok"])
        self.assertEqual(out["razao_social"], "EXEMPLO LTDA")
        self.assertEqual(out["situacao"], "ATIVA")

    def test_cnpj_invalido(self):
        with self.assertRaises(ValidationError):
            br.brasilapi_cnpj("11222333000182")  # dígito verificador errado

    def test_ddd(self):
        self._set({"state": "RJ", "cities": ["São Gonçalo", "Niterói"]})
        out = br.brasilapi_ddd("21")
        self.assertTrue(out["ok"])
        self.assertEqual(out["estado"], "RJ")
        self.assertEqual(len(out["cidades"]), 2)

    def test_ddd_invalido(self):
        with self.assertRaises(ValidationError):
            br.brasilapi_ddd("2")

    def test_feriados(self):
        self._set([{"date": "2026-01-01", "name": "Confraternização Universal", "type": "national"}])
        out = br.brasilapi_feriados(2026)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["feriados"][0]["nome"], "Confraternização Universal")

    def test_feriados_ano_invalido(self):
        with self.assertRaises(ValidationError):
            br.brasilapi_feriados(99)

    def test_bancos_e_banco(self):
        self._set([{"code": 1, "name": "BCO DO BRASIL S.A.", "fullName": "Banco do Brasil S.A.", "ispb": "00000000"}])
        out = br.brasilapi_bancos()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self._set({"code": 1, "name": "BCO DO BRASIL S.A.", "fullName": "Banco do Brasil S.A.", "ispb": "00000000"})
        out = br.brasilapi_banco(1)
        self.assertTrue(out["ok"])
        self.assertEqual(out["nome"], "BCO DO BRASIL S.A.")

    def test_taxas(self):
        self._set([{"nome": "Selic", "valor": 15.0}])
        out = br.brasilapi_taxas()
        self.assertTrue(out["ok"])
        self.assertEqual(out["taxas"][0]["nome"], "Selic")

    def test_fipe(self):
        self._set([{"codigo": "1", "nome": "Acura"}])
        out = br.brasilapi_fipe_marcas("carros")
        self.assertTrue(out["ok"])
        self.assertEqual(out["marcas"][0]["nome"], "Acura")
        with self.assertRaises(ValidationError):
            br.brasilapi_fipe_marcas("aviao")
        self._set({"veiculo": "Onix 1.0", "marca": "Chevrolet", "valor": "R$ 50.000,00",
                   "codigoFipe": "004001-0", "mesReferencia": "dezembro de 2026"})
        out = br.brasilapi_fipe_preco("carros", "1", "2", "2020-1")
        self.assertTrue(out["ok"])
        self.assertEqual(out["preco"], "R$ 50.000,00")

    def test_erro_http_e_json_invalido(self):
        self._set({}, status=404)
        out = br.brasilapi_cep("24400000")
        self.assertFalse(out["ok"])
        self._set(b"{nao json")
        out = br.brasilapi_cep("24400000")
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])

    def test_rate_limit(self):
        self._set({}, status=429, headers={"Retry-After": "60", "X-RateLimit-Remaining": "0"})
        out = br.brasilapi_cep("24400000")
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out.get("retry_after"), "60")
        self.assertEqual(out.get("rate_limit_remaining"), "0")


class IbgeTests(_Base):
    def test_ufs(self):
        self._set([{"id": 33, "sigla": "RJ", "nome": "Rio de Janeiro", "regiao": {"nome": "Sudeste"}}])
        out = br.ibge_ufs()
        self.assertTrue(out["ok"])
        self.assertEqual(out["ufs"][0]["regiao"], "Sudeste")

    def test_municipios(self):
        self._set([{"id": 3304904, "nome": "São Gonçalo"}])
        out = br.ibge_municipios("rj")
        self.assertTrue(out["ok"])
        self.assertEqual(out["uf"], "RJ")
        self.assertEqual(out["municipios"][0]["nome"], "São Gonçalo")

    def test_municipio(self):
        self._set({"id": 3304904, "nome": "São Gonçalo",
                   "microrregiao": {"mesorregiao": {"UF": {"sigla": "RJ"}}}})
        out = br.ibge_municipio(3304904)
        self.assertTrue(out["ok"])
        self.assertEqual(out["uf"], "RJ")

    def test_regioes_e_distritos(self):
        self._set([{"id": 3, "sigla": "SE", "nome": "Sudeste"}])
        out = br.ibge_regioes()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self._set([{"id": 330490405, "nome": "São Gonçalo"}])
        out = br.ibge_distritos(3304904)
        self.assertTrue(out["ok"])
        self.assertEqual(out["distritos"][0]["nome"], "São Gonçalo")

    def test_uf_invalida_e_id_invalido(self):
        with self.assertRaises(ValidationError):
            br.ibge_municipios("RJX")
        with self.assertRaises(ValidationError):
            br.ibge_municipio(0)

    def test_erro_http(self):
        self._set({}, status=403)
        out = br.ibge_ufs()
        self.assertFalse(out["ok"])
        self.assertIn("403", out["error"])


class BcbTests(_Base):
    def test_serie(self):
        self._set([{"data": "01/12/2026", "valor": "15.00"}, {"data": "02/12/2026", "valor": "15.00"}])
        out = br.bcb_serie(432, "01/12/2026", "02/12/2026")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["pontos"][0]["valor"], "15.00")

    def test_serie_datas_invalidas(self):
        with self.assertRaises(ValidationError):
            br.bcb_serie(432, "02/12/2026", "01/12/2026")
        with self.assertRaises(ValidationError):
            br.bcb_serie(432, "2026-12-01", "02/12/2026")

    def test_ultimo_valor(self):
        self._set([{"data": "02/12/2026", "valor": "15.00"}])
        out = br.bcb_ultimo_valor(432)
        self.assertTrue(out["ok"])
        self.assertEqual(out["ultimo"]["valor"], "15.00")

    def test_serie_conhecida(self):
        self._set([{"data": "02/12/2026", "valor": "4.50"}])
        out = br.bcb_serie_conhecida("ipca")
        self.assertTrue(out["ok"])
        self.assertEqual(out["serie"], "ipca")
        self.assertEqual(out["codigo"], 433)
        with self.assertRaises(ValidationError):
            br.bcb_serie_conhecida("bitcoin")

    def test_rate_limit(self):
        self._set({}, status=429, headers={"retry-after": "120"})
        out = br.bcb_ultimo_valor(432)
        self.assertFalse(out["ok"])
        self.assertEqual(out.get("retry_after"), "120")


class CamaraTests(_Base):
    def test_deputados(self):
        self._set({"dados": [{"id": 1, "nome": "Fulano", "siglaPartido": "PL", "siglaUf": "RJ", "email": "dep.fulano@camara.leg.br"}]})
        out = br.camara_deputados(uf="RJ")
        self.assertTrue(out["ok"])
        self.assertEqual(out["deputados"][0]["nome"], "Fulano")

    def test_deputado(self):
        self._set({"dados": {"id": 1, "nomeCivil": "Fulano de Tal",
                             "ultimoStatus": {"nome": "Fulano", "siglaPartido": "PL", "siglaUf": "RJ", "situacao": "Exercício"}}})
        out = br.camara_deputado(1)
        self.assertTrue(out["ok"])
        self.assertEqual(out["nome"], "Fulano de Tal")
        self.assertEqual(out["situacao"], "Exercício")

    def test_proposicoes(self):
        self._set({"dados": [{"id": 10, "siglaTipo": "PL", "numero": 123, "ano": 2026,
                              "ementa": "Exemplo de ementa", "uri": "https://x/10"}]})
        out = br.camara_proposicoes(palavra_chave="exemplo", ano=2026)
        self.assertTrue(out["ok"])
        self.assertEqual(out["proposicoes"][0]["ementa"], "Exemplo de ementa")

    def test_proposicao_e_votacoes(self):
        self._set({"dados": {"id": 10, "siglaTipo": "PL", "numero": 123, "ano": 2026,
                             "ementa": "Ementa", "statusProposicao": {"descricaoSituacao": "Aguardando Parecer"}}})
        out = br.camara_proposicao(10)
        self.assertTrue(out["ok"])
        self.assertEqual(out["status"], "Aguardando Parecer")
        self._set({"dados": [{"id": 5, "data": "2026-12-01T10:00", "descricao": "Votação", "aprovada": True}]})
        out = br.camara_votacoes(10)
        self.assertTrue(out["ok"])
        self.assertTrue(out["votacoes"][0]["aprovada"])

    def test_discursos(self):
        self._set({"dados": [{"dataHoraInicio": "2026-12-01T10:00", "tipoDiscurso": "Pequeno Expediente",
                              "transcricao": "Texto do discurso"}]})
        out = br.camara_discursos(1)
        self.assertTrue(out["ok"])
        self.assertEqual(out["discursos"][0]["tipo"], "Pequeno Expediente")

    def test_id_invalido_e_erro_http(self):
        with self.assertRaises(ValidationError):
            br.camara_deputado(-1)
        with self.assertRaises(ValidationError):
            br.camara_proposicoes(pagina=0)
        self._set({}, status=429, headers={"retry-after": "10"})
        out = br.camara_deputados()
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))


class PncpTests(_Base):
    def test_contratacoes(self):
        self._set({"data": [{"numeroControlePNCP": "123-1", "objetoCompra": "Compra de papel",
                             "modalidadeNome": "Pregão", "orgaoEntidade": {"razaoSocial": "Prefeitura X"},
                             "valorTotalEstimado": 1000.0, "dataPublicacaoPncp": "2026-12-01"}],
                   "totalRegistros": 1})
        out = br.pncp_contratacoes("01/12/2026", "02/12/2026")
        self.assertTrue(out["ok"])
        self.assertEqual(out["contratacoes"][0]["objeto"], "Compra de papel")
        self.assertEqual(out["total_registros"], 1)

    def test_contratacao(self):
        self._set({"numeroControlePNCP": "123-1", "objetoCompra": "Compra de papel",
                   "modalidadeNome": "Pregão", "valorTotalEstimado": 1000.0,
                   "orgaoEntidade": {"razaoSocial": "Prefeitura X"}})
        out = br.pncp_contratacao(CNPJ, 2026, 1)
        self.assertTrue(out["ok"])
        self.assertEqual(out["orgao"], "Prefeitura X")

    def test_contratos(self):
        self._set({"data": [{"numeroControlePNCP": "123-2", "objetoContrato": "Serviço X",
                             "nomeRazaoSocialFornecedor": "Fornecedor Y", "valorGlobal": 5000.0,
                             "dataVigenciaInicio": "2026-01-01", "dataVigenciaFim": "2026-12-31"}],
                   "totalRegistros": 1})
        out = br.pncp_contratos("01/12/2026", "02/12/2026")
        self.assertTrue(out["ok"])
        self.assertEqual(out["contratos"][0]["fornecedor"], "Fornecedor Y")

    def test_datas_invalidas(self):
        with self.assertRaises(ValidationError):
            br.pncp_contratacoes("02/12/2026", "01/12/2026")
        with self.assertRaises(ValidationError):
            br.pncp_contratacao("123", 2026, 1)

    def test_erro_http(self):
        self._set({}, status=500)
        out = br.pncp_contratos("01/12/2026", "02/12/2026")
        self.assertFalse(out["ok"])


class DadosGovTests(_Base):
    def test_buscar(self):
        self._set({"success": True, "result": {"count": 1, "results": [
            {"id": "abc", "name": "dataset-exemplo", "title": "Dataset Exemplo",
             "organization": {"title": "Ministério X"}}]}})
        out = br.dadosgov_buscar_datasets("saúde")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_encontrados"], 1)
        self.assertEqual(out["datasets"][0]["orgao"], "Ministério X")

    def test_dataset(self):
        self._set({"success": True, "result": {"id": "abc", "name": "dataset-exemplo",
                   "title": "Dataset Exemplo", "notes": "Descrição",
                   "organization": {"title": "Ministério X"},
                   "resources": [{"name": "recurso.csv", "format": "CSV", "url": "https://x/r.csv"}]}})
        out = br.dadosgov_dataset("dataset-exemplo")
        self.assertTrue(out["ok"])
        self.assertEqual(out["recursos"][0]["formato"], "CSV")

    def test_grupos(self):
        self._set({"success": True, "result": [{"name": "saude", "title": "Saúde", "package_count": 42}]})
        out = br.dadosgov_grupos()
        self.assertTrue(out["ok"])
        self.assertEqual(out["grupos"][0]["datasets"], 42)

    def test_termo_vazio_e_erro(self):
        with self.assertRaises(ValidationError):
            br.dadosgov_buscar_datasets("   ")
        self._set({"success": False, "result": None})
        out = br.dadosgov_dataset("inexistente")
        self.assertFalse(out["ok"])


class BrasilioTests(_Base):
    def test_sem_token(self):
        old = os.environ.pop("BRASILIO_TOKEN", None)
        try:
            out = br.brasilio_listar_datasets()
            self.assertFalse(out["ok"])
            self.assertIn("BRASILIO_TOKEN", out["error"])
            out = br.brasilio_consultar_dataset("documento", "cnpj")
            self.assertFalse(out["ok"])
        finally:
            if old is not None:
                os.environ["BRASILIO_TOKEN"] = old

    def test_com_token(self):
        os.environ["BRASILIO_TOKEN"] = "token-sintetico"
        self.addCleanup(os.environ.pop, "BRASILIO_TOKEN", None)

        def check(url, opts):
            self.assertIn("api.brasil.io", url)
            self.assertEqual(opts.get("allowed_hosts"), ("api.brasil.io",))
            self.assertEqual(opts.get("headers", {}).get("Authorization"), "Token token-sintetico")

        self._set({"results": [{"slug": "documento", "name": "Documento", "description": "d"}]},
                  check=check)
        out = br.brasilio_listar_datasets()
        self.assertTrue(out["ok"])
        self.assertEqual(out["datasets"][0]["slug"], "documento")

        self._set({"count": 1, "next": None, "results": [{"cnpj": CNPJ, "razao_social": "EXEMPLO LTDA"}]}, check=check)
        out = br.brasilio_consultar_dataset("documento", "cnpj", filtros={"cnpj": CNPJ})
        self.assertTrue(out["ok"])
        self.assertEqual(out["total_registros"], 1)

    def test_slug_invalido_e_rate_limit(self):
        os.environ["BRASILIO_TOKEN"] = "token-sintetico"
        self.addCleanup(os.environ.pop, "BRASILIO_TOKEN", None)
        with self.assertRaises(ValidationError):
            br.brasilio_consultar_dataset("doc..", "cnpj")
        with self.assertRaises(ValidationError):
            br.brasilio_consultar_dataset("documento", "cnpj", filtros={"cnpj!": "x"})
        self._set({}, status=429, headers={"retry-after": "15"})
        out = br.brasilio_listar_datasets()
        self.assertFalse(out["ok"])
        self.assertEqual(out.get("retry_after"), "15")


class ConectaTests(_Base):
    def test_catalogo_local_sem_rede(self):
        br.FETCH = lambda url, **opts: (_ for _ in ()).throw(AssertionError("não deve tocar a rede"))
        out = br.conecta_catalogo()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], len(br.CONECTA_APIS))
        nomes = {api["nome"] for api in out["apis"]}
        self.assertIn("camara-deputados", nomes)
        self.assertIn("pncp", nomes)

    def test_consultar_api(self):
        self._set({"dados": [{"id": 33, "sigla": "RJ", "nome": "Rio de Janeiro"}]},
                  check=lambda url, opts: (
                      self.assertIn("servicodados.ibge.gov.br", url),
                      self.assertEqual(opts.get("allowed_hosts"), ("servicodados.ibge.gov.br",)),
                  ))
        out = br.conecta_consultar_api("ibge-localidades", "/estados")
        self.assertTrue(out["ok"])
        self.assertEqual(out["api"], "ibge-localidades")
        self.assertEqual(out["dados"], {"dados": [{"id": 33, "sigla": "RJ", "nome": "Rio de Janeiro"}]})

    def test_api_desconhecida_e_caminho_invalido(self):
        with self.assertRaises(ValidationError):
            br.conecta_consultar_api("api-inexistente")
        with self.assertRaises(ValidationError):
            br.conecta_consultar_api("ibge-localidades", "estados")
        with self.assertRaises(ValidationError):
            br.conecta_consultar_api("ibge-localidades", "/../estados")

    def test_api_com_cadastro_sem_rede(self):
        br.FETCH = lambda url, **opts: (_ for _ in ()).throw(AssertionError("não deve tocar a rede"))
        out = br.conecta_consultar_api("inlabs-dou", "/index.php?p=")
        self.assertFalse(out["ok"])
        self.assertIn("cadastro", out["error"])


class CatalogoTests(unittest.TestCase):
    def test_sources_e_all_coerentes(self):
        for chave, fonte in br.SOURCES.items():
            self.assertIn("nome", fonte)
            self.assertIn("url", fonte)
            self.assertIsInstance(fonte["needs_key"], bool)
            self.assertIn("free_tier", fonte)
            for nome in fonte["functions"]:
                self.assertIn(nome, br.__all__, f"{nome} de {chave} fora de __all__")
                self.assertTrue(callable(getattr(br, nome)), nome)
        todas = [f for fonte in br.SOURCES.values() for f in fonte["functions"]]
        self.assertEqual(sorted(todas), sorted(br.__all__))
        self.assertEqual(len(br.SOURCES), 9)


if __name__ == "__main__":
    unittest.main()
