"""Testes dos conectores do Senado Federal — sem rede ao vivo.

O FETCH do módulo é trocado por stubs que devolvem FetchResult com corpos
sintéticos; nada aqui toca a rede. As fixtures imitam a forma real da API
do Senado: raiz de nome próprio, chaves em PascalCase e o colapso de um
único registro de lista para objeto.
"""

import hashlib
import json
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_sources2_brasil as sen
from garbage_intel.net import FetchResult, NetworkError

SENADOR_1 = {
    "IdentificacaoParlamentar": {
        "CodigoParlamentar": "5672",
        "NomeParlamentar": "Alan Rick",
        "NomeCompletoParlamentar": "Alan Rick Miranda",
        "SexoParlamentar": "Masculino",
        "UrlFotoParlamentar": "http://www.senado.leg.br/senadores/img/fotos-oficiais/senador5672.jpg",
        "UrlPaginaParlamentar": "http://www25.senado.leg.br/web/senadores/senador/-/perfil/5672",
        "EmailParlamentar": "sen.alanrick@senado.leg.br",
        "SiglaPartidoParlamentar": "REPUBLICANOS",
        "UfParlamentar": "AC",
    }
}

SENADOR_2 = {
    "IdentificacaoParlamentar": {
        "CodigoParlamentar": "1234",
        "NomeParlamentar": "Senadora Exemplo",
        "NomeCompletoParlamentar": "Exemplo da Silva",
        "SiglaPartidoParlamentar": "EXEMPLO",
        "UfParlamentar": "RJ",
        "EmailParlamentar": "sen.exemplo@senado.leg.br",
    }
}

LISTA_ATUAL = {
    "ListaParlamentarEmExercicio": {
        "Metadados": {"Versao": "21/08/2026 04:59:54", "VersaoServico": "4"},
        "Parlamentares": {"Parlamentar": [SENADOR_1, SENADOR_2]},
    }
}

DETALHE_SENADOR = {
    "DetalheParlamentar": {
        "Parlamentar": {
            **SENADOR_1,
            "FiliacaoAtual": {"SiglaPartido": "REPUBLICANOS"},
            "MandatoAtual": {
                "PrimeiraLegislaturaDoMandato": {"NumeroLegislatura": "57"},
                "SegundaLegislaturaDoMandato": {"NumeroLegislatura": "58"},
            },
        }
    }
}

MATERIA_1 = {
    "IdentificacaoMateria": {
        "CodigoMateria": "145678",
        "SiglaSubtipoMateria": "PL",
        "NumeroMateria": "1234",
        "AnoMateria": "2024",
        "DescricaoIdentificacaoMateria": "PL 1234/2024",
    },
    "EmentaMateria": "Altera a lei de exemplo.",
    "SituacaoAtual": {"DescricaoSituacao": "Aguardando designação do relator"},
}

MATERIA_2 = {
    "IdentificacaoMateria": {
        "CodigoMateria": "145679",
        "SiglaSubtipoMateria": "PEC",
        "NumeroMateria": "10",
        "AnoMateria": "2024",
        "DescricaoIdentificacaoMateria": "PEC 10/2024",
    },
    "EmentaMateria": "Acrescenta dispositivo à Constituição.",
    "SituacaoAtual": {"DescricaoSituacao": "Em tramitação"},
}

CEAP_LISTA = [
    {
        "codSenador": "5672",
        "nomeSenador": "Alan Rick",
        "tipoDespesa": "Passagens aéreas",
        "fornecedor": "Companhia Aérea Exemplo",
        "cnpjCpfFornecedor": "11222333000181",
        "dataEmissao": "2024-03-10",
        "valorReembolsado": "1234.56",
    },
    {
        "codSenador": "1234",
        "nomeSenador": "Senadora Exemplo",
        "tipoDespesa": "Aluguel de escritório",
        "fornecedor": "Imobiliária Exemplo",
        "dataEmissao": "2024-03-11",
        "valorReembolsado": 2000,
    },
]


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
        self._old_fetch = sen.FETCH
        self.addCleanup(setattr, sen, "FETCH", self._old_fetch)

    def _set(self, body, status=200, headers=None, check=None):
        sen.FETCH = _stub(body, status, headers, check)


class CatalogoTests(_Base):
    def test_sources_tem_nome_e_funcoes_existentes(self):
        self.assertIn("senado", sen.SOURCES)
        self.assertIn("senado-adm", sen.SOURCES)
        for chave, entrada in sen.SOURCES.items():
            self.assertIn("nome", entrada)
            self.assertFalse(entrada["needs_key"])
            for nome_funcao in entrada["functions"]:
                self.assertTrue(callable(getattr(sen, nome_funcao, None)), nome_funcao)

    def test_all_cobre_sources(self):
        em_sources = {f for e in sen.SOURCES.values() for f in e["functions"]}
        self.assertEqual(set(sen.__all__), em_sources)

    def test_not_linked_tem_motivos(self):
        self.assertIn("e-cidadania", sen.NOT_LINKED)
        self.assertTrue(all(isinstance(v, str) and v for v in sen.NOT_LINKED.values()))


class ErrosRemotosTests(_Base):
    def test_rate_limit_com_retry_after(self):
        self._set({}, status=429, headers={"retry-after": "30"})
        out = sen.senado_senadores_atuais()
        self.assertFalse(out["ok"])
        self.assertTrue(out.get("rate_limited"))
        self.assertEqual(out.get("retry_after"), "30")

    def test_404(self):
        self._set({}, status=404)
        out = sen.senado_senador(5672)
        self.assertFalse(out["ok"])
        self.assertIn("404", out["error"])

    def test_500(self):
        self._set({}, status=500)
        out = sen.senado_comissoes()
        self.assertFalse(out["ok"])
        self.assertIn("500", out["error"])

    def test_json_invalido(self):
        self._set(b"{nao-json", status=200)
        out = sen.senado_senadores_atuais()
        self.assertFalse(out["ok"])
        self.assertIn("JSON inválido", out["error"])

    def test_falha_de_rede(self):
        def fetch(url, **options):
            raise NetworkError("sem rede")

        sen.FETCH = fetch
        out = sen.senado_senadores_atuais()
        self.assertFalse(out["ok"])
        self.assertIn("falha de rede", out["error"])

    def test_resposta_inesperada(self):
        self._set(["nao", "dict"])
        out = sen.senado_senadores_atuais()
        self.assertFalse(out["ok"])
        self.assertIn("inesperada", out["error"])


class SenadoresTests(_Base):
    def test_atuais_sucesso_e_host(self):
        self._set(
            LISTA_ATUAL,
            check=lambda url, opts: (
                self.assertIn("legis.senado.leg.br/dadosabertos/senador/lista/atual.json", url),
                self.assertEqual(opts.get("allowed_hosts"), ("legis.senado.leg.br",)),
            ),
        )
        out = sen.senado_senadores_atuais()
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "senado")
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["senadores"][0]["nome"], "Alan Rick")
        self.assertEqual(out["senadores"][0]["codigo"], "5672")
        self.assertEqual(out["senadores"][0]["partido"], "REPUBLICANOS")
        self.assertEqual(out["senadores"][0]["uf"], "AC")
        self.assertEqual(out["senadores"][1]["nome"], "Senadora Exemplo")

    def test_atuais_um_registro_colapsa_para_objeto(self):
        corpo = {
            "ListaParlamentarEmExercicio": {
                "Parlamentares": {"Parlamentar": SENADOR_1},
            }
        }
        self._set(corpo)
        out = sen.senado_senadores_atuais()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["senadores"][0]["nome"], "Alan Rick")

    def test_senador_detalhe(self):
        self._set(
            DETALHE_SENADOR,
            check=lambda url, opts: self.assertIn("/senador/5672.json", url),
        )
        out = sen.senado_senador(5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["nome"], "Alan Rick")
        self.assertEqual(out["nome_completo"], "Alan Rick Miranda")
        self.assertEqual(out["partido_filiacao"], "REPUBLICANOS")
        self.assertEqual(out["primeira_legislatura"], "57")
        self.assertEqual(out["segunda_legislatura"], "58")

    def test_senador_codigo_invalido(self):
        for bad in (0, -1, "abc", None, True):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                sen.senado_senador(bad)

    def test_legislatura(self):
        self._set(
            LISTA_ATUAL,
            check=lambda url, opts: self.assertIn(
                "/senador/lista/legislatura/57/57.json?exercicio=S", url
            ),
        )
        out = sen.senado_senadores_legislatura(57)
        self.assertTrue(out["ok"])
        self.assertEqual(out["legislatura"], 57)
        self.assertEqual(out["total"], 2)

    def test_legislatura_invalida(self):
        for bad in (0, 101, "abc"):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                sen.senado_senadores_legislatura(bad)

    def test_mandatos(self):
        self._set(
            {"MandatoParlamentar": {"Mandato": [
                {
                    "CodigoMandato": "1",
                    "PrimeiraLegislaturaDoMandato": {"NumeroLegislatura": "57"},
                    "SegundaLegislaturaDoMandato": {"NumeroLegislatura": "58"},
                    "DescricaoParticipacao": "Titular",
                }
            ]}}
        )
        out = sen.senado_senador_mandatos(5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["mandatos"][0]["primeira_legislatura"], "57")
        self.assertEqual(out["mandatos"][0]["descricao_participacao"], "Titular")

    def test_comissoes_do_senador(self):
        self._set(
            {"MembroComissaoParlamentar": {"MembroComissao": [
                {
                    "CodigoComissao": "99",
                    "NomeComissao": "Comissão de Constituição e Justiça",
                    "SiglaComissao": "CCJ",
                    "DescricaoCargo": "Presidente",
                    "DataInicio": "2023-02-01",
                }
            ]}}
        )
        out = sen.senado_senador_comissoes(5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["comissoes"][0]["nome_comissao"], "Comissão de Constituição e Justiça")
        self.assertEqual(out["comissoes"][0]["cargo"], "Presidente")

    def test_autorias(self):
        self._set({"MateriasAutoriaParlamentar": {"Materia": [MATERIA_1]}})
        out = sen.senado_senador_autorias(5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["materias"][0]["sigla"], "PL")
        self.assertEqual(out["materias"][0]["numero"], "1234")
        self.assertEqual(out["materias"][0]["ementa"], "Altera a lei de exemplo.")

    def test_discursos_do_senador(self):
        self._set(
            {"DiscursosParlamentar": {"Discurso": [
                {"DataDiscurso": "2024-03-15", "TipoDiscurso": "Pronunciamento",
                 "ResumoDiscurso": "Defesa do projeto."}
            ]}},
            check=lambda url, opts: self.assertIn(
                "/senador/5672/discursos.json?dataInicio=20240101&dataFim=20241231", url
            ),
        )
        out = sen.senado_senador_discursos(5672, "01/01/2024", "31/12/2024")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["discursos"][0]["tipo"], "Pronunciamento")
        self.assertEqual(out["discursos"][0]["resumo"], "Defesa do projeto.")

    def test_discursos_periodo_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_senador_discursos(5672, "31/12/2024", "01/01/2024")
        with self.assertRaises(ValidationError):
            sen.senado_senador_discursos(5672, "01/01/2023", "31/12/2024")

    def test_votacoes_do_senador(self):
        self._set(
            {"VotacaoParlamentar": {"Votacao": [
                {"DataSessao": "2024-03-15", "Voto": "Sim", "Materia": MATERIA_1}
            ]}}
        )
        out = sen.senado_senador_votacoes(5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["votacoes"][0]["voto"], "Sim")
        self.assertEqual(out["votacoes"][0]["materia"]["sigla"], "PL")


class MateriasTests(_Base):
    def test_pesquisa_sem_filtro(self):
        self._set(
            {"PesquisarMateria": {"Materias": {"Materia": [MATERIA_1, MATERIA_2]}}},
            check=lambda url, opts: self.assertIn("/materia/pesquisa/lista.json", url),
        )
        out = sen.senado_materias_pesquisa()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["materias"][1]["sigla"], "PEC")

    def test_pesquisa_com_filtros_na_url(self):
        def check(url, opts):
            self.assertIn("sigla=PL", url)
            self.assertIn("numero=1234", url)
            self.assertIn("ano=2024", url)
            self.assertIn("tramitando=S", url)

        self._set({"Materias": {"Materia": [MATERIA_1]}}, check=check)
        out = sen.senado_materias_pesquisa(sigla="pl", numero=1234, ano=2024, tramitando="s")
        self.assertTrue(out["ok"])
        self.assertEqual(out["materias"][0]["descricao"], "PL 1234/2024")

    def test_pesquisa_filtros_invalidos(self):
        with self.assertRaises(ValidationError):
            sen.senado_materias_pesquisa(sigla="PL1")
        with self.assertRaises(ValidationError):
            sen.senado_materias_pesquisa(ano=99)
        with self.assertRaises(ValidationError):
            sen.senado_materias_pesquisa(tramitando="X")

    def test_materia_por_codigo(self):
        self._set(
            {"DetalheMateria": {"Materia": MATERIA_1}},
            check=lambda url, opts: self.assertIn("/materia/145678.json", url),
        )
        out = sen.senado_materia(145678)
        self.assertTrue(out["ok"])
        self.assertEqual(out["codigo"], "145678")
        self.assertEqual(out["sigla"], "PL")
        self.assertEqual(out["situacao"], "Aguardando designação do relator")

    def test_materia_por_sigla(self):
        self._set(
            {"DetalheMateria": {"Materia": MATERIA_1}},
            check=lambda url, opts: self.assertIn("/materia/PL/1234/2024.json", url),
        )
        out = sen.senado_materia_por_sigla("pl", 1234, 2024)
        self.assertTrue(out["ok"])
        self.assertEqual(out["numero"], "1234")
        self.assertEqual(out["ano"], "2024")

    def test_materia_codigo_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_materia(0)

    def test_situacao(self):
        self._set(
            {"SituacaoAtualMateria": {"SituacaoAtual": {
                "DescricaoSituacao": "Aguardando votação",
                "SiglaOrgao": "PLEN",
                "DataSituacao": "2024-03-15",
            }}}
        )
        out = sen.senado_materia_situacao(145678)
        self.assertTrue(out["ok"])
        self.assertEqual(out["situacao"], "Aguardando votação")
        self.assertEqual(out["orgao"], "PLEN")

    def test_movimentacoes(self):
        self._set(
            {"MovimentacaoMateria": {"Movimentacao": [
                {"DataMovimentacao": "2024-03-15", "DescricaoMovimentacao": "Recebida",
                 "SiglaOrgao": "PLEN", "DescricaoSituacao": "Em tramitação"}
            ]}}
        )
        out = sen.senado_materia_movimentacoes(145678)
        self.assertTrue(out["ok"])
        self.assertEqual(out["movimentacoes"][0]["descricao"], "Recebida")
        self.assertEqual(out["movimentacoes"][0]["orgao"], "PLEN")

    def test_tramitando(self):
        self._set({"Materias": {"Materia": [MATERIA_1]}})
        out = sen.senado_materias_tramitando()
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)

    def test_atualizadas(self):
        self._set(
            {"Materias": {"Materia": [MATERIA_2]}},
            check=lambda url, opts: self.assertIn("/materia/atualizadas.json?numdias=7", url),
        )
        out = sen.senado_materias_atualizadas()
        self.assertTrue(out["ok"])
        self.assertEqual(out["num_dias"], 7)
        self.assertEqual(out["materias"][0]["sigla"], "PEC")

    def test_atualizadas_num_dias_invalido(self):
        for bad in (0, 366, "sete"):
            with self.subTest(bad=bad), self.assertRaises(ValidationError):
                sen.senado_materias_atualizadas(bad)

    def test_vetos(self):
        self._set(
            {"Vetos": {"Veto": [
                {"CodigoMateria": "145678", "SiglaSubtipoMateria": "PL",
                 "NumeroMateria": "1234", "AnoMateria": "2024",
                 "EmentaMateria": "Altera a lei de exemplo.",
                 "DescricaoVeto": "Veto parcial"}
            ]}},
            check=lambda url, opts: self.assertIn("/materia/vetos/2024.json", url),
        )
        out = sen.senado_vetos(2024)
        self.assertTrue(out["ok"])
        self.assertEqual(out["vetos"][0]["descricao"], "Veto parcial")

    def test_vetos_ano_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_vetos(99)

    def test_processos_por_autor(self):
        corpo = [{
            "IdentificacaoProcesso": "123456",
            "CodigoMateria": "145678",
            "SiglaSubtipoMateria": "PL",
            "NumeroMateria": "1234",
            "AnoMateria": "2024",
            "EmentaMateria": "Altera a lei de exemplo.",
            "SituacaoAtual": {"DescricaoSituacao": "Em tramitação"},
        }]
        self._set(
            corpo,
            check=lambda url, opts: (
                self.assertTrue(url.endswith("/processo?autor=Alan+Rick&tramitando=S")),
                self.assertNotIn(".json", url),
            ),
        )
        out = sen.senado_processos(autor="Alan Rick", tramitando="S")
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["processos"][0]["identificacao_processo"], "123456")
        self.assertEqual(out["processos"][0]["situacao"], "Em tramitação")

    def test_processos_por_codigo_parlamentar(self):
        def check(url, opts):
            self.assertIn("codigoParlamentarAutor=5672", url)

        self._set([], check=check)
        out = sen.senado_processos(codigo_parlamentar_autor=5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 0)

    def test_processos_sem_filtro_devolve_lista(self):
        self._set([])
        out = sen.senado_processos()
        self.assertTrue(out["ok"])
        self.assertEqual(out["processos"], [])


class PlenarioTests(_Base):
    def test_votacoes_plenario(self):
        self._set(
            {"ListaVotacao": {"Votacao": [
                {"DataSessao": "2024-03-15", "DescricaoSessao": "Sessão deliberativa",
                 "DescricaoVotacao": "Votação do PL 1234/2024", "Resultado": "Aprovado",
                 "Materia": MATERIA_1}
            ]}},
            check=lambda url, opts: self.assertIn(
                "/plenario/lista/votacao/20240301/20240331.json", url
            ),
        )
        out = sen.senado_votacoes_plenario("01/03/2024", "31/03/2024")
        self.assertTrue(out["ok"])
        self.assertEqual(out["votacoes"][0]["resultado"], "Aprovado")
        self.assertEqual(out["votacoes"][0]["materia"]["numero"], "1234")

    def test_votacoes_plenario_periodo_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_votacoes_plenario("31/03/2024", "01/03/2024")
        with self.assertRaises(ValidationError):
            sen.senado_votacoes_plenario("01/01/2023", "31/12/2024")

    def test_votacao_nominal(self):
        self._set(
            {"Votacoes": {"Votacao": [
                {"DataSessao": "2024-03-15", "NomeParlamentar": "Alan Rick",
                 "Voto": "Sim", "Materia": MATERIA_1}
            ]}},
            check=lambda url, opts: self.assertIn("/plenario/votacao/nominal/2024.json", url),
        )
        out = sen.senado_votacao_nominal(2024)
        self.assertTrue(out["ok"])
        self.assertEqual(out["votacoes"][0]["senador"], "Alan Rick")
        self.assertEqual(out["votacoes"][0]["voto"], "Sim")

    def test_discursos_plenario(self):
        self._set(
            {"Discursos": {"Discurso": [
                {"DataDiscurso": "2024-03-15", "NomeParlamentar": "Alan Rick",
                 "TipoDiscurso": "Pronunciamento", "ResumoDiscurso": "Defesa do projeto."}
            ]}},
            check=lambda url, opts: self.assertIn(
                "/plenario/lista/discursos/20240101/20241231.json", url
            ),
        )
        out = sen.senado_discursos_plenario("01/01/2024", "31/12/2024")
        self.assertTrue(out["ok"])
        self.assertEqual(out["discursos"][0]["senador"], "Alan Rick")
        self.assertEqual(out["discursos"][0]["tipo"], "Pronunciamento")


class ComissoesTests(_Base):
    def test_comissoes(self):
        self._set(
            {"ListaColegiados": {"Colegiado": [
                {"CodigoColegiado": "99", "NomeColegiado": "Comissão de Constituição e Justiça",
                 "SiglaColegiado": "CCJ", "TipoColegiado": "Permanente"}
            ]}},
            check=lambda url, opts: self.assertIn("/comissao/lista/colegiados.json", url),
        )
        out = sen.senado_comissoes()
        self.assertTrue(out["ok"])
        self.assertEqual(out["comissoes"][0]["sigla"], "CCJ")
        self.assertEqual(out["comissoes"][0]["tipo"], "Permanente")

    def test_composicao(self):
        self._set(
            {"ComposicaoComissao": {"Membro": [
                {"IdentificacaoParlamentar": {
                    "CodigoParlamentar": "5672", "NomeParlamentar": "Alan Rick",
                    "SiglaPartidoParlamentar": "REPUBLICANOS"},
                 "DescricaoCargo": "Presidente", "DescricaoParticipacao": "Titular"}
            ]}},
            check=lambda url, opts: self.assertIn("/composicao/comissao/99.json", url),
        )
        out = sen.senado_composicao_comissao(99)
        self.assertTrue(out["ok"])
        self.assertEqual(out["membros"][0]["nome"], "Alan Rick")
        self.assertEqual(out["membros"][0]["cargo"], "Presidente")
        self.assertEqual(out["membros"][0]["titular"], "Titular")

    def test_composicao_codigo_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_composicao_comissao(0)

    def test_agenda(self):
        self._set(
            {"Agenda": {"Reuniao": [
                {"DataReuniao": "2024-03-20", "NomeColegiado": "Comissão de Constituição e Justiça",
                 "SiglaColegiado": "CCJ", "DescricaoReuniao": "Audiência pública",
                 "LocalReuniao": "Ala Senador Alexandre Costa"}
            ]}},
            check=lambda url, opts: self.assertIn("/comissao/agenda/20240301/20240331.json", url),
        )
        out = sen.senado_comissao_agenda("01/03/2024", "31/03/2024")
        self.assertTrue(out["ok"])
        self.assertEqual(out["reunioes"][0]["descricao"], "Audiência pública")
        self.assertEqual(out["reunioes"][0]["sigla_comissao"], "CCJ")


class AdministrativoTests(_Base):
    def test_ceap_lista_crua(self):
        self._set(
            CEAP_LISTA,
            check=lambda url, opts: (
                self.assertIn("adm.senado.gov.br/adm-dadosabertos/api/v1/senadores/despesas_ceaps/2024", url),
                self.assertEqual(opts.get("allowed_hosts"), ("adm.senado.gov.br",)),
            ),
        )
        out = sen.senado_ceap(2024)
        self.assertTrue(out["ok"])
        self.assertEqual(out["source"], "senado-adm")
        self.assertEqual(out["total"], 2)
        self.assertEqual(out["despesas"][0]["senador"], "Alan Rick")
        self.assertEqual(out["despesas"][0]["valor_reembolsado"], 1234.56)
        self.assertEqual(out["despesas"][1]["valor_reembolsado"], 2000.0)
        self.assertEqual(out["total_reembolsado"], 3234.56)

    def test_ceap_envelope_data(self):
        self._set({"statusCode": 200, "msg": "ok", "data": CEAP_LISTA})
        out = sen.senado_ceap(2024)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 2)

    def test_ceap_filtro_por_senador(self):
        self._set(CEAP_LISTA)
        out = sen.senado_ceap(2024, codigo_senador=5672)
        self.assertTrue(out["ok"])
        self.assertEqual(out["total"], 1)
        self.assertEqual(out["despesas"][0]["codigo_senador"], "5672")
        self.assertEqual(out["total_reembolsado"], 1234.56)

    def test_ceap_forma_invalida_nao_vira_zero(self):
        self._set({"statusCode": 200, "msg": "ok", "outro": []})
        out = sen.senado_ceap(2024)
        self.assertFalse(out["ok"])
        self.assertIn("inesperada", out["error"])

    def test_ceap_ano_invalido(self):
        with self.assertRaises(ValidationError):
            sen.senado_ceap(99)

    def test_auxilio_moradia(self):
        self._set(
            [{"nomeSenador": "Alan Rick", "valorAuxilioMoradia": "5500.00", "mes": "3", "ano": "2024"}],
            check=lambda url, opts: self.assertIn("/senadores/auxilio-moradia", url),
        )
        out = sen.senado_auxilio_moradia()
        self.assertTrue(out["ok"])
        self.assertEqual(out["auxilios"][0]["senador"], "Alan Rick")
        self.assertEqual(out["auxilios"][0]["valor"], 5500.0)
        self.assertIn("registro", out["auxilios"][0])

    def test_escritorios(self):
        self._set(
            [{"nomeSenador": "Alan Rick", "endereco": "Av. Exemplo, 100", "cidade": "Rio Branco", "uf": "AC"}],
            check=lambda url, opts: self.assertIn("/senadores/escritorios", url),
        )
        out = sen.senado_escritorios()
        self.assertTrue(out["ok"])
        self.assertEqual(out["escritorios"][0]["cidade"], "Rio Branco")
        self.assertEqual(out["escritorios"][0]["uf"], "AC")


class ExtracaoTests(unittest.TestCase):
    def test_como_lista_objeto_unico(self):
        self.assertEqual(sen._como_lista({"a": 1}), [{"a": 1}])
        self.assertEqual(sen._como_lista([{"a": 1}, "lixo", None]), [{"a": 1}])
        self.assertEqual(sen._como_lista(None), [])

    def test_extrair_lista_busca_rasa(self):
        corpo = {"RaizDesconhecida": {"Subnivel": {"Itens": [{"x": 1}, {"x": 2}]}}}
        self.assertEqual(len(sen._extrair_lista(corpo)), 2)

    def test_numero_monetario_brasileiro(self):
        self.assertEqual(sen._numero("1.234,56"), 1234.56)
        self.assertEqual(sen._numero("1234.56"), 1234.56)
        self.assertEqual(sen._numero(2000), 2000.0)
        self.assertIsNone(sen._numero("abc"))
        self.assertIsNone(sen._numero(None))

    def test_data_compacta(self):
        self.assertEqual(sen._data_compacta("15/03/2024"), "20240315")
        self.assertEqual(sen._data_compacta("20240315"), "20240315")
        with self.assertRaises(ValidationError):
            sen._data_compacta("2024-03-15")
        with self.assertRaises(ValidationError):
            sen._data_compacta("32/13/2024")


if __name__ == "__main__":
    unittest.main()
