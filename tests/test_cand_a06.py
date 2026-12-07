"""Testes do lote A06 (grupo A — OSINT identidade e pessoas).

Cobre os módulos garbage_intel.modules.osint_username_cand_a1 e
garbage_intel.modules.osint_phone_cand_a1. Tudo offline: as funções de
rede usam um FETCH falso injetado; nenhum teste toca a rede ao vivo.
"""

import hashlib
import unittest

from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone_cand_a1 as phone
from garbage_intel.modules import osint_username_cand_a1 as uname
from garbage_intel.net import FetchResult, NetworkError


def _result(url, status=200, body=b"", final_url=None):
    """Monta um FetchResult sintético para os mocks de rede."""
    return FetchResult(
        url=url,
        final_url=final_url or url,
        status=status,
        headers={},
        body=body,
        sha256=hashlib.sha256(body).hexdigest(),
        address="127.0.0.1",
        elapsed_ms=1,
    )


class TestUsernameTokenize(unittest.TestCase):
    def test_basico(self):
        self.assertEqual(uname.username_tokenize("JoaoSilva99_oficial"), ["Joao", "Silva", "99", "oficial"])

    def test_separadores(self):
        self.assertEqual(uname.username_tokenize("ana.maria-souza"), ["ana", "maria", "souza"])

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_tokenize("")

    def test_nao_string_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_tokenize(123)


class TestUsernameSegmentWords(unittest.TestCase):
    def test_concatena(self):
        self.assertEqual(uname.username_segment_words("joaosilva"), ["joao", "silva"])

    def test_sem_palavra_no_dicionario(self):
        self.assertEqual(uname.username_segment_words("zxqv"), ["zxqv"])

    def test_com_digitos(self):
        self.assertIn("99", uname.username_segment_words("joaosilva99"))


class TestUsernameLeetDecode(unittest.TestCase):
    def test_decode(self):
        self.assertEqual(uname.username_leet_decode("1337h4x0r"), "ieethaxor")
        self.assertEqual(uname.username_leet_decode("h4x0r"), "haxor")

    def test_sem_leet(self):
        self.assertEqual(uname.username_leet_decode("joao"), "joao")

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_leet_decode("   ")


class TestUsernameKeyboardShift(unittest.TestCase):
    def test_vizinhos(self):
        variants = uname.username_keyboard_shift_variants("joao")
        self.assertIn("koao", variants)
        self.assertIn("joap", variants)

    def test_limite(self):
        self.assertLessEqual(len(uname.username_keyboard_shift_variants("joao", max_variants=3)), 3)

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            uname.username_keyboard_shift_variants("joao", max_variants=0)


class TestUsernameTransliterate(unittest.TestCase):
    def test_cirilico(self):
        self.assertEqual(uname.username_transliterate("раfael"), "rafael")

    def test_grego(self):
        self.assertEqual(uname.username_transliterate("αlpha"), "alpha")

    def test_acentos(self):
        self.assertEqual(uname.username_transliterate("joão"), "joao")


class TestUsernameDiacriticVariants(unittest.TestCase):
    def test_sem_acento(self):
        self.assertIn("joao", uname.username_diacritic_variants("joão"))

    def test_com_acento(self):
        self.assertIn("joáo", uname.username_diacritic_variants("joao"))

    def test_sem_vogal_acentuavel(self):
        self.assertEqual(uname.username_diacritic_variants("xyz"), [])


class TestUsernameSuffixMutations(unittest.TestCase):
    def test_sufixos(self):
        mutations = uname.username_suffix_mutations("joao")
        self.assertIn("joao_oficial", mutations)
        self.assertIn("joao.br", mutations)
        self.assertIn("joao123", mutations)

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_suffix_mutations("")


class TestUsernamePrefixMutations(unittest.TestCase):
    def test_prefixos(self):
        mutations = uname.username_prefix_mutations("joao")
        self.assertIn("real_joao", mutations)
        self.assertIn("o_joao", mutations)
        self.assertIn("sr_joao", mutations)


class TestUsernameYearSuffixDetect(unittest.TestCase):
    def test_ano_4_digitos(self):
        result = uname.username_year_suffix_detect("joao1998")
        self.assertEqual(result["year"], 1998)
        self.assertEqual(result["era"], "anos 90 ou antes")

    def test_sem_ano(self):
        result = uname.username_year_suffix_detect("joao")
        self.assertIsNone(result["year"])
        self.assertEqual(result["era"], "desconhecida")

    def test_ano_curto(self):
        result = uname.username_year_suffix_detect("joao05")
        self.assertEqual(result["year"], 2005)


class TestUsernamePronounceability(unittest.TestCase):
    def test_nome_pronunciavel(self):
        result = uname.username_pronounceability_score("mariana")
        self.assertGreaterEqual(result["score"], 0.7)
        self.assertEqual(result["level"], "pronunciavel")

    def test_aleatorio_baixo(self):
        result = uname.username_pronounceability_score("zxqv9")
        self.assertLess(result["score"], 0.4)

    def test_so_digitos(self):
        result = uname.username_pronounceability_score("12345")
        self.assertEqual(result["score"], 0.0)


class TestUsernameLanguageGuess(unittest.TestCase):
    def test_portugues(self):
        result = uname.username_language_guess("joaocao")
        self.assertEqual(result["language"], "pt")

    def test_desconhecido(self):
        result = uname.username_language_guess("zxqv")
        self.assertEqual(result["language"], "desconhecido")
        self.assertEqual(result["confidence"], 0.0)


class TestUsernameBotLikelihood(unittest.TestCase):
    def test_nome_comum_baixo(self):
        result = uname.username_bot_likelihood("mariana")
        self.assertEqual(result["level"], "baixa")

    def test_aleatorio_alto(self):
        result = uname.username_bot_likelihood("x9k2m7q4z8w1")
        self.assertGreaterEqual(result["score"], 0.6)
        self.assertEqual(result["level"], "alta")
        self.assertIn("entropia alta", result["signals"])


class TestUsernameSimilarity(unittest.TestCase):
    def test_iguais(self):
        result = uname.username_similarity("joao", "joao")
        self.assertEqual(result["jaro_winkler"], 1.0)
        self.assertEqual(result["levenshtein"], 0)

    def test_proximos(self):
        result = uname.username_similarity("joao", "joa0")
        self.assertGreater(result["jaro_winkler"], 0.85)
        self.assertEqual(result["levenshtein"], 1)

    def test_distintos(self):
        result = uname.username_similarity("joao", "zxqv")
        self.assertLess(result["jaro_winkler"], 0.5)


class TestUsernameCluster(unittest.TestCase):
    def test_clusters(self):
        clusters = uname.username_cluster(["joao", "joa0", "maria", "maria1", "zxqv"])
        self.assertEqual(len(clusters), 3)

    def test_threshold_invalido(self):
        with self.assertRaises(ValidationError):
            uname.username_cluster(["joao"], threshold=1.5)

    def test_lista_vazia_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_cluster([])


class TestUsernameCanonicalForm(unittest.TestCase):
    def test_canonico(self):
        self.assertEqual(uname.username_canonical_form("Joao.Silva_99"), "joaosilva99")
        self.assertEqual(uname.username_canonical_form("joaosilva99"), "joaosilva99")

    def test_acentos(self):
        self.assertEqual(uname.username_canonical_form("João"), "joao")


class TestUsernameSeparatorVariants(unittest.TestCase):
    def test_variantes(self):
        variants = uname.username_separator_variants("joao.silva")
        self.assertIn("joao_silva", variants)
        self.assertIn("joao-silva", variants)
        self.assertIn("joaosilva", variants)

    def test_sem_separador(self):
        self.assertEqual(uname.username_separator_variants("joao"), ["joao"])


class TestUsernameAbbreviationExpand(unittest.TestCase):
    def test_expande(self):
        result = uname.username_abbreviation_expand("adm_joao")
        self.assertEqual(result["expansions"], {"adm": "administrador"})
        self.assertIn("administrador", result["expanded"])

    def test_sem_abreviacao(self):
        result = uname.username_abbreviation_expand("joao")
        self.assertEqual(result["expansions"], {})
        self.assertEqual(result["expanded"], "joao")


class TestUsernameRealNameSplit(unittest.TestCase):
    def test_nome_sobrenome(self):
        result = uname.username_real_name_split("joao.silva")
        self.assertEqual(result["first_name"], "joao")
        self.assertEqual(result["last_name"], "silva")

    def test_uma_palavra(self):
        result = uname.username_real_name_split("joao")
        self.assertEqual(result["first_name"], "joao")
        self.assertEqual(result["last_name"], "")


class TestUsernamePhoneticCode(unittest.TestCase):
    def test_soundex(self):
        self.assertEqual(uname.username_phonetic_code("robert"), "R163")
        self.assertEqual(uname.username_phonetic_code("rupert"), "R163")

    def test_sem_letra_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_phonetic_code("1234")


class TestUsernameMetaphoneCode(unittest.TestCase):
    def test_metaphone(self):
        self.assertEqual(uname.username_metaphone_code("smith"), "SM0")
        self.assertEqual(uname.username_metaphone_code("phillip"), "FLP")

    def test_sem_letra_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_metaphone_code("99")


class TestUsernameNysiisCode(unittest.TestCase):
    def test_nysiis(self):
        code = uname.username_nysiis_code("macintosh")
        self.assertTrue(code.startswith("MC"))

    def test_sem_letra_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_nysiis_code("123")


class TestUsernameCommonWordCheck(unittest.TestCase):
    def test_encontra(self):
        result = uname.username_common_word_check("lobo_gamer")
        self.assertTrue(result["contains"])
        self.assertIn("lobo", result["words"])

    def test_nao_encontra(self):
        result = uname.username_common_word_check("zxqv")
        self.assertFalse(result["contains"])


class TestUsernameBannedWordCheck(unittest.TestCase):
    def test_encontra(self):
        result = uname.username_banned_word_check("otario123")
        self.assertTrue(result["contains"])
        self.assertIn("otario", result["words"])

    def test_limpo(self):
        result = uname.username_banned_word_check("joao")
        self.assertFalse(result["contains"])


class TestUsernameBrandCollisionCheck(unittest.TestCase):
    def test_colisao(self):
        result = uname.username_brand_collision_check("googlebr")
        self.assertTrue(result["collision"])
        self.assertIn("google", result["brands"])

    def test_sem_colisao(self):
        result = uname.username_brand_collision_check("joaosilva")
        self.assertFalse(result["collision"])


class TestUsernameDigitPattern(unittest.TestCase):
    def test_ano(self):
        self.assertEqual(uname.username_digit_pattern("joao1998")["pattern"], "ano")

    def test_sequencia(self):
        self.assertEqual(uname.username_digit_pattern("joao123")["pattern"], "sequencia")

    def test_repeticao(self):
        self.assertEqual(uname.username_digit_pattern("joao111")["pattern"], "repeticao")

    def test_sem_digitos(self):
        self.assertEqual(uname.username_digit_pattern("joao")["pattern"], "sem_digitos")


class TestUsernameReuseScore(unittest.TestCase):
    def test_score(self):
        result = uname.username_reuse_score("joao", {"github": True, "gitlab": False, "reddit": True, "x": True})
        self.assertEqual(result["score"], 0.75)
        self.assertEqual(result["level"], "alto")
        self.assertEqual(result["found"], 3)

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_reuse_score("joao", {})


class TestUsernamePlatformFootprint(unittest.TestCase):
    def test_resumo(self):
        result = uname.username_platform_footprint("joao", [
            {"platform": "github", "exists": True, "created_at": "2015-03-01"},
            {"platform": "reddit", "exists": True, "created_at": "2020-06-15"},
            {"platform": "x", "exists": False, "created_at": None},
        ])
        self.assertEqual(result["platforms_found"], 2)
        self.assertEqual(result["oldest"], "2015-03-01")
        self.assertEqual(result["oldest_platform"], "github")
        self.assertEqual(result["newest"], "2020-06-15")

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_platform_footprint("joao", [])


def _cdx_fetcher(body):
    def fetch(url, **kwargs):
        return _result(url, body=body)
    return fetch


class TestUsernameFirstSeenEstimate(unittest.TestCase):
    def test_snapshot_encontrado(self):
        body = b'[["urlkey","timestamp","original","mimetype","statuscode","digest"],'
        body += b'["com,github)/joao","20150101000000","https://github.com/joao","text/html","200","ABC"]]'
        result = uname.username_first_seen_estimate("joao", fetcher=_cdx_fetcher(body))
        self.assertEqual(result["first_seen"], "20150101000000")
        self.assertIn("web.archive.org", result["snapshot_url"])

    def test_sem_snapshot(self):
        result = uname.username_first_seen_estimate("joao", fetcher=_cdx_fetcher(b"[]"))
        self.assertIsNone(result["first_seen"])

    def test_erro_http(self):
        def fetch(url, **kwargs):
            return _result(url, status=500, body=b"erro")
        with self.assertRaises(NetworkError):
            uname.username_first_seen_estimate("joao", fetcher=fetch)


class TestUsernameChangeHistory(unittest.TestCase):
    def test_logins_anteriores(self):
        body = (
            b'[{"actor": {"id": 1, "login": "joao"}, "type": "PushEvent"},'
            b'{"actor": {"id": 1, "login": "joao_antigo"}, "type": "PushEvent"}]'
        )
        result = uname.username_change_history("joao", fetcher=_cdx_fetcher(body))
        self.assertEqual(result["previous_logins"], ["joao_antigo"])
        self.assertEqual(result["events_seen"], 2)

    def test_usuario_inexistente(self):
        def fetch_404(url, **kwargs):
            return _result(url, status=404, body=b"{}")

        result = uname.username_change_history("joao", fetcher=fetch_404)
        self.assertEqual(result["previous_logins"], [])
        self.assertEqual(result["events_seen"], 0)

    def test_json_invalido_erro(self):
        with self.assertRaises(NetworkError):
            uname.username_change_history("joao", fetcher=_cdx_fetcher(b""))


class TestUsernameOldHandles(unittest.TestCase):
    def test_redirect_detectado(self):
        def fetch(url, **kwargs):
            return _result(url, final_url="https://github.com/joao_novo")
        result = uname.username_old_handles("joao", platforms=["github"], fetcher=fetch)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["current_handle"], "joao_novo")

    def test_sem_redirect(self):
        def fetch(url, **kwargs):
            return _result(url)
        self.assertEqual(uname.username_old_handles("joao", platforms=["github"], fetcher=fetch), [])

    def test_plataforma_desconhecida(self):
        with self.assertRaises(ValidationError):
            uname.username_old_handles("joao", platforms=["inexistente"], fetcher=lambda url, **kw: _result(url))


class TestUsernameSearchUrlBuilders(unittest.TestCase):
    def test_urls(self):
        urls = uname.username_search_url_builders("joao")
        self.assertIn("google.com", urls["google"])
        self.assertIn("joao", urls["bing"])

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            uname.username_search_url_builders("")


class TestUsernameMentionSearchUrls(unittest.TestCase):
    def test_urls(self):
        urls = uname.username_mention_search_urls("joao")
        self.assertIn("x.com", urls["x"])
        self.assertIn("reddit.com", urls["reddit"])
        self.assertIn("github.com", urls["github"])


class TestUsernameWaybackSnapshots(unittest.TestCase):
    def test_snapshots(self):
        body = (
            b'[["urlkey","timestamp","original","mimetype","statuscode","digest"],'
            b'["com,github)/joao","20150101000000","https://github.com/joao","text/html","200","ABC"],'
            b'["com,github)/joao","20200101000000","https://github.com/joao","text/html","200","DEF"]]'
        )
        result = uname.username_wayback_profile_snapshots("joao", platforms=["github"], fetcher=_cdx_fetcher(body))
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["timestamp"], "20150101000000")
        self.assertEqual(result[0]["platform"], "github")

    def test_plataforma_desconhecida(self):
        with self.assertRaises(ValidationError):
            uname.username_wayback_profile_snapshots("joao", platforms=["nada"], fetcher=_cdx_fetcher(b"[]"))


class TestUsernameArchiveSearchUrls(unittest.TestCase):
    def test_urls(self):
        urls = uname.username_archive_search_urls("joao")
        self.assertIn("commoncrawl.org", urls["common_crawl"])
        self.assertIn("web.archive.org", urls["wayback_cdx"])


class TestUsernameTypoVariants(unittest.TestCase):
    def test_variantes(self):
        variants = uname.username_typo_variants("joao")
        self.assertIn("oao", variants)  # deleção
        self.assertIn("ojao", variants)  # transposição
        self.assertIn("jjoao", variants)  # duplicação

    def test_limite(self):
        self.assertLessEqual(len(uname.username_typo_variants("joao", max_variants=5)), 5)

    def test_limite_invalido(self):
        with self.assertRaises(ValidationError):
            uname.username_typo_variants("joao", max_variants=0)


class TestUsernamePlatformRank(unittest.TestCase):
    def test_ordem(self):
        ranked = uname.username_platform_rank("joao")
        probs = [entry["probability"] for entry in ranked]
        self.assertEqual(probs, sorted(probs, reverse=True))
        self.assertEqual(ranked[0]["platform"], "instagram")

    def test_taxa_invalida(self):
        with self.assertRaises(ValidationError):
            uname.username_platform_rank("joao", base_rates={"github": 2.0})

    def test_ano_sobe_gaming(self):
        base = {entry["platform"]: entry["probability"] for entry in uname.username_platform_rank("joao")}
        with_year = {entry["platform"]: entry["probability"] for entry in uname.username_platform_rank("joao1998")}
        self.assertGreater(with_year["steam"], base["steam"])


# ---------------------------------------------------------------------------
# Testes do módulo de telefone (osint_phone_cand_a1)
# ---------------------------------------------------------------------------


class TestPhoneExtractFromText(unittest.TestCase):
    def test_extracao_br(self):
        result = phone.phone_extract_from_text("Me liga: (21) 98765-4321 ou 11 3333-4444.")
        digits = [entry["digits"] for entry in result]
        self.assertIn("21987654321", digits)
        self.assertIn("1133334444", digits)

    def test_internacional(self):
        result = phone.phone_extract_from_text("Call +1 212-555-1234")
        self.assertTrue(any(entry["digits"] == "12125551234" for entry in result))

    def test_sem_numero(self):
        self.assertEqual(phone.phone_extract_from_text("sem telefone aqui"), [])

    def test_tipo_invalido(self):
        with self.assertRaises(ValidationError):
            phone.phone_extract_from_text(123)


class TestPhoneObfuscationDetect(unittest.TestCase):
    def test_por_extenso(self):
        result = phone.phone_obfuscation_detect("meu numero e nove oito sete seis cinco")
        self.assertTrue(result["obfuscated"])
        self.assertIn("digitos_por_extenso", result["signals"])
        self.assertIn("9", result["deobfuscated"])

    def test_convite(self):
        result = phone.phone_obfuscation_detect("me chama no zap")
        self.assertIn("convite_para_mensageiro", result["signals"])

    def test_limpo(self):
        result = phone.phone_obfuscation_detect("(21) 98765-4321")
        self.assertFalse(result["obfuscated"])


class TestPhoneDddCityMap(unittest.TestCase):
    def test_ddd_21(self):
        result = phone.phone_ddd_city_map("21")
        self.assertEqual(result["city"], "Rio de Janeiro")
        self.assertEqual(result["state"], "RJ")
        self.assertEqual(result["region"], "Sudeste")

    def test_ddd_int(self):
        self.assertEqual(phone.phone_ddd_city_map(11)["city"], "São Paulo")

    def test_ddd_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_ddd_city_map("00")


class TestPhoneNumberRangeCheck(unittest.TestCase):
    def test_movel_valido(self):
        result = phone.phone_number_range_check("(21) 98765-4321")
        self.assertTrue(result["valid"])
        self.assertEqual(result["type"], "movel")

    def test_fixo_valido(self):
        result = phone.phone_number_range_check("(11) 3333-4444")
        self.assertTrue(result["valid"])
        self.assertEqual(result["type"], "fixo")

    def test_invalido(self):
        result = phone.phone_number_range_check("123")
        self.assertFalse(result["valid"])


class TestPhoneMessagingAppMatrix(unittest.TestCase):
    def test_br(self):
        apps = phone.phone_messaging_app_matrix("BR")
        self.assertEqual(apps[0], "WhatsApp")

    def test_desconhecido_generico(self):
        apps = phone.phone_messaging_app_matrix("XX")
        self.assertIn("WhatsApp", apps)

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_messaging_app_matrix("")


class TestPhoneTimezoneFromCode(unittest.TestCase):
    def test_br(self):
        result = phone.phone_timezone_from_code("55")
        self.assertEqual(result["country"], "Brasil")
        self.assertIn("UTC-3", result["timezones"])

    def test_com_mais(self):
        self.assertEqual(phone.phone_timezone_from_code("+1")["country"], "EUA e Canadá")

    def test_ddi_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_timezone_from_code("999")


class TestPhonePossibleCountries(unittest.TestCase):
    def test_com_ddi(self):
        result = phone.phone_possible_countries("+5521987654321")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["country"], "Brasil")
        self.assertEqual(result[0]["match"], "ddi")

    def test_ambiguo_por_comprimento(self):
        result = phone.phone_possible_countries("21987654321")
        countries = [entry["country"] for entry in result]
        self.assertIn("Brasil", countries)


class TestPhoneFormatVariants(unittest.TestCase):
    def test_movel(self):
        result = phone.phone_format_variants("(21) 98765-4321")
        self.assertEqual(result["national"], "(21) 98765-4321")
        self.assertEqual(result["e164"], "+5521987654321")
        self.assertEqual(result["compact"], "5521987654321")

    def test_fixo(self):
        result = phone.phone_format_variants("1133334444")
        self.assertEqual(result["national"], "(11) 3333-4444")


class TestPhoneDigitsExtract(unittest.TestCase):
    def test_digitos(self):
        self.assertEqual(phone.phone_digits_extract("(21) 98765-4321"), "21987654321")

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_digits_extract("")


class TestPhoneSimilarity(unittest.TestCase):
    def test_iguais(self):
        result = phone.phone_similarity("21987654321", "21987654321")
        self.assertEqual(result["levenshtein"], 0)
        self.assertEqual(result["similarity"], 1.0)

    def test_um_digito_diferente(self):
        result = phone.phone_similarity("21987654321", "21987654322")
        self.assertEqual(result["levenshtein"], 1)
        self.assertGreater(result["similarity"], 0.9)

    def test_sem_digito_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_similarity("abc", "123")


class TestPhoneSequentialDetect(unittest.TestCase):
    def test_repeticao(self):
        result = phone.phone_sequential_detect("21987651111")
        self.assertTrue(result["sequential"])
        self.assertTrue(any(p.startswith("repeticao") for p in result["patterns"]))

    def test_sequencia(self):
        result = phone.phone_sequential_detect("21987651234")
        self.assertTrue(result["sequential"])

    def test_normal(self):
        result = phone.phone_sequential_detect("21948375601")
        self.assertFalse(result["sequential"])


class TestPhoneVanityDetect(unittest.TestCase):
    def test_palindromo(self):
        result = phone.phone_vanity_detect("1234554321")
        self.assertTrue(result["vanity"])
        self.assertIn("palindromo", result["signals"])

    def test_normal(self):
        result = phone.phone_vanity_detect("21948375601")
        self.assertFalse(result["vanity"])


class TestPhoneSpamScoreLocal(unittest.TestCase):
    def test_na_lista(self):
        result = phone.phone_spam_score_local("21987654321", known_spam=["21987654321"])
        self.assertEqual(result["score"], 1.0)
        self.assertEqual(result["level"], "alto")

    def test_sem_lista(self):
        # 21987654321 contém a sequência decrescente 9876 (+0,2 estrutural).
        result = phone.phone_spam_score_local("21987654321")
        self.assertEqual(result["score"], 0.2)
        self.assertIn("sem_lista_local_para_comparar", result["signals"])
        self.assertIn("padrao_sequencial", result["signals"])

    def test_fora_da_lista(self):
        result = phone.phone_spam_score_local("21987654321", known_spam=["11999999999"])
        self.assertLess(result["score"], 0.7)


class TestPhoneBreachCorpusCheck(unittest.TestCase):
    def test_encontrado_por_numero(self):
        result = phone.phone_breach_corpus_check("21987654321", corpus=["21987654321"])
        self.assertTrue(result["found"])

    def test_encontrado_por_hash(self):
        digest = hashlib.sha256(b"21987654321").hexdigest()
        result = phone.phone_breach_corpus_check("21987654321", corpus=[digest])
        self.assertTrue(result["found"])

    def test_sem_corpus(self):
        result = phone.phone_breach_corpus_check("21987654321")
        self.assertFalse(result["found"])

    def test_nao_encontrado(self):
        result = phone.phone_breach_corpus_check("21987654321", corpus=["11999999999"])
        self.assertFalse(result["found"])


class TestPhoneSearchUrls(unittest.TestCase):
    def test_urls(self):
        urls = phone.phone_search_urls("(21) 98765-4321")
        self.assertIn("21987654321", urls["google"])
        self.assertIn("bing.com", urls["bing"])


class TestPhoneNumberAgeHint(unittest.TestCase):
    def test_antigo(self):
        result = phone.phone_number_age_hint("21919123456")
        self.assertIn("antigo", result["era"])

    def test_fixo(self):
        result = phone.phone_number_age_hint("1133334444")
        self.assertEqual(result["era"], "faixa de fixo")

    def test_nao_br(self):
        result = phone.phone_number_age_hint("123")
        self.assertEqual(result["era"], "desconhecida")


class TestPhoneNumberingPlanTable(unittest.TestCase):
    def test_br_por_iso(self):
        result = phone.phone_numbering_plan_table("BR")
        self.assertEqual(result["country_code"], "55")
        self.assertEqual(result["min_length"], 10)
        self.assertEqual(result["max_length"], 11)

    def test_us_por_ddi(self):
        result = phone.phone_numbering_plan_table("1")
        self.assertEqual(result["country"], "EUA e Canadá")

    def test_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_numbering_plan_table("XX")


class TestPhoneEmergencyNumbers(unittest.TestCase):
    def test_br(self):
        result = phone.phone_emergency_numbers("BR")
        self.assertEqual(result["policia"], "190")
        self.assertEqual(result["bombeiros"], "193")
        self.assertEqual(result["ambulancia"], "192")

    def test_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_emergency_numbers("XX")


class TestPhoneInternationalFormatVariants(unittest.TestCase):
    def test_br(self):
        result = phone.phone_international_format_variants("21987654321")
        self.assertEqual(result["plus"], "+5521987654321")
        self.assertEqual(result["double_zero"], "005521987654321")
        self.assertEqual(result["bare"], "5521987654321")


class TestPhoneNationalPrefixRules(unittest.TestCase):
    def test_br(self):
        result = phone.phone_national_prefix_rules("BR")
        self.assertEqual(result["trunk_prefix"], "0")
        self.assertIn("9", result["note"])

    def test_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_national_prefix_rules("XX")


class TestPhoneBrNinthDigitCheck(unittest.TestCase):
    def test_movel(self):
        result = phone.phone_br_ninth_digit_check("21987654321")
        self.assertTrue(result["has_ninth_digit"])
        self.assertEqual(result["type"], "movel")

    def test_fixo(self):
        result = phone.phone_br_ninth_digit_check("1133334444")
        self.assertFalse(result["has_ninth_digit"])
        self.assertEqual(result["type"], "fixo")

    def test_invalido(self):
        result = phone.phone_br_ninth_digit_check("123")
        self.assertFalse(result["valid"])


class TestPhoneVoipRangeCheck(unittest.TestCase):
    def test_voip(self):
        result = phone.phone_voip_range_check("1140028922")
        self.assertTrue(result["voip_range"])

    def test_normal(self):
        result = phone.phone_voip_range_check("21987654321")
        self.assertFalse(result["voip_range"])


class TestPhonePremiumRateDetect(unittest.TestCase):
    def test_0300(self):
        result = phone.phone_premium_rate_detect("03001234567")
        self.assertTrue(result["premium"])
        self.assertEqual(result["kind"], "tarifado")

    def test_0900(self):
        self.assertEqual(phone.phone_premium_rate_detect("09001234567")["kind"], "premium")

    def test_normal(self):
        self.assertFalse(phone.phone_premium_rate_detect("21987654321")["premium"])


class TestPhoneTollFreeDetect(unittest.TestCase):
    def test_0800(self):
        result = phone.phone_toll_free_detect("08001234567")
        self.assertTrue(result["toll_free"])
        self.assertEqual(result["kind"], "0800")

    def test_normal(self):
        self.assertFalse(phone.phone_toll_free_detect("21987654321")["toll_free"])


class TestPhoneShortCodeDetect(unittest.TestCase):
    def test_short_code(self):
        result = phone.phone_short_code_detect("12345")
        self.assertTrue(result["short_code"])
        self.assertEqual(result["length"], 5)

    def test_longo(self):
        self.assertFalse(phone.phone_short_code_detect("21987654321")["short_code"])


class TestPhoneCallingCodesTable(unittest.TestCase):
    def test_tabela(self):
        table = phone.phone_calling_codes_table()
        self.assertEqual(table["55"], "Brasil")
        self.assertEqual(table["1"], "EUA e Canadá")
        self.assertGreater(len(table), 30)


class TestPhoneSmsGatewayDomains(unittest.TestCase):
    def test_claro(self):
        self.assertIn("sms.claro.com.br", phone.phone_sms_gateway_domains("claro_br"))

    def test_desconhecida(self):
        self.assertEqual(phone.phone_sms_gateway_domains("operadora_x"), [])

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_sms_gateway_domains("")


class TestPhoneNumberInUrlDetect(unittest.TestCase):
    def test_wa_me(self):
        result = phone.phone_number_in_url_detect("fala no https://wa.me/5521987654321")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["kind"], "wa.me")
        self.assertEqual(result[0]["number"], "5521987654321")

    def test_tel(self):
        result = phone.phone_number_in_url_detect("ligue <a href='tel:+5521987654321'>")
        self.assertEqual(result[0]["kind"], "tel")

    def test_sem_url(self):
        self.assertEqual(phone.phone_number_in_url_detect("texto sem link"), [])


class TestPhoneTelUriParse(unittest.TestCase):
    def test_parse(self):
        result = phone.phone_tel_uri_parse("tel:+55-21-98765-4321;phone-context=example.com")
        self.assertEqual(result["digits"], "5521987654321")
        self.assertEqual(result["params"]["phone-context"], "example.com")

    def test_sem_tel_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_tel_uri_parse("mailto:a@b.com")

    def test_vazio_erro(self):
        with self.assertRaises(ValidationError):
            phone.phone_tel_uri_parse("")


class TestPhoneCarrierMccMnc(unittest.TestCase):
    def test_tabela(self):
        table = phone.phone_carrier_mcc_mnc()
        self.assertEqual(table["72405"]["carrier"], "Claro")
        self.assertEqual(table["72402"]["carrier"], "TIM")
        self.assertTrue(all(entry["country"] == "Brasil" for entry in table.values()))


class TestPhoneOperatorCodeBr(unittest.TestCase):
    def test_csp(self):
        self.assertEqual(phone.phone_operator_code_br("21")["carrier"], "Claro/Embratel")
        self.assertEqual(phone.phone_operator_code_br(15)["carrier"], "Vivo")

    def test_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_operator_code_br("99")


class TestPhoneAreaCodeToRegion(unittest.TestCase):
    def test_regiao(self):
        result = phone.phone_area_code_to_region("21")
        self.assertEqual(result["region"], "Sudeste")
        self.assertEqual(result["city"], "Rio de Janeiro")

    def test_sul(self):
        self.assertEqual(phone.phone_area_code_to_region("51")["region"], "Sul")

    def test_desconhecido(self):
        with self.assertRaises(ValidationError):
            phone.phone_area_code_to_region("00")


class TestPhoneMaskDetect(unittest.TestCase):
    def test_mascarado(self):
        result = phone.phone_mask_detect("(21) 98765-****")
        self.assertTrue(result["masked"])
        self.assertIn("*", result["mask_chars"])
        self.assertEqual(result["visible_digits"], 7)

    def test_limpo(self):
        result = phone.phone_mask_detect("(21) 98765-4321")
        self.assertFalse(result["masked"])


if __name__ == "__main__":
    unittest.main()
