"""Testes da busca reversa de telefone (grupo G3, segunda parte) da expansão OSINT.

Fixtures sintéticas em memória, sem rede ao vivo: as funções do módulo
são offline e o ``FETCH`` do módulo é trocado por um mock que explode se
for chamado, para provar que nenhuma requisição acontece.

Nota de contagem: a tarefa pede 17 links, mas enumera 18 nomes de fontes;
os testes cobrem os 18 nomes enumerados.
"""

import unittest
from unittest.mock import Mock

from garbage_intel import net
from garbage_intel.errors import ValidationError
from garbage_intel.modules import osint_phone2_reverse as phone2

# Números sintéticos usados nas fixtures (não são números reais conhecidos).
BR_MOBILE = "+55 11 98765-4321"
BR_DIGITS_CC = "5511987654321"
BR_NATIONAL = "11987654321"
US_NUMBER = "+1 212 555 0123"
US_DIGITS_CC = "12125550123"
US_NATIONAL = "2125550123"

# URLs esperadas, montadas por concatenação como no módulo.
_SCHEME = "https:" + "//"

EXPECTED_LINKS_BR = {
    "tellows_br": _SCHEME + "www.tellows" + ".com.br" + "/num/" + BR_NATIONAL,
    "should_i_answer": _SCHEME + "www.shouldianswer" + ".com" + "/phone-number/" + BR_DIGITS_CC,
    "should_i_answer_br": _SCHEME + "br.shouldianswer" + ".net" + "/",
    "nocall": _SCHEME + "nocall" + ".io" + "/br/numero/" + BR_DIGITS_CC,
    "800notes": _SCHEME + "800notes" + ".com" + "/",
    "whocallsme": _SCHEME + "whocallsme" + ".com" + "/",
    "call_insider": _SCHEME + "callinsider" + ".com" + "/",
    "youmail": _SCHEME + "directory.youmail" + ".com" + "/",
    "truecaller_scam_checker": _SCHEME + "www.truecaller" + ".com" + "/scam-checker",
    "whosenumbers": _SCHEME + "www.whosenumbers" + ".com" + "/",
    "numlookup": _SCHEME + "numlookup" + ".com" + "/",
    "spy_dialer": _SCHEME + "spydialer" + ".com" + "/",
    "usphonebook": _SCHEME + "usphonebook" + ".com" + "/",
    "onelookup": _SCHEME + "www.1lookup" + ".io" + "/tools/who-called-me",
    "freecarrierlookup": _SCHEME + "freecarrierlookup" + ".com" + "/",
    "carrierlookup": _SCHEME + "www.carrierlookup" + ".com" + "/",
    "whos_called_uk": _SCHEME + "whos-called" + ".co.uk" + "/",
    "whocalledlookup_uk": _SCHEME + "whocalledlookup" + ".co.uk" + "/",
}

DEEP_LINK_KEYS = {"tellows_br", "should_i_answer", "nocall"}
SHOWS_NAME_KEYS = {"numlookup", "spy_dialer", "usphonebook", "onelookup"}
SPAM_KEYS = {"tellows_br", "should_i_answer", "nocall", "truecaller_scam_checker", "whosenumbers"}


class ReverseLinksTests(unittest.TestCase):
    def test_todas_as_fontes_enumeradas(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        self.assertEqual(set(links), set(EXPECTED_LINKS_BR))
        self.assertEqual(len(links), 18)

    def test_urls_exatas(self):
        self.assertEqual(phone2.phone2_reverse_links(BR_MOBILE), EXPECTED_LINKS_BR)

    def test_deep_link_tellows_usa_digitos_nacionais(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        self.assertEqual(links["tellows_br"], "https://www.tellows.com.br/num/11987654321")

    def test_deep_link_should_i_answer_usa_digitos_com_cc(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        self.assertEqual(links["should_i_answer"], "https://www.shouldianswer.com/phone-number/5511987654321")

    def test_deep_link_nocall_usa_digitos_com_cc(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        self.assertEqual(links["nocall"], "https://nocall.io/br/numero/5511987654321")

    def test_bases_sem_deep_link(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        self.assertEqual(links["should_i_answer_br"], "https://br.shouldianswer.net/")
        self.assertEqual(links["800notes"], "https://800notes.com/")
        self.assertEqual(links["whocallsme"], "https://whocallsme.com/")
        self.assertEqual(links["call_insider"], "https://callinsider.com/")
        self.assertEqual(links["youmail"], "https://directory.youmail.com/")
        self.assertEqual(links["truecaller_scam_checker"], "https://www.truecaller.com/scam-checker")
        self.assertEqual(links["whosenumbers"], "https://www.whosenumbers.com/")
        self.assertEqual(links["numlookup"], "https://numlookup.com/")
        self.assertEqual(links["spy_dialer"], "https://spydialer.com/")
        self.assertEqual(links["usphonebook"], "https://usphonebook.com/")
        self.assertEqual(links["onelookup"], "https://www.1lookup.io/tools/who-called-me")
        self.assertEqual(links["freecarrierlookup"], "https://freecarrierlookup.com/")
        self.assertEqual(links["carrierlookup"], "https://www.carrierlookup.com/")
        self.assertEqual(links["whos_called_uk"], "https://whos-called.co.uk/")
        self.assertEqual(links["whocalledlookup_uk"], "https://whocalledlookup.co.uk/")

    def test_deep_links_numero_americano(self):
        links = phone2.phone2_reverse_links(US_NUMBER)
        self.assertEqual(links["tellows_br"], "https://www.tellows.com.br/num/" + US_NATIONAL)
        self.assertEqual(links["should_i_answer"], "https://www.shouldianswer.com/phone-number/" + US_DIGITS_CC)
        self.assertEqual(links["nocall"], "https://nocall.io/br/numero/" + US_DIGITS_CC)

    def test_aceita_formato_nacional(self):
        links = phone2.phone2_reverse_links("11987654321")
        self.assertEqual(links["tellows_br"], "https://www.tellows.com.br/num/11987654321")
        self.assertEqual(links["should_i_answer"], "https://www.shouldianswer.com/phone-number/5511987654321")

    def test_todas_as_urls_sao_https(self):
        for key, url in phone2.phone2_reverse_links(BR_MOBILE).items():
            self.assertTrue(url.startswith("https://"), key)


class ReverseDirectoryTests(unittest.TestCase):
    def test_tem_uma_entrada_por_fonte(self):
        directory = phone2.phone2_reverse_directory(BR_MOBILE)
        self.assertEqual(len(directory), 18)
        self.assertEqual({entry["name"] for entry in directory}, set(EXPECTED_LINKS_BR))

    def test_campos_de_cada_entrada(self):
        for entry in phone2.phone2_reverse_directory(BR_MOBILE):
            for field in ("name", "url", "country", "reveals", "needs_form", "shows_name"):
                self.assertIn(field, entry)
            self.assertIsInstance(entry["needs_form"], bool)
            self.assertIsInstance(entry["shows_name"], bool)
            self.assertIn(entry["country"], ("BR", "US", "UK", "global"))

    def test_urls_iguais_aos_links(self):
        links = phone2.phone2_reverse_links(BR_MOBILE)
        for entry in phone2.phone2_reverse_directory(BR_MOBILE):
            self.assertEqual(entry["url"], links[entry["name"]])

    def test_shows_name_so_nas_quatro_de_diretorio(self):
        directory = phone2.phone2_reverse_directory(BR_MOBILE)
        shows_name = {entry["name"] for entry in directory if entry["shows_name"]}
        self.assertEqual(shows_name, SHOWS_NAME_KEYS)

    def test_needs_form_falso_so_nos_deep_links(self):
        directory = phone2.phone2_reverse_directory(BR_MOBILE)
        sem_form = {entry["name"] for entry in directory if not entry["needs_form"]}
        self.assertEqual(sem_form, DEEP_LINK_KEYS)

    def test_paises_por_fonte(self):
        by_name = {entry["name"]: entry for entry in phone2.phone2_reverse_directory(BR_MOBILE)}
        self.assertEqual(by_name["tellows_br"]["country"], "BR")
        self.assertEqual(by_name["should_i_answer_br"]["country"], "BR")
        self.assertEqual(by_name["nocall"]["country"], "BR")
        self.assertEqual(by_name["800notes"]["country"], "US")
        self.assertEqual(by_name["whocallsme"]["country"], "US")
        self.assertEqual(by_name["numlookup"]["country"], "US")
        self.assertEqual(by_name["spy_dialer"]["country"], "US")
        self.assertEqual(by_name["usphonebook"]["country"], "US")
        self.assertEqual(by_name["freecarrierlookup"]["country"], "US")
        self.assertEqual(by_name["whos_called_uk"]["country"], "UK")
        self.assertEqual(by_name["whocalledlookup_uk"]["country"], "UK")
        self.assertEqual(by_name["should_i_answer"]["country"], "global")
        self.assertEqual(by_name["truecaller_scam_checker"]["country"], "global")
        self.assertEqual(by_name["onelookup"]["country"], "global")
        self.assertEqual(by_name["carrierlookup"]["country"], "global")

    def test_reveals_explica_o_limite_do_scam_checker(self):
        by_name = {entry["name"]: entry for entry in phone2.phone2_reverse_directory(BR_MOBILE)}
        self.assertIn("golpe", by_name["truecaller_scam_checker"]["reveals"])
        self.assertIn("nome", by_name["truecaller_scam_checker"]["reveals"])


class SpamCheckLinksTests(unittest.TestCase):
    def test_so_as_de_reputacao_e_golpe(self):
        links = phone2.phone2_spam_check_links(BR_MOBILE)
        self.assertEqual(set(links), SPAM_KEYS)
        self.assertEqual(len(links), 5)

    def test_valores_iguais_aos_links(self):
        all_links = phone2.phone2_reverse_links(BR_MOBILE)
        spam = phone2.phone2_spam_check_links(BR_MOBILE)
        for key, url in spam.items():
            self.assertEqual(url, all_links[key])

    def test_truecaller_e_so_verificador_de_golpe(self):
        links = phone2.phone2_spam_check_links(BR_MOBILE)
        self.assertEqual(links["truecaller_scam_checker"], "https://www.truecaller.com/scam-checker")


class InvalidNumberTests(unittest.TestCase):
    def test_reverse_links_rejeita_invalido(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_reverse_links("não é um telefone")

    def test_reverse_directory_rejeita_invalido(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_reverse_directory("")

    def test_spam_check_rejeita_invalido(self):
        with self.assertRaises(ValidationError):
            phone2.phone2_spam_check_links("0800 123 4567")


class OfflineTests(unittest.TestCase):
    def test_fetch_padrao_e_o_do_projeto(self):
        self.assertIs(phone2.FETCH, net.fetch)

    def test_nenhuma_funcao_usa_rede(self):
        """Trocar FETCH por um mock que explode: tudo continua funcionando."""
        exploding = Mock(side_effect=AssertionError("não deveria haver rede"))
        old = phone2.FETCH
        phone2.FETCH = exploding
        try:
            phone2.phone2_reverse_links(BR_MOBILE)
            phone2.phone2_reverse_directory(BR_MOBILE)
            phone2.phone2_spam_check_links(BR_MOBILE)
        finally:
            phone2.FETCH = old
        exploding.assert_not_called()

    def test_sem_register_connector_no_modulo(self):
        with open(phone2.__file__, encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("register_connector", source)


if __name__ == "__main__":
    unittest.main()
