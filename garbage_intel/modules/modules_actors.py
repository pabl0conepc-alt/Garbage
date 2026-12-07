"""Atores de ameaça: resolução de aliases ATT&CK (grupo F, lote F04).

Resolve aliases de grupos de ameaça para o nome canônico ATT&CK, com uma
tabela local de grupos conhecidos (nomes públicos do MITRE ATT&CK) e suporte
a tabela fornecida pelo operador.

Tudo aqui é offline e só biblioteca padrão; nenhuma função faz requisição
de rede nem executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só trabalha com nomes públicos de grupos de
ameaça (MITRE ATT&CK) fornecidos pelo operador. Não resolve pessoas, não
busca dados pessoais e não faz doxxing.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "attack_group_alias_resolve",
]

# Grupos ATT&CK conhecidos: {nome canônico: {aliases, id}}.
# Nomes e aliases públicos do MITRE ATT&CK (enterprise).
_KNOWN_GROUPS: dict[str, dict[str, Any]] = {
    "APT28": {"id": "G0007", "aliases": ["Fancy Bear", "Sofacy", "Sednit", "STRONTIUM", "Pawn Storm", "Tsar Team"]},
    "APT29": {"id": "G0016", "aliases": ["Cozy Bear", "The Dukes", "NOBELIUM", "Midnight Blizzard", "UNC2452"]},
    "APT1": {"id": "G0006", "aliases": ["Comment Crew", "Comment Panda", "Byzantine Candor"]},
    "APT32": {"id": "G0050", "aliases": ["OceanLotus", "SeaLotus", "APT-C-00", "Cobalt Kitty"]},
    "APT33": {"id": "G0064", "aliases": ["Elfin", "Refined Kitten", "Magnallium", "Holmium"]},
    "APT41": {"id": "G0096", "aliases": ["Barium", "Winnti", "Wicked Panda", "Wicked Spider"]},
    "Lazarus Group": {"id": "G0032", "aliases": ["Hidden Cobra", "ZINC", "Diamond Sleet", "Guardians of Peace"]},
    "FIN7": {"id": "G0046", "aliases": ["Carbanak", "Carbon Spider", "Anunak"]},
    "FIN6": {"id": "G0037", "aliases": ["SKELETON SPIDER", "ITG08", "Magecart Group 6"]},
    "Sandworm Team": {"id": "G0034", "aliases": ["Sandworm", "Voodoo Bear", "BlackEnergy", "Telebots", "IRIDIUM", "Seashell Blizzard"]},
    "Turla": {"id": "G0010", "aliases": ["Snake", "Uroburos", "Venomous Bear", "Waterbug", "KRYPTON"]},
    "Equation": {"id": "G0020", "aliases": ["Equation Group"]},
    "APT19": {"id": "G0073", "aliases": ["Deep Panda", "Codoso", "C0d0s0", "Sunshop Group"]},
    "APT18": {"id": "G0026", "aliases": ["Dynamite Panda", "Threat Group-3390", "TG-3390"]},
    "APT12": {"id": "G0005", "aliases": ["Numbered Panda", "IXESHE", "DynCalc"]},
    "APT17": {"id": "G0025", "aliases": ["Deputy Dog", "Aurora Panda", "Tailgater"]},
    "APT3": {"id": "G0022", "aliases": ["Gothic Panda", "Pirpi", "UPS Team", "Buckeye"]},
    "APT30": {"id": "G0013", "aliases": ["Naikon", "Override Panda"]},
    "APT10": {"id": "G0045", "aliases": ["Stone Panda", "MenuPass", "Red Apollo", "CVNX"]},
    "APT34": {"id": "G0057", "aliases": ["OilRig", "Helix Kitten", "Cobalt Gypsy", "Crambus"]},
    "APT35": {"id": "G0059", "aliases": ["Charming Kitten", "Newscaster", "Ajax Security Team", "Phosphorus"]},
    "APT37": {"id": "G0067", "aliases": ["ScarCruft", "Reaper", "Group123", "Venus 121"]},
    "APT38": {"id": "G0082", "aliases": ["BlueNoroff", "Stardust Chollima", "BeagleBoyz"]},
    "APT39": {"id": "G0087", "aliases": ["Chafer", "Remix Kitten", "Cadell"]},
    "APT40": {"id": "G0095", "aliases": ["Leviathan", "Kryptonite Panda", "Gadolinium", "TEMP.Periscope"]},
    "Dragonfly": {"id": "G0035", "aliases": ["Dragonfly 2.0", "Energetic Bear", "Crouching Yeti", "Berserk Bear", "TEMP.Isotope"]},
    "MuddyWater": {"id": "G0069", "aliases": ["Seedworm", "TEMP.Zagros", "Static Kitten", "Mercury"]},
    "Chimera": {"id": "G0115", "aliases": []},
    "Emotet": {"id": "G0065", "aliases": ["MUMMY SPIDER"]},
    "TrickBot Group": {"id": "G0098", "aliases": ["TrickBot", "Wizard Spider", "UNC1878"]},
    "Conti": {"id": "G0104", "aliases": ["Wizard Spider"]},
    "REvil": {"id": "G0103", "aliases": ["Sodinokibi", "Sodin", "PINCHY SPIDER"]},
    "DarkSide": {"id": "G0108", "aliases": ["Carbon Spider", "BlackMatter"]},
    "Scattered Spider": {"id": "G1015", "aliases": ["UNC3944", "Octo Tempest", "0ktapus"]},
    "Kimsuky": {"id": "G0094", "aliases": ["Velvet Chollima", "Black Banshee", "Thallium"]},
    "Konni Group": {"id": "G0091", "aliases": ["Konni", "Opal Sleet"]},
    "Gamaredon Group": {"id": "G0047", "aliases": ["Gamaredon", "Primitive Bear", "Shuckworm", "Aqua Blizzard"]},
}


def _normalize_name(name: str) -> str:
    """Normaliza um nome de grupo (minúsculas, espaços colapsados)."""
    return re.sub(r"\s+", " ", name.strip()).lower()


def _build_index(groups: dict[str, dict[str, Any]] | None) -> dict[str, str]:
    """Índice nome normalizado (canônico ou alias) -> nome canônico."""
    index: dict[str, str] = {}
    source = groups if groups is not None else _KNOWN_GROUPS
    for canonical, info in source.items():
        index[_normalize_name(canonical)] = canonical
        for alias in info.get("aliases", []) or []:
            index[_normalize_name(str(alias))] = canonical
    return index


def attack_group_alias_resolve(name: Any, groups: Any = None) -> dict[str, Any]:
    """Resolve aliases de um grupo de ameaça para o nome canônico ATT&CK.

    ``name`` é o nome ou alias (ex.: ``"Fancy Bear"`` -> ``"APT28"``).
    ``groups`` opcional é uma tabela própria (``{canônico: {"id": ..., 
    "aliases": [...]}}``) que substitui a tabela embutida. Devolve o nome
    canônico, o id ATT&CK, os aliases conhecidos e se o grupo é conhecido.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name must be a non-empty string")
    table = None
    if groups is not None:
        if not isinstance(groups, dict) or not groups:
            raise ValidationError("groups must be a non-empty dict")
        table = {}
        for canonical, info in groups.items():
            if not isinstance(info, dict):
                raise ValidationError("group entries must be dicts")
            table[str(canonical)] = {
                "id": str(info.get("id", "")),
                "aliases": [str(a) for a in info.get("aliases", []) or []],
            }
    index = _build_index(table)
    source = table if table is not None else _KNOWN_GROUPS
    normalized = _normalize_name(name)
    canonical = index.get(normalized)
    if canonical is None:
        return {"name": name.strip(), "canonical": None, "known": False,
                "group_id": None, "aliases": [],
                "suggestion": None}
    info = source[canonical]
    aliases = sorted(str(a) for a in info.get("aliases", []) or [])
    suggestion = None
    if _normalize_name(canonical) != normalized:
        suggestion = canonical
    return {"name": name.strip(), "canonical": canonical, "known": True,
            "group_id": str(info.get("id", "")) or None,
            "aliases": aliases, "suggestion": suggestion}
