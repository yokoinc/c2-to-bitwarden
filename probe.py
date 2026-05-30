#!/usr/bin/env python3
"""Analyse SANS afficher les valeurs : pour chaque champ, longueur + caracteres exotiques.
Sert a trouver ce qui fait planter l'import (emoji/astral, format, controle...).

Usage : python3 probe.py bitwarden_007_item05.json bitwarden_016_item06.json
"""
import json
import sys
import unicodedata


def walk(v, path):
    if isinstance(v, str):
        if not v:
            return
        mx = max(ord(c) for c in v)
        non_ascii = sum(1 for c in v if ord(c) > 0x7F)
        astral = sum(1 for c in v if ord(c) > 0xFFFF)
        cats = {}
        specials = []
        for c in v:
            cp = ord(c)
            if cp > 0x7F:
                cat = unicodedata.category(c)
                cats[cat] = cats.get(cat, 0) + 1
                if cp > 0xFFFF or cat[0] == "C" or cat in ("So", "Sk", "Cf", "Co"):
                    tag = f"U+{cp:04X}({cat})"
                    if tag not in specials:
                        specials.append(tag)
        flag = "  <<< EXOTIQUE" if astral or specials else ""
        info = f"len={len(v)} maxcp=U+{mx:04X} nonascii={non_ascii} astral={astral}"
        if cats:
            info += f" cats={cats}"
        if specials:
            info += f" specials={specials[:15]}"
        print(f"  {path}: {info}{flag}")
    elif isinstance(v, dict):
        for k, val in v.items():
            walk(val, f"{path}.{k}")
    elif isinstance(v, list):
        for i, val in enumerate(v):
            walk(val, f"{path}[{i}]")


for src in sys.argv[1:]:
    with open(src, encoding="utf-8") as f:
        it = json.load(f)["items"][0]
    print(f"=== {src} : type={it.get('type')} name={it.get('name', '?')[:45]!r} fields={len(it.get('fields', []))}")
    walk(it, "")
    print()
