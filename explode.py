#!/usr/bin/env python3
"""Eclate un fichier d'import Bitwarden en un fichier par item, pour isoler celui qui fait planter l'import.

Usage : python3 explode.py bitwarden_007.json bitwarden_016.json
Produit : bitwarden_007_item00.json, _item01.json, ...
"""
import json
import os
import sys

for src in sys.argv[1:]:
    with open(src, encoding="utf-8") as f:
        data = json.load(f)
    folders = data.get("folders", [])
    items = data.get("items", [])
    base = os.path.splitext(os.path.basename(src))[0]
    for i, it in enumerate(items):
        doc = {"encrypted": False, "folders": folders, "items": [it]}
        out = f"{base}_item{i:02d}.json"
        with open(out, "w", encoding="utf-8") as g:
            json.dump(doc, g, ensure_ascii=False, indent=2)
    print(f"{src}: {len(items)} items -> {base}_item00.json .. {base}_item{len(items) - 1:02d}.json")
