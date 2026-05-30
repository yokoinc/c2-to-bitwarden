#!/usr/bin/env python3
"""
Convertit un export CSV Synology C2 Password en JSON importable par Vaultwarden / Bitwarden.

C2 range plusieurs types d'objets dans la colonne "Others" (JSON) :
  - Cartes bancaires (Card_*)        -> Bitwarden "Carte" (type 3)
  - Contacts / identites (Contact_*) -> Bitwarden "Identite" (type 4)
  - Notes securisees (Secure_Note)   -> Bitwarden "Note securisee" (type 2)
  - Comptes mail (Email_*)           -> Bitwarden "Identifiant" (type 1)
  - Identifiants + autofill (Custom) -> Bitwarden "Identifiant" (type 1)
Tout ce qui n'a pas de champ Bitwarden dedie est conserve en champ personnalise (rien n'est perdu).

Usage :
    python c2_to_bitwarden.py export.csv               # convertit -> bitwarden.json
    python c2_to_bitwarden.py export.csv -o coffre.json
    python c2_to_bitwarden.py export.csv --inspect       # structure, aucun secret
    python c2_to_bitwarden.py export.csv --anonymize     # copie scrubbed partageable
    python c2_to_bitwarden.py export.csv --skip-autofill # ignore les champs d'autofill (le bruit)

Import : Vaultwarden > Outils > Importer des donnees > "Bitwarden (json)".
Tout reste local. Supprime le CSV et le JSON en clair une fois l'import verifie.
"""

import argparse
import csv
import json
import os
import re
import sys
import uuid
from collections import Counter

TRUTHY = {"true", "1", "yes", "oui", "y", "favorite", "favourite", "star", "vrai"}
# Cles "structurelles" de Others (meta, pas des donnees) -> conservees lors de l'anonymisation.
SAFE_OTHERS_KEYS = {"Type", "AutofillWeb_Type", "AutofillWeb_Title", "AutofillWeb_Selector",
                    "Password_Title", "Text_Title", "Email_Server_Type", "Email_SSL", "Card_Type"}

# Cles Others explicitement traitees. TOUTE autre cle -> champ perso "C2: ..." + avertissement,
# pour qu'aucun type C2 jamais rencontre (compte bancaire, etc.) ne soit perdu en silence.
HANDLED_OTHERS_KEYS = {
    "Type", "Custom", "Login_Autosave_Web_Anti_Selectors",
    "Card_CVV", "Card_Expiry", "Card_Name", "Card_Number", "Card_PIN", "Card_Type",
    "Contact_First_Name", "Contact_Last_Name", "Contact_Email", "Contact_Phone",
    "Contact_Address", "Contact_Birthday", "Contact_Gender", "Contact_Job",
    "Email_Email", "Email_Password", "Email_SSL", "Email_Server_Type",
    "Secure_Note",
}


def is_truthy(value):
    return str(value or "").strip().lower() in TRUTHY


def nonempty(v):
    return v is not None and str(v).strip() != ""


def get(d, key):
    v = d.get(key)
    return v if nonempty(v) else None


def s(v):
    """Force une valeur 'chaine ou None' pour les champs Bitwarden types (login/card/identity).
    Un dict/list dans un de ces champs (ex: identity.address1) fait planter l'import cote client
    (memory access out of bounds). On ne met donc JAMAIS autre chose qu'une chaine ou null."""
    if v is None:
        return None
    if isinstance(v, str):
        return v if v.strip() else None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def split_urls(cell):
    if not cell:
        return []
    urls = []
    for line in cell.replace("\r", "\n").split("\n"):
        for piece in line.split(","):
            piece = piece.strip()
            if piece:
                urls.append(piece)
    return urls


def field(name, value, hidden=False):
    name = str(name).strip()
    if len(name) > 200:
        name = name[:197] + "..."
    return {"name": name, "value": str(value), "type": 1 if hidden else 0}


def custom_fields_from_array(custom, skip_autofill=False):
    fields = []
    for e in custom or []:
        if not isinstance(e, dict):
            continue
        etype = str(e.get("Type", ""))
        if etype == "AutofillWeb":
            if skip_autofill:
                continue
            title = e.get("AutofillWeb_Title") or "Champ"
            value = e.get("AutofillWeb")
            hidden = str(e.get("AutofillWeb_Type", "")).lower() in {"password", "hidden", "secret"}
        elif etype == "Password":
            title = e.get("Password_Title") or "Mot de passe"
            value = e.get("Password")
            hidden = True
        elif etype == "Text":
            title = e.get("Text_Title") or "Texte"
            value = e.get("Text") if e.get("Text") is not None else e.get("Value")
            hidden = False
        else:
            title = e.get("Type") or "Champ"
            value = e.get("AutofillWeb") or e.get("Value") or e.get("Password")
            hidden = False
        if not nonempty(value):
            continue
        fields.append(field(title, value, hidden=hidden))
    return fields


def parse_expiry(raw):
    """'12/26', '12/2026', '12 - 26' -> ('12', '2026'). Sinon (None, None)."""
    m = re.search(r"(\d{1,2})\s*[/\-.]\s*(\d{2,4})", str(raw or ""))
    if not m:
        return None, None
    month = str(int(m.group(1)))
    year = m.group(2)
    if len(year) == 2:
        year = "20" + year
    return month, year


def build_item(row, skip_autofill=False):
    name = (row.get("Display_Name") or "").strip()
    notes = (row.get("Notes") or "").strip()

    others = {}
    extra = []
    raw_others = (row.get("Others") or "").strip()
    if raw_others:
        try:
            parsed = json.loads(raw_others)
            if isinstance(parsed, dict):
                others = parsed
        except (ValueError, TypeError):
            extra.append(field("Others (brut)", raw_others, hidden=True))

    fields = custom_fields_from_array(others.get("Custom"), skip_autofill=skip_autofill) + extra

    t_user = (row.get("Login_Username") or "").strip()
    t_pass = row.get("Login_Password") or ""
    t_urls = split_urls(row.get("Login_URLs") or "")
    t_totp = (row.get("Login_TOTP") or "").strip()

    item = {
        "id": str(uuid.uuid4()),
        "organizationId": None,
        "folderId": None,
        "reprompt": 0,
        "name": name or (t_urls[0] if t_urls else t_user) or "(sans nom)",
        "notes": notes or None,
        "favorite": is_truthy(row.get("Favorite")),
        "fields": fields,
        "collectionIds": None,
    }

    if any(get(others, k) for k in ("Card_Number", "Card_CVV", "Card_Name", "Card_Expiry", "Card_PIN")):
        kind = "card"
        month, year = parse_expiry(others.get("Card_Expiry"))
        if month is None and get(others, "Card_Expiry"):
            fields.append(field("Expiration", others["Card_Expiry"]))
        if get(others, "Card_PIN"):
            fields.append(field("PIN", others["Card_PIN"], hidden=True))
        item["type"] = 3
        item["card"] = {
            "cardholderName": s(get(others, "Card_Name")),
            "brand": s(get(others, "Card_Type")),
            "number": s(get(others, "Card_Number")),
            "expMonth": month,
            "expYear": year,
            "code": s(get(others, "Card_CVV")),
        }
    elif any(get(others, k) for k in ("Contact_First_Name", "Contact_Last_Name", "Contact_Email",
                                      "Contact_Phone", "Contact_Address")):
        kind = "identity"
        for label, key in (("Date de naissance", "Contact_Birthday"),
                           ("Genre", "Contact_Gender"),
                           ("Profession", "Contact_Job")):
            if get(others, key):
                fields.append(field(label, others[key]))
        # Contact_Address peut etre une chaine OU un objet {Address, City_Town, Postal, Location}.
        addr = others.get("Contact_Address")
        address1 = city = postal = country = None
        if isinstance(addr, dict):
            address1 = s(addr.get("Address") or addr.get("Street"))
            city = s(addr.get("City_Town") or addr.get("City"))
            postal = s(addr.get("Postal") or addr.get("Postal_Code") or addr.get("Zip"))
            country = s(addr.get("Location") or addr.get("Country"))
            mapped = {"Address", "Street", "City_Town", "City", "Postal", "Postal_Code", "Zip", "Location", "Country"}
            for k, v in addr.items():
                if k not in mapped and nonempty(v):
                    fields.append(field(f"Adresse - {k}", v))
        else:
            address1 = s(addr)

        item["type"] = 4
        item["identity"] = {
            "title": None,
            "firstName": s(get(others, "Contact_First_Name")),
            "middleName": None,
            "lastName": s(get(others, "Contact_Last_Name")),
            "address1": address1,
            "address2": None, "address3": None,
            "city": city, "state": None, "postalCode": postal, "country": country,
            "company": None,
            "email": s(get(others, "Contact_Email")),
            "phone": s(get(others, "Contact_Phone")),
            "ssn": None, "username": None,
            "passportNumber": None, "licenseNumber": None,
        }
    elif get(others, "Secure_Note"):
        kind = "note"
        item["type"] = 2
        item["secureNote"] = {"type": 0}
        item["notes"] = "\n\n".join(x for x in [notes, str(others["Secure_Note"])] if x) or None
    elif get(others, "Email_Email"):
        kind = "login"
        if get(others, "Email_Server_Type"):
            fields.append(field("Type de serveur", others["Email_Server_Type"]))
        if others.get("Email_SSL") is not None:
            fields.append(field("SSL", others["Email_SSL"]))
        item["type"] = 1
        item["login"] = {
            "uris": [{"match": None, "uri": u} for u in t_urls],
            "username": s(get(others, "Email_Email")),
            "password": s(others.get("Email_Password")),
            "totp": None,
        }
    else:
        kind = "login"
        item["type"] = 1
        item["login"] = {
            "uris": [{"match": None, "uri": u} for u in t_urls],
            "username": t_user or None,
            "password": (t_pass or None),
            "totp": t_totp or None,
        }

    # Securite : si un objet non-login traine des identifiants en haut de ligne, on ne les perd pas.
    if kind in ("card", "identity", "note"):
        if t_user:
            fields.append(field("Identifiant (C2)", t_user))
        if t_pass:
            fields.append(field("Mot de passe (C2)", t_pass, hidden=True))
        for u in t_urls:
            fields.append(field("URL (C2)", u))

    # Filet anti-perte : toute cle Others non traitee est conservee en champ perso (et signalee).
    unmapped = []
    for k, v in others.items():
        if k in HANDLED_OTHERS_KEYS or not nonempty(v):
            continue
        fields.append(field(f"C2: {k}", s(v)))
        unmapped.append(k)

    return kind, item, (row.get("Tag") or "").strip(), unmapped


def convert(input_path, skip_autofill=False):
    folders = {}
    items = []
    skipped = 0
    kinds = Counter()
    unmapped = Counter()

    with open(input_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        headers = reader.fieldnames or []
        for row in reader:
            if not any((row.get(c) or "").strip() for c in headers):
                skipped += 1
                continue
            kind, item, tag, item_unmapped = build_item(row, skip_autofill=skip_autofill)
            if tag:
                item["folderId"] = folders.setdefault(tag, str(uuid.uuid4()))
            items.append(item)
            kinds[kind] += 1
            for k in item_unmapped:
                unmapped[k] += 1

    return items, skipped, kinds, folders, unmapped


def _bw_doc(items, folders):
    return {
        "encrypted": False,
        "folders": [{"id": fid, "name": n} for n, fid in folders.items()],
        "items": items,
    }


def _write_json(obj, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)


def write_output(items, folders, output_path, split=0):
    """Ecrit un seul fichier, ou plusieurs morceaux de `split` entrees chacun.
    Chaque morceau embarque la liste des dossiers pour que les references tiennent."""
    if not split or split <= 0:
        _write_json(_bw_doc(items, folders), output_path)
        return [output_path]
    root, ext = os.path.splitext(output_path)
    files = []
    for idx, start in enumerate(range(0, len(items), split), start=1):
        path = f"{root}_{idx:03d}{ext}"
        _write_json(_bw_doc(items[start:start + split], folders), path)
        files.append(path)
    return files


def lint(input_path, skip_autofill=False):
    """Cherche les caracteres qui font planter les importateurs (controle, surrogates, invisibles)."""
    items, _, _, _, _ = convert(input_path, skip_autofill=skip_autofill)
    problems = []

    def scan(value, path, item_name):
        if isinstance(value, str):
            for ch in value:
                cp = ord(ch)
                if cp < 0x20 and ch not in "\t\n\r":
                    problems.append((item_name, path, f"controle U+{cp:04X}"))
                    return
                if 0xD800 <= cp <= 0xDFFF:
                    problems.append((item_name, path, f"surrogate U+{cp:04X}"))
                    return
                if cp in (0x0000, 0x200B, 0x200E, 0x200F, 0xFEFF):
                    problems.append((item_name, path, f"invisible U+{cp:04X}"))
                    return
        elif isinstance(value, dict):
            for k, v in value.items():
                scan(v, f"{path}.{k}", item_name)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                scan(v, f"{path}[{i}]", item_name)

    for it in items:
        scan(it, "", str(it.get("name", "?")))

    if not problems:
        print("Aucun caractere suspect trouve. Le JSON est propre de ce cote-la.")
    else:
        print(f"{len(problems)} champ(s) avec caractere suspect :")
        for name, path, why in problems[:80]:
            print(f"  [{name[:45]}]{path} -> {why}")


def sizes(input_path, skip_autofill=False, top=20):
    """Liste les entrees les plus lourdes (octets JSON) pour reperer ce qui fait planter le coffre web."""
    items, _, _, _, _ = convert(input_path, skip_autofill=skip_autofill)
    sized = []
    for it in items:
        n = len(json.dumps(it, ensure_ascii=False).encode("utf-8"))
        sized.append((n, str(it.get("name", "?")), it.get("type")))
    sized.sort(reverse=True)
    types = {1: "login", 2: "note", 3: "carte", 4: "identite"}
    print(f"Top {top} entrees les plus lourdes (sur {len(items)}) :")
    for n, name, t in sized[:top]:
        print(f"  {n:>9} o  {types.get(t, t):9}  {name[:60]}")
    print(f"Plus grosse : {sized[0][0]} o   |   total : {sum(s for s, _, _ in sized)} o")


def inspect(input_path):
    rows = 0
    col_fill = Counter()
    others_ok = 0
    others_bad = 0
    type_values = Counter()
    top_keys = set()
    custom_types = Counter()
    autofill_field_types = Counter()
    titles = set()

    with open(input_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        headers = reader.fieldnames or []
        for row in reader:
            rows += 1
            for col in headers:
                if (row.get(col) or "").strip():
                    col_fill[col] += 1
            raw = (row.get("Others") or "").strip()
            if not raw:
                continue
            try:
                data = json.loads(raw)
            except (ValueError, TypeError):
                others_bad += 1
                continue
            others_ok += 1
            if isinstance(data, dict):
                top_keys.update(data.keys())
                if data.get("Type"):
                    type_values[str(data["Type"])] += 1
                for entry in data.get("Custom", []):
                    if isinstance(entry, dict):
                        if entry.get("Type"):
                            custom_types[str(entry["Type"])] += 1
                        if entry.get("AutofillWeb_Type"):
                            autofill_field_types[str(entry["AutofillWeb_Type"])] += 1
                        if entry.get("AutofillWeb_Title"):
                            titles.add(str(entry["AutofillWeb_Title"]))

    print("=== Inspection (aucune valeur secrete affichee) ===")
    print(f"Colonnes : {headers}")
    print(f"Entrees : {rows}")
    print("\nRemplissage des colonnes :")
    for col in headers:
        print(f"  {col}: {col_fill.get(col, 0)}")
    print(f"\nOthers : {others_ok} avec contenu, {others_bad} non parsables.")
    print(f"  Type (1er niveau) -> {dict(type_values)}")
    print(f"  Cles 1er niveau   -> {sorted(top_keys)}")
    print(f"  Custom 'Type'     -> {dict(custom_types)}")
    print(f"  AutofillWeb_Type  -> {dict(autofill_field_types)}")
    print(f"  Titres distincts  -> {len(titles)}")


def _redact_scalar(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return 0
    if v is None:
        return None
    return "REDACTED" if str(v).strip() else ""


def _walk_redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in SAFE_OTHERS_KEYS and not isinstance(v, (dict, list)):
                out[k] = v
            elif isinstance(v, (dict, list)):
                out[k] = _walk_redact(v)
            else:
                out[k] = _redact_scalar(v)
        return out
    if isinstance(obj, list):
        return [_walk_redact(x) for x in obj]
    return _redact_scalar(obj)


def redact_others(raw):
    raw = (raw or "").strip()
    if not raw:
        return ""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return "REDACTED_NON_JSON"
    return json.dumps(_walk_redact(data), ensure_ascii=False, indent=2)


def anonymize(input_path, output_path):
    tag_map = {}
    with open(input_path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        headers = reader.fieldnames or []
        out_rows = []
        for row in reader:
            new = {}
            for col in headers:
                val = row.get(col) or ""
                if col == "Others":
                    new[col] = redact_others(val)
                elif col == "Login_URLs":
                    new[col] = "\n".join(["https://example.com"] * len(split_urls(val)))
                elif col == "Login_Username":
                    new[col] = "user@example.com" if val.strip() else ""
                elif col == "Login_TOTP":
                    new[col] = "REDACTED_TOTP" if val.strip() else ""
                elif col == "Tag":
                    t = val.strip()
                    new[col] = tag_map.setdefault(t, f"Tag_{len(tag_map) + 1}") if t else ""
                elif col in ("Login_URL_Match_Rules", "Tag_Color", "Favorite"):
                    new[col] = val
                else:
                    new[col] = "REDACTED" if val.strip() else ""
            out_rows.append(new)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=headers)
        writer.writeheader()
        writer.writerows(out_rows)
    return len(out_rows)


def main():
    parser = argparse.ArgumentParser(description="Convertit un export C2 Password en JSON Bitwarden.")
    parser.add_argument("input", help="CSV exporte depuis C2 Password")
    parser.add_argument("-o", "--output", default="bitwarden.json", help="Fichier de sortie")
    parser.add_argument("--inspect", action="store_true", help="Analyse la structure (aucun secret)")
    parser.add_argument("--anonymize", action="store_true", help="Copie anonymisee partageable")
    parser.add_argument("--skip-autofill", action="store_true", help="Ignore les champs d'autofill (le bruit)")
    parser.add_argument("--split", type=int, default=0, metavar="N",
                        help="Decoupe la sortie en fichiers de N entrees (contourne l'erreur WASM 'memory access out of bounds')")
    parser.add_argument("--sizes", action="store_true", help="Liste les entrees les plus lourdes (diagnostic)")
    parser.add_argument("--lint", action="store_true", help="Cherche les caracteres susceptibles de casser l'import")
    args = parser.parse_args()

    try:
        if args.inspect:
            inspect(args.input)
            return
        if args.sizes:
            sizes(args.input, skip_autofill=args.skip_autofill)
            return
        if args.lint:
            lint(args.input, skip_autofill=args.skip_autofill)
            return
        if args.anonymize:
            out = "export_anonymise.csv" if args.output == "bitwarden.json" else args.output
            n = anonymize(args.input, out)
            print(f"{n} lignes anonymisees -> {out} (partageable sans risque).")
            return
        items, skipped, kinds, folders, unmapped = convert(args.input, skip_autofill=args.skip_autofill)
        files = write_output(items, folders, args.output, split=args.split)
    except FileNotFoundError:
        sys.exit(f"Fichier introuvable : {args.input}")
    except KeyError as e:
        sys.exit(f"Colonne absente du CSV : {e}. Ca ne ressemble pas a un export C2 Password.")

    labels = {"login": "identifiants", "card": "cartes", "identity": "identites", "note": "notes securisees"}
    print(f"{len(items)} entrees converties, {skipped} ignorees (vides).")
    for k in ("login", "card", "identity", "note"):
        print(f"  {labels[k]}: {kinds.get(k, 0)}")
    print(f"  dossiers (tags): {len(folders)}")
    if unmapped:
        print("ATTENTION : champs C2 non reconnus, conserves en champs perso 'C2: ...' (a verifier) :")
        for k, c in unmapped.most_common():
            print(f"  C2: {k} ({c})")
    if len(files) == 1:
        print(f"Fichier ecrit : {files[0]}")
    else:
        print(f"{len(files)} fichiers ecrits : {files[0]} ... {files[-1]}")
        print("Importe-les UN PAR UN dans Vaultwarden (chaque fichier separement).")
    print("Import : Vaultwarden > Outils > Importer des donnees > 'Bitwarden (json)'.")


if __name__ == "__main__":
    main()
