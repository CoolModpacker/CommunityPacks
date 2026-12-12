#!/usr/bin/env python3
"""Собирает index.json каталога сообщества из packs/<id>/pack.json.

Скрипт запускается в CI после слияния PR и не доверяет содержимому сборки:
он только переносит уже проверенные поля в индекс. Подпись, ключи и файлы
проверяет validate_pr.py до слияния.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKS = ROOT / "packs"
INDEX = ROOT / "index.json"
ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")


class BuildError(Exception):
    pass


def require(value, message):
    if value is None or (isinstance(value, str) and not value.strip()):
        raise BuildError(message)
    return value


def image_path(pack_dir, value, label):
    if not value:
        return None
    if value.startswith("http://") or value.startswith("https://"):
        raise BuildError(f"{pack_dir.name}: {label} должен быть файлом внутри сборки")
    path = (pack_dir / value.replace("\\", "/")).resolve()
    if not path.is_file():
        raise BuildError(f"{pack_dir.name}: {label} не найден: {value}")
    if path.suffix.lower() != ".png":
        raise BuildError(f"{pack_dir.name}: {label} должен быть PNG: {value}")
    return value.replace("\\", "/")


def load_pack(pack_dir):
    path = pack_dir / "pack.json"
    if not path.is_file():
        raise BuildError(f"{pack_dir.name}: нет pack.json")
    try:
        pack = json.loads(path.read_text(encoding="utf-8"))
    except Exception as error:
        raise BuildError(f"{pack_dir.name}: pack.json не читается: {error}") from error
    if not isinstance(pack, dict):
        raise BuildError(f"{pack_dir.name}: pack.json должен быть объектом")
    pack_id = require(pack.get("id"), f"{pack_dir.name}: нет id")
    if pack_id != pack_dir.name or not ID_PATTERN.fullmatch(pack_id):
        raise BuildError(f"{pack_dir.name}: id не совпадает с папкой или недопустим")
    if pack.get("schema") != 1:
        raise BuildError(f"{pack_dir.name}: schema должен быть 1")
    name = require(pack.get("name"), f"{pack_dir.name}: нет name")
    if len(name) > 80:
        raise BuildError(f"{pack_dir.name}: name длиннее 80 символов")
    version = require(pack.get("version"), f"{pack_dir.name}: нет version")
    if len(version) > 32:
        raise BuildError(f"{pack_dir.name}: version длиннее 32 символов")
    author = require(pack.get("author"), f"{pack_dir.name}: нет author")
    contact = require(pack.get("contact"), f"{pack_dir.name}: нет contact")
    if len(contact) > 200:
        raise BuildError(f"{pack_dir.name}: contact длиннее 200 символов")
    if not (pack_dir / "key.json").is_file() or not (pack_dir / "proof.json").is_file():
        raise BuildError(f"{pack_dir.name}: нет key.json или proof.json")

    screenshots = []
    for screenshot in pack.get("screenshots") or []:
        value = image_path(pack_dir, screenshot, "screenshot")
        if value:
            screenshots.append(value)

    return {
        "id": pack_id,
        "name": name,
        "description": pack.get("description") or "",
        "repo": "CoolModpacker/CommunityPacks",
        "branch": "main",
        "basePath": f"packs/{pack_id}",
        "icon": image_path(pack_dir, pack.get("icon"), "icon"),
        "banner": image_path(pack_dir, pack.get("banner"), "banner"),
        "screenshots": screenshots,
        "author": author,
        "contact": contact,
        "version": version,
        "updatedAt": pack.get("updatedAt") or "",
        "minecraft": [str(value) for value in (pack.get("minecraft") or [])],
        "loaders": [str(value) for value in (pack.get("loaders") or [])],
        "official": False,
        "community": True,
    }


def main():
    packs = []
    if PACKS.is_dir():
        for pack_dir in sorted(PACKS.iterdir(), key=lambda path: path.name):
            if not pack_dir.is_dir() or pack_dir.name.startswith("."):
                continue
            packs.append(load_pack(pack_dir))
    index = {"schema": 1, "packs": packs}
    INDEX.write_text(json.dumps(index, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"index.json: {len(packs)} сборок")


if __name__ == "__main__":
    try:
        main()
    except BuildError as error:
        print(f"ОШИБКА: {error}", file=sys.stderr)
        sys.exit(1)
