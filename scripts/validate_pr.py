#!/usr/bin/env python3
"""Validate a CommunityPacks pull request without executing PR code.

The workflow runs from the base branch with pull_request_target and reads the
PR head through the GitHub API. Every changed file must belong to a pack
folder under packs/<id>/ and the pack must carry a valid key.json + proof.json
signature. The authoritative key record is read from the private PackKeys
repository, so a stolen key.json cannot take over an existing pack.
"""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
PACKAGES_REPO = os.environ["GITHUB_REPOSITORY"]
TOKEN = os.environ.get("GITHUB_TOKEN", "")
PACKKEYS_REPO = os.environ.get("PACKKEYS_REPO", "CoolModpacker/PackKeys")
PACKKEYS_TOKEN = os.environ.get("PACKKEYS_TOKEN", "")
PR_NUMBER = os.environ["PR_NUMBER"]

ESCROW_KEY_ID = "sha256:43cde300dba1d591d039d2c2da8d0ae2b0d44e44f824cc0699abe28157237808"
ICON_LIMIT = 1 * 1024 * 1024
BANNER_LIMIT = 4 * 1024 * 1024
SCREENSHOT_LIMIT = 8 * 1024 * 1024
IMAGE_TOTAL_LIMIT = 32 * 1024 * 1024
PACK_LIMIT = 96 * 1024 * 1024
PROOF_PREFIX = "autosync-pack-proof-v1"


class ValidationError(Exception):
    pass


def request(url, token=None, accept="application/vnd.github+json"):
    headers = {
        "Accept": accept,
        "User-Agent": "AutoSync-verify/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        body = error.read().decode("utf-8", "replace")[:300]
        raise ValidationError(f"HTTP {error.code} для {url}: {body}") from error


def api(path, token=None):
    data = request(API + path, token)
    return None if data is None else json.loads(data.decode("utf-8"))


def raw(repo, sha, path):
    url = f"{RAW}/{repo}/{sha}/{urllib.parse.quote(path, safe='/')}"
    data = request(url, TOKEN, accept="*/*")
    if data is None:
        raise ValidationError(f"Не найден файл {path}")
    return data


def ensure_packkeys_access():
    data = api(f"/repos/{PACKKEYS_REPO}", PACKKEYS_TOKEN)
    if data is None:
        raise ValidationError(f"Нет доступа к приватному репозиторию {PACKKEYS_REPO}. "
                              "Проверьте секрет PACKKEYS_TOKEN.")


def fetch_packkeys(pack_id):
    path = f"/repos/{PACKKEYS_REPO}/contents/keys/{urllib.parse.quote(pack_id, safe='')}.json"
    data = api(path, PACKKEYS_TOKEN)
    if data is None:
        return None
    if data.get("encoding") != "base64" or not data.get("content"):
        raise ValidationError(f"Не удалось прочитать запись ключа {pack_id} в PackKeys")
    return json.loads(base64.b64decode(data["content"]).decode("utf-8"))


def sha512(data):
    return hashlib.sha512(data).hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def version_tuple(value):
    parts = []
    current = ""
    for char in value or "":
        if char.isdigit():
            current += char
        elif current:
            parts.append(int(current))
            current = ""
    if current:
        parts.append(int(current))
    return tuple(parts)


def canonical_proof(proof):
    files = proof["files"]
    lines = [
        PROOF_PREFIX,
        proof.get("packId", ""),
        proof.get("version", ""),
        proof.get("keyId", ""),
        proof.get("signedAt", ""),
    ]
    for path in sorted(files):
        lines.append(f"{path}:{files[path]}")
    return "\n".join(lines) + "\n"


def verify_signature(public_key_b64, canonical, signature_b64):
    try:
        public_der = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception as error:
        raise ValidationError(f"Некорректный base64 в ключе или подписи: {error}") from error
    with tempfile.TemporaryDirectory() as directory:
        key_der = os.path.join(directory, "key.der")
        key_pem = os.path.join(directory, "key.pem")
        sig = os.path.join(directory, "signature.bin")
        data = os.path.join(directory, "canonical.txt")
        with open(key_der, "wb") as handle:
            handle.write(public_der)
        with open(sig, "wb") as handle:
            handle.write(signature)
        with open(data, "wb") as handle:
            handle.write(canonical.encode("utf-8"))
        made = subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", key_der,
                               "-out", key_pem], capture_output=True)
        if made.returncode != 0:
            raise ValidationError("Публичный ключ не читается: " + made.stderr.decode("utf-8", "replace"))
        checked = subprocess.run(["openssl", "dgst", "-sha256", "-verify", key_pem,
                                  "-signature", sig, data], capture_output=True)
        if checked.returncode != 0:
            raise ValidationError("Подпись proof.json неверна: "
                                  + checked.stderr.decode("utf-8", "replace")[:200])


def check_image(path, data, limit, label):
    if not path.lower().endswith(".png"):
        raise ValidationError(f"{label}: поддерживается только PNG ({path})")
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValidationError(f"{label}: файл не является PNG ({path})")
    if len(data) > limit:
        raise ValidationError(f"{label}: {path} больше {limit // (1024 * 1024)} МБ")


def validate_pack(repo, head_sha, pack_id, tree_files, changed):
    prefix = f"packs/{pack_id}/"
    files = {entry["path"]: entry for entry in tree_files
             if entry["path"].startswith(prefix) and entry["type"] == "blob"}
    if not files:
        raise ValidationError(f"Сборка {pack_id}: нет файлов")

    total = sum(entry.get("size", 0) for entry in files.values())
    if total > PACK_LIMIT:
        raise ValidationError(f"Сборка {pack_id}: размер больше 96 МБ")

    def load(name):
        path = prefix + name
        if path not in files:
            raise ValidationError(f"Сборка {pack_id}: отсутствует {name}")
        return raw(repo, head_sha, path)

    pack_bytes = load("pack.json")
    key_bytes = load("key.json")
    proof_bytes = load("proof.json")
    pack = json.loads(pack_bytes.decode("utf-8"))
    key = json.loads(key_bytes.decode("utf-8"))
    proof = json.loads(proof_bytes.decode("utf-8"))

    if pack.get("schema") != 1 or pack.get("id") != pack_id:
        raise ValidationError(f"Сборка {pack_id}: некорректный pack.json (schema/id)")
    if not pack_id or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", pack_id):
        raise ValidationError(f"Сборка {pack_id}: ID должен быть 2-64 символа: строчные латинские буквы, цифры и дефис")
    if not pack.get("name") or len(pack.get("name", "")) > 80:
        raise ValidationError(f"Сборка {pack_id}: название от 1 до 80 символов")
    if not pack.get("version") or len(pack.get("version", "")) > 32:
        raise ValidationError(f"Сборка {pack_id}: некорректная версия")
    if not version_tuple(pack.get("version", "")):
        raise ValidationError(f"Сборка {pack_id}: версия должна содержать номер")
    if not pack.get("author") or not pack.get("contact"):
        raise ValidationError(f"Сборка {pack_id}: нужны author и contact")

    if key.get("schema") != 1 or key.get("packId") != pack_id:
        raise ValidationError(f"Сборка {pack_id}: key.json относится к другой сборке")
    if key.get("algorithm") != "RSA-3072" or key.get("status") != "active":
        raise ValidationError(f"Сборка {pack_id}: ключ должен быть RSA-3072 со статусом active")
    if key.get("contact") != pack.get("contact"):
        raise ValidationError(f"Сборка {pack_id}: contact в pack.json и key.json различается")
    if not key.get("contact") or len(key.get("contact", "")) > 200:
        raise ValidationError(f"Сборка {pack_id}: некорректный contact")

    try:
        public_der = base64.b64decode(key["publicKey"], validate=True)
    except Exception as error:
        raise ValidationError(f"Сборка {pack_id}: publicKey не base64") from error
    key_id = "sha256:" + sha256(public_der)
    if key_id != key.get("keyId"):
        raise ValidationError(f"Сборка {pack_id}: keyId не совпадает с публичным ключом")

    if proof.get("schema") != 1 or proof.get("packId") != pack_id:
        raise ValidationError(f"Сборка {pack_id}: proof.json относится к другой сборке")
    if proof.get("keyId") != key_id:
        raise ValidationError(f"Сборка {pack_id}: proof.json подписан другим ключом")
    if proof.get("version") != pack.get("version"):
        raise ValidationError(f"Сборка {pack_id}: версия proof.json не совпадает с pack.json")
    if proof.get("algorithm") != "SHA256withRSA":
        raise ValidationError(f"Сборка {pack_id}: алгоритм подписи должен быть SHA256withRSA")
    if not proof.get("signedAt"):
        raise ValidationError(f"Сборка {pack_id}: в proof.json нет signedAt")

    verify_signature(key["publicKey"], canonical_proof(proof), proof.get("signature", ""))

    proof_files = proof.get("files") or {}
    if "pack.json" not in proof_files or "key.json" not in proof_files:
        raise ValidationError(f"Сборка {pack_id}: proof.json не защищает pack.json и key.json")

    checked = {}
    for name, expected in proof_files.items():
        if name.startswith("/") or ".." in name.split("/") or "\\" in name:
            raise ValidationError(f"Сборка {pack_id}: недопустимый путь {name}")
        path = prefix + name
        if path not in files:
            raise ValidationError(f"Сборка {pack_id}: файл из proof.json отсутствует: {name}")
        data = raw(repo, head_sha, path)
        actual = sha512(data)
        if actual.lower() != expected.lower():
            raise ValidationError(f"Сборка {pack_id}: SHA-512 не совпадает для {name}")
        checked[name] = data

    for name in files:
        relative = name[len(prefix):]
        if relative in ("proof.json", "escrow.bin"):
            continue
        if relative not in proof_files:
            raise ValidationError(f"Сборка {pack_id}: файл не защищён proof.json: {relative}")

    if sha512(pack_bytes) != proof_files["pack.json"].lower():
        raise ValidationError(f"Сборка {pack_id}: pack.json изменён после подписи")

    variants = pack.get("variants") or {}
    if not variants:
        raise ValidationError(f"Сборка {pack_id}: в pack.json нет variants")
    for variant_name, variant in variants.items():
        manifest = (variant or {}).get("manifest")
        if not manifest:
            raise ValidationError(f"Сборка {pack_id}: вариант {variant_name} без манифеста")
        if manifest not in proof_files:
            raise ValidationError(f"Сборка {pack_id}: манифест {manifest} не защищён proof.json")
        if manifest not in checked:
            raise ValidationError(f"Сборка {pack_id}: манифест {manifest} отсутствует")
        manifest_json = json.loads(checked[manifest].decode("utf-8"))
        manifest_loader = (manifest_json.get("loader") or "").lower()
        if manifest_loader and manifest_loader != variant_name.split("-")[0].lower():
            raise ValidationError(f"Сборка {pack_id}: загрузчик манифеста {manifest} не совпадает")
        if manifest_json.get("version") not in (None, "", variant.get("version")):
            raise ValidationError(f"Сборка {pack_id}: версия манифеста {manifest} не совпадает")

    image_total = 0
    for name, data in checked.items():
        lower = name.lower()
        if lower.endswith((".png", ".jpg", ".jpeg")):
            image_total += len(data)
    if image_total > IMAGE_TOTAL_LIMIT:
        raise ValidationError(f"Сборка {pack_id}: суммарный размер изображений больше 32 МБ")

    images = []
    if pack.get("icon"):
        images.append((pack["icon"], ICON_LIMIT, "Иконка"))
    if pack.get("banner"):
        images.append((pack["banner"], BANNER_LIMIT, "Баннер"))
    for screenshot in pack.get("screenshots") or []:
        images.append((screenshot, SCREENSHOT_LIMIT, "Скриншот"))
    for image, limit, label in images:
        if image not in checked:
            raise ValidationError(f"Сборка {pack_id}: изображение {image} не защищено proof.json")
        check_image(image, checked[image], limit, label)

    record = fetch_packkeys(pack_id)
    escrow_path = prefix + "escrow.bin"
    if record is None:
        if escrow_path not in files:
            raise ValidationError(f"Сборка {pack_id}: для первой публикации нужен escrow.bin")
        escrow = load("escrow.bin").decode("utf-8", "replace").splitlines()
        fields = {}
        for line in escrow[1:]:
            if ":" in line:
                key_name, value = line.split(":", 1)
                fields[key_name.strip()] = value.strip()
        if not escrow or escrow[0].strip() != "AUTOSYNC-ESCROW-1":
            raise ValidationError(f"Сборка {pack_id}: неверный формат escrow.bin")
        if fields.get("pack") != pack_id or fields.get("keyId") != key_id:
            raise ValidationError(f"Сборка {pack_id}: escrow.bin относится к другой сборке или ключу")
        if fields.get("escrowKeyId") != ESCROW_KEY_ID:
            raise ValidationError(f"Сборка {pack_id}: escrow зашифрован не ключом CoolModpacker")
    else:
        if escrow_path in changed:
            raise ValidationError(f"Сборка {pack_id}: при обновлении escrow.bin не нужен")
        if record.get("keyId") != key_id:
            raise ValidationError(f"Сборка {pack_id}: обновление должно быть подписано "
                                  f"ключом {record.get('keyId')}, а не {key_id}")
        if record.get("status") != "active":
            raise ValidationError(f"Сборка {pack_id}: ключ в PackKeys не активен")
        if record.get("contact") != key.get("contact"):
            raise ValidationError(f"Сборка {pack_id}: контакт не совпадает с записью PackKeys")
        old_version = record.get("version")
        if old_version and version_tuple(pack.get("version")) <= version_tuple(old_version):
            raise ValidationError(f"Сборка {pack_id}: версия {pack.get('version')} должна быть "
                                  f"новее {old_version}")

    return {
        "id": pack_id,
        "version": pack.get("version"),
        "keyId": key_id,
        "first": record is None,
        "changed": sorted(changed),
    }


def main():
    if not PACKKEYS_TOKEN:
        raise ValidationError("Не задан секрет PACKKEYS_TOKEN")
    ensure_packkeys_access()
    pull = api(f"/repos/{PACKAGES_REPO}/pulls/{PR_NUMBER}", TOKEN)
    if pull is None:
        raise ValidationError("PR не найден")
    if pull.get("base", {}).get("ref") != "main":
        raise ValidationError("PR должен быть направлен в main")
    head_repo = (pull.get("head") or {}).get("repo") or {}
    head_repo_name = head_repo.get("full_name")
    if not head_repo_name:
        raise ValidationError("Исходный репозиторий PR удалён или недоступен")
    head_sha = pull["head"]["sha"]
    changed = []
    page = 1
    while True:
        files = api(f"/repos/{PACKAGES_REPO}/pulls/{PR_NUMBER}/files?per_page=100&page={page}", TOKEN)
        if not files:
            break
        for item in files:
            filename = item["filename"]
            if item.get("status") == "removed":
                raise ValidationError(f"В PR нельзя удалять файлы: {filename}")
            if item.get("mode") == "120000":
                raise ValidationError(f"Символические ссылки запрещены: {filename}")
            changed.append(filename)
        if len(files) < 100:
            break
        page += 1
    if not changed:
        raise ValidationError("PR не меняет файлов")
    for path in changed:
        if not path.startswith("packs/"):
            raise ValidationError(f"Менять можно только packs/**: {path}")
        parts = path.split("/")
        if len(parts) < 3 or not parts[1]:
            raise ValidationError(f"Некорректный путь: {path}")
        if ".." in parts or "\\" in path:
            raise ValidationError(f"Некорректный путь: {path}")

    pack_ids = sorted({path.split("/")[1] for path in changed})
    tree = api(f"/repos/{head_repo_name}/git/trees/{head_sha}?recursive=1", TOKEN)
    if tree is None:
        raise ValidationError("Не удалось прочитать дерево PR")
    tree_files = tree.get("tree", [])
    reports = []
    for pack_id in pack_ids:
        pack_changes = [path for path in changed if path.startswith(f"packs/{pack_id}/")]
        reports.append(validate_pack(head_repo_name, head_sha, pack_id, tree_files, pack_changes))
        print(f"OK: {pack_id} {reports[-1]['version']} ({'первая публикация' if reports[-1]['first'] else 'обновление'})")
        for path in pack_changes:
            print(f"  {path}")
    print(f"Проверено сборок: {len(reports)}")


if __name__ == "__main__":
    try:
        main()
    except ValidationError as error:
        print(f"ОШИБКА: {error}", file=sys.stderr)
        sys.exit(1)
    except Exception as error:
        print(f"ОШИБКА: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
