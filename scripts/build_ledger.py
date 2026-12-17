#!/usr/bin/env python3
"""倒窜货处理台账 · 数据构建脚本

用法：
    LEDGER_PASSWORD='你的密码' .venv/bin/python scripts/build_ledger.py \
        "2026年倒窜货台账修正版.xlsx"

流程：原始台账 xlsx -> ledger_parser 解析归并 -> 精简 payload
     -> gzip -> PBKDF2-SHA256(200000) + AES-256-GCM -> public/data.enc

输出文件 public/data.enc 可直接提交到 GitHub Pages 仓库（不含明文）。
如提供 --plain 可输出明文 JSON 到 build/ 目录，仅限本地核对，已被 .gitignore 排除。
"""
from __future__ import annotations

import argparse
import base64
import gzip
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ledger_parser import parse_workbook  # noqa: E402

ITERATIONS = 200_000
TZ = timezone(timedelta(hours=8))


def norm_name(value: str) -> str:
    return re.sub(r"\s+", "", str(value or ""))


def squash(value: str) -> str:
    """名称/商号展示用：删除全部空白（含换行、全角空格、不换行空格）。"""
    return re.sub(r"[\s\u3000\u00a0]+", "", str(value or ""))


def compact_case(case: dict) -> dict | None:
    """把解析结果压成前端消费的精简案件。"""
    return case


def build_payload(workbook: str) -> dict:
    raw = parse_workbook(workbook)

    # 人员规范化索引：按 (role, 去空格姓名) 找 canonical
    people_by_key: dict[tuple[str, str], dict] = {}
    for person in raw["people"]:
        role = person["roleCategories"][0]
        key = (role, norm_name(person["name"]))
        if key not in people_by_key:
            people_by_key[key] = {
                "n": squash(person["name"]),
                "r": role,
                "al": [squash(x) for x in (person.get("aliases") or [])],
                "ow": [squash(x) for x in (person.get("ownerNames") or [])],
                "cs": [],
            }

    cases: list[dict] = []
    # 先建立 case 精简记录，并记下 person -> case 关联（按 canonical 人员）
    person_case_index: dict[tuple[str, str], list[int]] = {}
    for case in raw["cases"]:
        idx = len(cases)
        dealer = squash(case.get("dealerName") or "")
        owner = squash(case.get("ownerName") or "")
        orig_dealer = squash(case.get("originalDealerName") or "")
        orig_owner = squash(case.get("originalOwnerName") or "")
        per_items = []
        for person in case.get("persons") or []:
            role = person["roleCategory"]
            key = (role, norm_name(person["name"]))
            canon = people_by_key.get(key)
            name = canon["n"] if canon else squash(person["name"])
            per_items.append([name, role, person.get("result") or ""])
            if canon is not None:
                person_case_index.setdefault(key, []).append(idx)

        item = {
            "i": idx + 1,
            "no": case.get("documentNumber") or "",
            "dt": case.get("documentDate") or "",
            "co": case.get("company") or "",
            "k": case.get("recordKind") or "",
            "pl": case.get("productLine") or "",
            "bu": case.get("businessUnit") or "",
            "cu": case.get("calculationUnit") or "",
            "sr": case.get("sourceRegion") or "",
            "tr": case.get("targetRegion") or "",
            "dn": dealer,
            "on": owner,
            "sn": squash(case.get("storeName") or ""),
            "st": squash(case.get("storeType") or ""),
            "ol": case.get("occurrenceLabel") or "",
            "q": round(float(case.get("quantityTotal") or 0), 2),
            "p": [
                [squash(p.get("name") or ""), round(float(p.get("quantity") or 0), 2)]
                for p in (case.get("products") or [])
            ],
            "per": per_items,
            "dec": case.get("decision") or "",
            "sq": str(case.get("sequence") or ""),
        }
        aliases = case.get("dealerAliases") or []
        if aliases:
            item["da"] = list(dict.fromkeys(squash(x) for x in aliases))
        if orig_dealer and orig_dealer != dealer:
            item["od"] = orig_dealer
        if orig_owner and orig_owner != owner:
            item["oo"] = orig_owner
        if case.get("specialType"):
            item["spt"] = case["specialType"]
        if case.get("specialSubtype"):
            item["sps"] = case["specialSubtype"]
        if case.get("specialRecipient"):
            item["spr"] = squash(case["specialRecipient"])
        if case.get("dealerSelfSale"):
            item["self"] = 1
        if case.get("remark"):
            item["rm"] = str(case["remark"]).strip()
        if case.get("dataWarnings"):
            item["w"] = list(case["dataWarnings"])
        if case.get("originalStoreName"):
            item["osn"] = squash(case["originalStoreName"])
        cases.append(item)

    # 数据修订：门店栏为 "/" 的经销商自销记录，不应生成门店对象（用户确认口径）
    removed_store_refs = 0
    repaired_stores = set()
    for item in cases:
        if not item.get("self"):
            continue
        if any(p[1] == "store" for p in item["per"]):
            for p in [p for p in item["per"] if p[1] == "store"]:
                repaired_stores.add(p[0])
            item["per"] = [p for p in item["per"] if p[1] != "store"]
            note = "原表窜货门店栏为“/”，按经销商自销倒窜货处理，未生成下线门店对象。"
            item.setdefault("w", [])
            if note not in item["w"]:
                item["w"].append(note)
            removed_store_refs += 1

    # 关联回人员
    for key, idxs in person_case_index.items():
        person = people_by_key[key]
        seen = []
        for idx in sorted(set(idxs)):
            item = cases[idx]
            # 被剔除的门店对象不再保留关联
            if not any(p[0] == person["n"] and p[1] == person["r"] for p in item["per"]):
                continue
            seen.append(idx + 1)
        person["cs"] = seen

    people = [p for p in people_by_key.values() if p["cs"]]
    # 清理无案件关联的 persona 不会保留
    leftovers = [p["n"] for p in people if not p["cs"]]
    if leftovers:
        print("WARN empty people dropped:", leftovers[:10])

    year = raw.get("sourceYear") or 2026
    year_data = {
        "stats": {
            "cases": len(cases),
            "people": len(people),
            "dealers": sum(1 for p in people if p["r"] == "dealer"),
            "stores": sum(1 for p in people if p["r"] == "store"),
            "staff": sum(1 for p in people if p["r"] in ("salesperson", "regional_manager")),
            "quantity": round(sum(c["q"] for c in cases), 2),
            "regions": len({v for c in cases for v in (c["sr"], c["tr"]) if v}),
            "special": sum(1 for c in cases if c.get("spt")),
            "byKind": {
                k: sum(1 for c in cases if c["k"] == k)
                for k in ("处罚", "整改", "规劝")
            },
        },
        "cases": cases,
        "people": people,
    }

    meta = {
        "title": "市场督察部工作台账",
        "ledger": "倒窜货处理台账",
        "org": "金徽酒股份有限公司",
        "dept": "市场督察部",
        "years": [year, year + 1],
        "year": year,
        "generatedAt": datetime.now(TZ).isoformat(timespec="seconds"),
        "sourceFile": Path(workbook).name,
        "sourceSha256": raw.get("sourceSha256") or "",
        "companies": raw.get("companies") or [],
        "recordKinds": raw.get("recordKinds") or ["处罚", "整改", "规劝"],
        "businessUnitOptionsByCompany": raw.get("businessUnitOptionsByCompany") or {},
        "roleOptions": raw.get("roleOptions") or [],
        "policy": raw.get("policy") or {},
        "dealerAliasGroups": raw.get("dealerAliasGroups") or [],
        "repairs": {"selfSaleStoreObjectsRemoved": removed_store_refs},
    }
    return {
        "schemaVersion": 3,
        "meta": meta,
        "years": {str(year): year_data},
    }


def encrypt(data: bytes, password: str) -> dict:
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    ct = AESGCM(key).encrypt(iv, data, None)
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {
        "v": 3,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": ITERATIONS,
        "enc": "gzip",
        "salt": b64(salt),
        "iv": b64(iv),
        "data": b64(ct),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("workbook")
    parser.add_argument("--out", default=str(ROOT / "public" / "data.enc"))
    parser.add_argument("--plain", default="")
    args = parser.parse_args()

    password = os.environ.get("LEDGER_PASSWORD", "")
    if len(password) < 8:
        raise SystemExit("LEDGER_PASSWORD 至少 8 位（export LEDGER_PASSWORD='...'）")

    payload = build_payload(args.workbook)
    plain = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    packed = gzip.compress(plain, compresslevel=9, mtime=0)
    env = encrypt(packed, password)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(env, separators=(",", ":")), encoding="utf-8")

    if args.plain:
        plain_path = Path(args.plain)
        plain_path.parent.mkdir(parents=True, exist_ok=True)
        plain_path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    meta = payload["meta"]
    year_stats = payload["years"][str(meta["year"])]["stats"]
    print(json.dumps({
        "out": str(out),
        "rawBytes": len(plain),
        "gzipBytes": len(packed),
        "encBytes": out.stat().st_size,
        "stats": year_stats,
        "repairs": meta["repairs"],
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
