#!/usr/bin/env python3
"""违规违纪处理台账 · 生成加密数据 public/violation.enc

用法：
    LEDGER_PASSWORD='...' .venv/bin/python scripts/build_violation.py "2026年违规违纪台账修正版.xlsx"
可选：
    --plain build/violation.json  本地核对明文（不入库）
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_ledger import encrypt  # noqa: E402
from violation_parser import parse_violation_workbook  # noqa: E402

TZ = timezone(timedelta(hours=8))


def build_payload(workbook: str) -> dict:
    raw = parse_violation_workbook(workbook)
    year = raw["sourceYear"]
    cases = []
    for c in raw["cases"]:
        c = dict(c)
        c["i"] = c.pop("index")
        cases.append(c)
    people = raw["people"]
    empty_stats = {
        "cases": 0, "people": 0, "employees": 0, "dealers": 0, "regionalManagers": 0,
        "fineTotal": 0.0, "compensationTotal": 0.0, "byCompany": {}, "byLevel": {}, "warnings": 0,
    }
    meta = {
        "title": "市场督察部工作台账",
        "ledger": "违规违纪处理台账",
        "org": "金徽酒股份有限公司",
        "dept": "市场督察部",
        "year": year,
        "years": [year, year + 1],
        "generatedAt": datetime.now(TZ).isoformat(timespec="seconds"),
        "sourceFile": raw["sourceFile"],
        "sourceSha256": raw["sourceSha256"],
        "policy": raw["policy"],
        "companies": raw["companies"],
        "roleOptions": [
            {"val": "dealer", "label": "经销商"},
            {"val": "regional_manager", "label": "大区经理"},
            {"val": "salesperson", "label": "业务员"},
            {"val": "management", "label": "管理人员"},
            {"val": "executive", "label": "高管"},
            {"val": "other", "label": "其他"},
        ],
    }
    return {
        "schemaVersion": 1,
        "meta": meta,
        "years": {
            str(year): {"stats": raw["stats"], "cases": cases, "people": people},
            str(year + 1): {"stats": empty_stats, "cases": [], "people": []},
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("workbook")
    ap.add_argument("--out", default=str(ROOT / "public" / "violation.enc"))
    ap.add_argument("--plain", default="")
    args = ap.parse_args()
    password = os.environ.get("LEDGER_PASSWORD", "")
    if len(password) < 8:
        raise SystemExit("LEDGER_PASSWORD 至少 8 位")
    payload = build_payload(args.workbook)
    plain = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    packed = gzip.compress(plain, compresslevel=9, mtime=0)
    env = encrypt(packed, password)
    out = Path(args.out)
    out.write_text(json.dumps(env, separators=(",", ":")), encoding="utf-8")
    if args.plain:
        p = Path(args.plain)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({"out": str(out), "rawBytes": len(plain), "gzipBytes": len(packed), "encBytes": out.stat().st_size, "stats": payload["years"][str(payload["meta"]["year"])]["stats"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
