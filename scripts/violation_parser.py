#!/usr/bin/env python3
"""2026 年违规违纪台账解析器（市场督察部工作台账 · 违规违纪处理台账）

输出可直接加密发布的 payload（schema 见 build_violation.py）。
在原 codex 版解析口径上做了以下核对与修订：
- 全部姓名 / 单位名去掉空白（含换行、全角空格、不换行空格）；
- 大区经理只按“职级+姓名”紧邻表述或本行免职表述识别，排除“事业部总经理”误判；
- 员工处分按《员工违规违纪管理办法（试行）》四级归类；免职、已离职、取消签约、纯经济处理等单列为“其他处理”，不计入纪律处分累计；
- 经销商按经销商处理口径（警告 / 严重警告 / 解除合作 / 经济处理）单列，不计入员工处分累计；
- 姓名列缺失时仍从处理结果补全（王海龙），保留数据提示；
- 金额（罚款 / 退赔）支持“各 150”“1568 元罚款”等写法。
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

import openpyxl

COMPANY_BY_SHEET = {
    "省内": "省内销售公司",
    "西安": "西安销售公司",
    "青海": "青海销售公司",
    "北方公司": "北方公司",
    "银川": "银川销售公司",
}

PERSON_COLUMNS = [
    ("dealer", "经销商", 6, 7, 8, 9),
    ("salesperson", "业务员", 10, 11, 12, 13),
    ("management", "管理人员", 14, 15, 16, 17),
    ("executive", "高管", 18, 19, 20, 21),
    ("other", "其他", 22, 23, None, None),
]

ROLE_LABELS = {
    "dealer": "经销商",
    "salesperson": "业务员",
    "management": "管理人员",
    "executive": "高管",
    "other": "其他",
}

MANAGER_TITLE_RE = r"(?:大区副经理|大区经理|区域经理|省区经理|城市经理|业务经理)"

PROPAGATE_MERGED_COLUMNS = {7, 8, 9, 11, 12, 13, 15, 16, 17, 19, 20, 21, 23}

WS_RE = re.compile(r"[\s\u3000\u00a0]+")


def clean(value):
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    return re.sub(r"\s+", " ", str(value)).strip()


def squash(value):
    """删除全部空白。"""
    return WS_RE.sub("", "" if value is None else str(value))


def compact_name(value):
    return squash(value).replace("（兼）", "").replace("(兼)", "")


NAME_NOTE_RE = re.compile(r"^(.*?)[（(]([^（()）]*)[）)]$")


def split_name_note(value):
    """拆出姓名与括号内职务/区域备注，例如 张航（时任兰州新区大区副经理）。"""
    text = compact_name(value)
    match = NAME_NOTE_RE.match(text)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return text, ""


def display_name(value):
    return split_name_note(value)[0]


def clean_doc_number(value):
    text = squash(value)
    text = text.replace("）", "〕").replace("（", "〔")
    return text


def parse_date(value, default_year=2026):
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = clean(value)
    if not text:
        return None
    match = re.search(r"(20\d{2})[./年-](\d{1,2})[./月-](\d{1,2})", text)
    if match:
        year, month, day = map(int, match.groups())
    else:
        match = re.search(r"(\d{1,2})[./月-](\d{1,2})", text)
        if not match:
            return None
        month, day = map(int, match.groups())
        year = default_year
    try:
        return date(year, month, day).isoformat()
    except ValueError:
        return None


def parse_amount(value):
    if value is None or value == "":
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = squash(value)
    if text in {"/", "-", "—", "无"}:
        return 0.0
    match = re.search(r"-?\d+(?:,\d{3})*(?:\.\d+)?", text)
    return float(match.group(0).replace(",", "")) if match else 0.0


def parse_fine(name, result, fallback):
    amount = parse_amount(fallback)
    if amount:
        return amount
    text = squash(result)
    if not text:
        return 0.0
    if re.fullmatch(r"各?\d+(?:\.\d+)?元?", text):
        match = re.search(r"\d+(?:\.\d+)?", text)
        return float(match.group(0)) if match else 0.0
    # 金额 + 元 + 罚款（如“1568元罚款”）
    match = re.search(r"(\d+(?:,\d{3})*(?:\.\d+)?)元(?:罚款|处罚)", text)
    if match:
        return float(match.group(1).replace(",", ""))
    compact = compact_name(name)
    name_pos = text.find(compact)
    positions = [m.start() for m in re.finditer(r"罚款|经济处罚", text)]
    if positions and name_pos >= 0:
        nearest = min(positions, key=lambda p: abs(p - name_pos))
        window = text[nearest : nearest + 60]
        m = re.search(r"(\d+(?:,\d{3})*(?:\.\d+)?)元", window)
        if m:
            return float(m.group(1).replace(",", ""))
    amounts = re.findall(r"(?:罚款|经济处罚)[^。；]{0,30}?(\d+(?:,\d{3})*(?:\.\d+)?)元", text)
    if len(amounts) == 1:
        return float(amounts[0].replace(",", ""))
    equal = re.search(r"各(?:罚款|处罚款)?(\d+(?:\.\d+)?)元?", text)
    if equal:
        return float(equal.group(1))
    return 0.0


def split_names(value):
    """按顿号/逗号拆分多名人员，但括号内的职务说明（如“总经理助理、武都大区经理”）不拆。"""
    text = clean(value)
    if not text or text in {"/", "-", "—"}:
        return []
    parts, buf, depth = [], "", 0
    for ch in text:
        if ch in "（(":
            depth += 1
        elif ch in "）)":
            depth = max(0, depth - 1)
        if ch in "、，," and depth == 0:
            if buf.strip():
                parts.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        parts.append(buf.strip())
    return parts or [text]


def infer_name_from_result(result):
    text = compact_name(result)
    candidates = []
    for pattern in (
        r"([\u4e00-\u9fa5]{2,4})(?:予以|给予)(?:辞退|书面警告|通报批评|降职|降级|降薪|警告)",
        r"对([\u4e00-\u9fa5]{2,4})给予(?:辞退|书面警告|通报批评|降职|降级|降薪|警告)",
    ):
        candidates.extend(re.findall(pattern, text))
    ignored = {"公司", "员工", "人员", "本人", "亲属", "相关", "下级", "管理", "业务员", "经销商", "负责人", "给予", "予以"}
    unique = list(dict.fromkeys(c for c in candidates if c not in ignored))
    return unique[0] if len(unique) == 1 else ""


def classify_employee(result, fine, compensation):
    text = squash(result)
    if re.search(r"辞退|开除|解除.{0,8}劳动(关系|合同)", text):
        return 4, "辞退"
    if re.search(r"降职|降级|降薪", text):
        return 3, "降职（级）、降薪"
    if "书面警告" in text:
        return 2, "书面警告"
    if "通报批评" in text or "警示通报" in text:
        return 1, "通报批评"
    if re.search(r"免去.{0,20}职务|免除.{0,20}职务|免职", text):
        return 0, "免职（组织处理）"
    if "已离职" in text:
        return 0, "已离职（不予追回）" if "不予追回" in text else "已离职"
    if "取消签约" in text:
        return 0, "取消签约"
    if "警示" in text or "警告" in text:
        return 0, "警示（非纪律处分）"
    if text in {"", "/", "-", "—"}:
        if fine or compensation:
            return 0, "经济处理"
        return 0, "无纪律处分" if text == "/" else "未记载处理结果"
    if fine or compensation or re.search(r"罚款|退赔|扣除|追回|退回|不予兑付", text):
        return 0, "经济处理"
    return 0, "其他处理"


def classify_dealer(result):
    text = squash(result)
    if not text or text in {"/", "-", "—"}:
        return "未记载处理结果"
    if re.search(r"解除.{0,20}合作|终止.{0,20}合作|取消.{0,10}合作|解除合作|取消代理资格|终止合作", text):
        return "解除合作"
    if "严重警告" in text:
        return "严重警告"
    if "警告" in text:
        return "警告"
    if re.search(r"退赔|追回|退回|回收|收回|扣回|不予兑付|不予核报|不予核销|罚款|经济处罚|下账|扣减", text):
        return "经济处理"
    return "其他处理"


def detect_role_detail(name, result, issue):
    compact = compact_name(name)
    if not compact:
        return ""
    for context in (result, issue):
        text = squash(context)
        start = 0
        while True:
            idx = text.find(compact, start)
            if idx < 0:
                break
            before = text[max(0, idx - 12) : idx]
            match = re.search(MANAGER_TITLE_RE + r"$", before)
            if match:
                return match.group(0)
            after = text[idx + len(compact) : idx + len(compact) + 14]
            match = re.match(r"(?:同志)?(?:系|任|为)?(" + MANAGER_TITLE_RE + r")", after)
            if match:
                return match.group(1)
            start = idx + 1
    text = squash(result)
    if re.search(r"(?:免去|免除).{0,12}(大区副经理|大区经理)", text):
        return re.search(r"(?:免去|免除).{0,12}(大区副经理|大区经理)", text).group(1)
    return ""


def person_id(name):
    digest = hashlib.sha1(compact_name(name).encode("utf-8")).hexdigest()[:12]
    return f"p-{digest}"


def add_persons(case, row, issue, source_year):
    row_results = []
    for category, label, name_col, result_col, fine_col, compensation_col in PERSON_COLUMNS:
        raw_name = row[name_col - 1]
        raw_result = row[result_col - 1] if result_col else ""
        raw_fine = row[fine_col - 1] if fine_col else ""
        raw_comp = row[compensation_col - 1] if compensation_col else ""
        names = split_names(raw_name)
        inferred_name = ""
        if not names:
            inferred = infer_name_from_result(raw_result)
            if not inferred:
                continue
            inferred_name = display_name(inferred)
            names = [inferred_name]
        result_text = clean(raw_result)
        if result_text and result_text not in {"/", "-", "—"}:
            row_results.append(result_text)
            if result_text not in case["decisionParts"]:
                case["decisionParts"].append(result_text)
        compensation = parse_amount(raw_comp)
        for raw in names:
            name, note = split_name_note(raw)
            if not name:
                continue
            fine = parse_fine(name, raw_result, raw_fine)
            if category == "dealer":
                level, level_label = 0, classify_dealer(raw_result)
                role_detail = ""
                is_regional = False
            else:
                level, level_label = classify_employee(raw_result, fine, compensation)
                role_detail = detect_role_detail(name, raw_result, issue)
                if not role_detail and note and note != "兼":
                    detail = re.sub(r"^时任", "", note).strip()
                    if category == "salesperson":
                        detail = re.sub(r"(?:业务员|经理)$", "", detail).strip()
                    role_detail = detail
                is_regional = bool(re.search(r"大区副?经理", role_detail or ""))
            inferred = bool(inferred_name) and compact_name(raw) == compact_name(inferred_name)
            case["persons"].append(
                {
                    "name": name,
                    "roleCategory": category,
                    "roleLabel": label,
                    "roleDetail": role_detail,
                    "isRegionalManager": is_regional,
                    "result": result_text,
                    "level": level,
                    "levelLabel": level_label,
                    "fine": fine,
                    "compensation": compensation,
                    "nameInferred": inferred,
                    "sourceYear": source_year,
                }
            )
            if inferred_name:
                warning = f"{label}姓名列为“/”或为空，依据处理结果补全为“{inferred_name}”。"
                if warning not in case["dataWarnings"]:
                    case["dataWarnings"].append(warning)


def apply_amount_corrections(cases):
    """按处理决定原文更正台账手填金额的错漏（2026-12-21 核对）。"""

    def case_of(sheet, doc_key):
        for c in cases:
            if c["sourceSheet"] == sheet and doc_key in c["documentNumber"]:
                return c
        raise KeyError(f"case not found: {sheet} {doc_key}")

    def person_of(case, name, category=None):
        target = compact_name(name)
        for p in case["persons"]:
            if compact_name(p["name"]) == target and (category is None or p["roleCategory"] == category):
                return p
        raise KeyError(f"person not found: {name} in {case['documentNumber']}")

    def warn(case, text):
        if text not in case["dataWarnings"]:
            case["dataWarnings"].append(text)

    def set_amount(case, name, *, category=None, fine=None, comp=None):
        p = person_of(case, name, category)
        if fine is not None:
            p["fine"] = round(float(fine), 2)
        if comp is not None:
            p["compensation"] = round(float(comp), 2)
        return p

    # 1) 省内5（55号）：两家经销商“各处5000元经济处罚”属罚款（台账已回写 H10=10000、I10=/）
    c = case_of("省内", "〕55号")
    set_amount(c, "馋嘴猫批发部", category="dealer", fine=5000, comp=0)
    set_amount(c, "富利综合门市部", category="dealer", fine=5000, comp=0)
    warn(c, "金额核对：处理决定为两家经销商“各处5000元经济处罚”（合计10,000元），已计入罚款（台账 2026-12-26 已回写 H10=10,000、I10=/）。")

    # 8) 省内23（158号）：经销商5000元属倒窜货货值30%经济处罚，已归倒窜货台账，违规表不重复计
    c = case_of("省内", "〕158号")
    set_amount(c, "武威恒骏源商贸有限公司", category="dealer", fine=0)
    warn(c, "金额拆分：经销商罚款5,000元系“按查收倒窜货货值30%的经济处罚”，已计入倒窜货表（罚款5,000元、退赔2,100元）；违规表只计退赔4,095元，不重复计罚款。")

    # 2) 西安3（41号）：原文经济处罚720元，原表手填500元
    c = case_of("西安", "〕41号")
    set_amount(c, "大荔县朝邑镇川女烟酒商贸", category="dealer", fine=720)
    warn(c, "金额核对：处理决定载明“处本次倒窜货货值0.5倍经济处罚计720元”，原表手填500元，已按原文更正为720元。")

    # 3) 银川1（22号）：张海银责令退还虚报费用4046元，原表漏填
    c = case_of("银川", "〕22号")
    set_amount(c, "张海银", comp=4046)
    warn(c, "金额核对：处理决定责成张海银“退还虚报费用4046元”，原表漏填，已补计入退赔。")

    # 4) 银川8（53号）：冯路玉退赔1240元无原文依据（1,091.2元系周雅琪且已离职不予追回）
    c = case_of("银川", "〕53号")
    set_amount(c, "冯路玉", comp=0)
    warn(c, "金额核对：原表给冯路玉手填退赔1,240元，处理决定仅给予书面警告、未载明退赔；文中1,091.2元系周雅琪且注明已离职不予追回，已剔除1,240元。")

    # 5) 银川7（44号）：宋四军仅通报批评，原表手填罚款300元
    c = case_of("银川", "〕44号")
    set_amount(c, "宋四军", fine=0)
    warn(c, "金额核对：原表给宋四军手填罚款300元，处理决定仅载明“通报批评”；贾世强两项罚款合计300元，已剔除宋四军300元。")

    # 6) 省内18（154号）：原文1,427.2元，原表手填1,427元
    c = case_of("省内", "〕154号")
    set_amount(c, "康志斌", comp=1427.2)
    warn(c, "金额核对：处理决定载明康志斌承担损失20%即1,427.2元，原表手填1,427元，已按原文补正0.2元。")

    # 7) 省内13（298号）：据处理决定原文（2026-09-15）复核——张灵成承担损失6%计450元、杨文霞/岳雪雯各4%计150元，均为退赔
    c = case_of("省内", "〕298号")
    set_amount(c, "张灵成", fine=0, comp=450)
    set_amount(c, "杨文霞", category="other", fine=0, comp=150)
    set_amount(c, "岳雪雯", category="other", fine=0, comp=150)
    warn(c, "金额核对（已按处理决定原文复核）：张灵成承担公司损失金额6%计450元、杨文霞与岳雪雯各承担4%计150元（合计300元），均计入退赔；原表曾将二人计入罚款、张灵成450元被误删，已更正；王仁园通报表扬并奖励现金200元，不计入罚款退赔。")

    # 以下仅提示存疑，不改金额
    c = case_of("省内", "〕316号")
    warn(c, "金额核对：马建虎与杨小明共用合并的处理结果格（原文仅点名杨小明，罚款200元），马建虎200元罚款存疑，暂按原表保留。")

    c = case_of("西安", "〕22号")
    warn(c, "金额核对：原表手填经销商罚款28,778元、退赔6,419元，处理决定仅载明“费用10001元不予兑付”，未载明上述金额，无法据原文核对，暂按手填保留，请业务确认。")

    c = case_of("省内", "〕86号")
    warn(c, "金额核对：处理决定载明“羚盛超市退回万商政策奖励4446元”，台账经销商名称填“合作市羚惠超市”，请确认是否同一主体。")


def parse_violation_workbook(path):
    wb = openpyxl.load_workbook(path, data_only=True, read_only=False)
    m = re.search(r"(20\d{2})", Path(path).name)
    source_year = int(m.group(1)) if m else date.today().year
    cases = []
    for ws in wb.worksheets:
        company = COMPANY_BY_SHEET.get(ws.title, ws.title)
        current = None
        merged_values = {}
        for merged in ws.merged_cells.ranges:
            if merged.min_col == merged.max_col and merged.min_col in PROPAGATE_MERGED_COLUMNS:
                value = ws.cell(merged.min_row, merged.min_col).value
                for row_number in range(merged.min_row, merged.max_row + 1):
                    merged_values[(row_number, merged.min_col)] = value
        for row_number, row in enumerate(ws.iter_rows(min_row=6, max_col=24, values_only=True), start=6):
            row = list(row)
            for column in PROPAGATE_MERGED_COLUMNS:
                if not clean(row[column - 1]) and (row_number, column) in merged_values:
                    row[column - 1] = merged_values[(row_number, column)]
            if not any(clean(v) for v in row):
                continue
            seq = clean(row[0])
            doc_name = squash(row[1])
            doc_no = clean_doc_number(row[2])
            doc_date_raw = row[3]
            issue = clean(row[4])
            remark = clean(row[23]) if len(row) > 23 else ""
            has_document = any([doc_name, doc_no, clean(doc_date_raw), issue])
            if not has_document and current is not None:
                case = current
            else:
                case = {
                    "sourceSheet": ws.title,
                    "company": company,
                    "sequence": seq,
                    "documentName": doc_name,
                    "documentNumber": doc_no,
                    "documentDate": parse_date(doc_date_raw, source_year),
                    "issue": issue,
                    "decisionParts": [],
                    "decision": "",
                    "dataWarnings": [],
                    "remark": squash(remark),
                    "persons": [],
                }
                cases.append(case)
                current = case
            if remark and not case["remark"]:
                case["remark"] = squash(remark)
            add_persons(case, row, case["issue"], source_year)
            if seq and case["sequence"] and seq != case["sequence"]:
                pass

    for case in cases:
        combined = " ".join(filter(None, [case["issue"], " ".join(case["decisionParts"]), case["remark"]]))
        for person in case["persons"]:
            if person["roleCategory"] == "dealer" or person["roleDetail"]:
                continue
            detail = detect_role_detail(person["name"], person["result"], combined)
            if detail:
                person["roleDetail"] = detail
                person["isRegionalManager"] = detail in {"大区经理", "大区副经理"}

    apply_amount_corrections(cases)

    for idx, case in enumerate(cases, start=1):
        case["index"] = idx
        case["decision"] = "\n".join(case.pop("decisionParts", []))
        case["fineTotal"] = round(sum(p["fine"] for p in case["persons"]), 2)
        case["compensationTotal"] = round(sum(p["compensation"] for p in case["persons"]), 2)
        case["personCount"] = len({p["name"] for p in case["persons"]})
        case["topLevel"] = max((p["level"] for p in case["persons"]), default=0)
        case["searchText"] = " ".join(
            filter(
                None,
                [
                    case["company"], case["documentName"], case["documentNumber"], case["issue"],
                    case["decision"], case["remark"], *[p["name"] for p in case["persons"]],
                ],
            )
        )

    people = {}
    for case in cases:
        for p in case["persons"]:
            pid = person_id(p["name"])
            rec = people.setdefault(
                pid,
                {
                    "id": pid,
                    "name": p["name"],
                    "roleCategories": set(),
                    "roleLabels": set(),
                    "roleDetails": set(),
                    "isRegionalManager": False,
                    "caseIndexes": [],
                    "levels": [],
                    "fine": 0.0,
                    "compensation": 0.0,
                },
            )
            rec["roleCategories"].add(p["roleCategory"])
            rec["roleLabels"].add(p["roleLabel"])
            if p["roleDetail"]:
                rec["roleDetails"].add(p["roleDetail"])
            rec["isRegionalManager"] = rec["isRegionalManager"] or p["isRegionalManager"]
            if case["index"] not in rec["caseIndexes"]:
                rec["caseIndexes"].append(case["index"])
            if p["level"] > 0:
                rec["levels"].append(p["level"])
            rec["fine"] += p["fine"]
            rec["compensation"] += p["compensation"]

    case_by_index = {c["index"]: c for c in cases}
    normalized_people = []
    for rec in people.values():
        rec["roleCategories"] = sorted(rec["roleCategories"])
        rec["roleLabels"] = sorted(rec["roleLabels"])
        rec["roleDetails"] = sorted(rec["roleDetails"])
        rec["levels"] = sorted(rec["levels"])
        rec["fine"] = round(rec["fine"], 2)
        rec["compensation"] = round(rec["compensation"], 2)
        rec["highestLevel"] = max(rec["levels"], default=0)
        rec["caseCount"] = len(rec["caseIndexes"])
        dates = [case_by_index[i]["documentDate"] or "" for i in rec["caseIndexes"]]
        rec["firstDate"] = min(d for d in dates if d) if any(dates) else ""
        rec["lastDate"] = max(d for d in dates if d) if any(dates) else ""
        # 该人员在各案件中的处理标签（按案件顺序）
        rec["caseLabels"] = [
            {
                "i": i,
                "level": next((p["level"] for p in case_by_index[i]["persons"] if person_id(p["name"]) == rec["id"]), 0),
                "label": next((p["levelLabel"] for p in case_by_index[i]["persons"] if person_id(p["name"]) == rec["id"]), ""),
            }
            for i in rec["caseIndexes"]
        ]
        normalized_people.append(rec)
    normalized_people.sort(key=lambda x: (-x["caseCount"], -x["highestLevel"], x["name"]))

    policy = {
        "name": "金徽酒股份有限公司员工违规违纪管理办法（试行）",
        "documentNumber": "金徽酒股份〔2025〕102号",
        "effectiveDate": "2025-03-31",
        "levels": [
            {"level": 1, "label": "通报批评", "retentionMonths": 1},
            {"level": 2, "label": "书面警告", "retentionMonths": 3},
            {"level": 3, "label": "降职（级）、降薪", "retentionMonthsMin": 3, "retentionMonthsMax": 12},
            {"level": 4, "label": "辞退", "retentionMonths": None},
        ],
        "references": [
            "第四条：纪律处分包括通报批评、书面警告、降职（级）/降薪、辞退。",
            "第五条：处分保留期分别为 1 个月、3 个月、3 至 12 个月。",
            "第十四条：年度内 3 次通报批评升为书面警告；3 次书面警告升为降职/降薪；降职/降薪后再受书面警告应辞退。",
            "第十五条：处分保留期内再犯，按原处分与本次拟定处分组合升级或延长保留期。",
            "第十六条、第十七条：存在减轻或从重情形时，仍需结合证据人工复核。",
        ],
    }

    level_counts = Counter()
    for c in cases:
        for p in c["persons"]:
            if p["level"] > 0:
                level_counts[p["level"]] += 1
    stats = {
        "cases": len(cases),
        "people": len(normalized_people),
        "employees": sum(1 for p in normalized_people if "dealer" not in p["roleCategories"]),
        "dealers": sum(1 for p in normalized_people if "dealer" in p["roleCategories"]),
        "regionalManagers": sum(1 for p in normalized_people if p["isRegionalManager"]),
        "fineTotal": round(sum(c["fineTotal"] for c in cases), 2),
        "compensationTotal": round(sum(c["compensationTotal"] for c in cases), 2),
        "byCompany": dict(Counter(c["company"] for c in cases)),
        "byLevel": {str(k): level_counts.get(k, 0) for k in (1, 2, 3, 4)},
        "warnings": sum(len(c["dataWarnings"]) for c in cases),
    }
    return {
        "sourceYear": source_year,
        "sourceFile": Path(path).name,
        "sourceSha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
        "policy": policy,
        "companies": [c for c in ["省内销售公司", "西安销售公司", "银川销售公司", "青海销售公司", "北方公司"] if c in {x["company"] for x in cases}],
        "cases": cases,
        "people": normalized_people,
        "stats": stats,
    }


if __name__ == "__main__":
    import json
    import sys

    data = parse_violation_workbook(sys.argv[1] if len(sys.argv) > 1 else "/Users/xuexin/Desktop/2026年违规违纪台账修正版.xlsx")
    print(json.dumps(data["stats"], ensure_ascii=False))
