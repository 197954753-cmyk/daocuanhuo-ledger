#!/usr/bin/env python3
"""2026-12-26 · 违规违纪底表全量回写（与看板原文校正口径对齐）。
1) 各表新增「其他」组金额列 Y=罚款 / Z=退赔（原先其他人员金额只在 W 文本，无法参与金额列加总）；
2) 回写 9 处与处理决定原文不符/漏填的金额；
3) 银川 40 号高管合并格拆分为梁江、石少军两人各 1,000 元。
回写后：金额列直加 = 95,094.96 / 229,980.32（= 看板原文校正口径）。
"""
import copy
import openpyxl
from openpyxl.utils import get_column_letter

BOOK = "/Users/xuexin/Desktop/2026年违规违纪台账修正版_更新2026-12-26.xlsx"
wb = openpyxl.load_workbook(BOOK)

# ---------- 1) 所有 sheet 加 Y/Z 金额列 ----------
for sn in wb.sheetnames:
    ws = wb[sn]
    # 标题与处理决定大合并延伸
    merge_set = {str(m) for m in ws.merged_cells.ranges}
    if "A1:X1" in merge_set:
        ws.unmerge_cells("A1:X1"); ws.merge_cells("A1:Z1")
    if "F2:W2" in merge_set:
        ws.unmerge_cells("F2:W2"); ws.merge_cells("F2:Z2")
    if "V3:W3" in merge_set:
        ws.unmerge_cells("V3:W3")
    ws.merge_cells("V3:Z3")
    ws["V3"].value = "其他"
    for coord, text in (("Y4", "罚款"), ("Z4", "退赔")):
        c = ws[coord]
        c.value = text
        c._style = copy.copy(ws["W4"]._style)
        c.font = copy.copy(ws["W4"].font); c.border = copy.copy(ws["W4"].border)
        c.alignment = copy.copy(ws["W4"].alignment)
    ws.merge_cells("Y4:Y5"); ws.merge_cells("Z4:Z5")
    ws.column_dimensions["Y"].width = 10
    ws.column_dimensions["Z"].width = 10
    # 数据行样式
    for r in range(6, ws.max_row + 1):
        src = ws.cell(r, 12)  # L 列金额列样式
        for col in (25, 26):
            cell = ws.cell(r, col)
            cell._style = copy.copy(src._style)
            cell.alignment = copy.copy(src.alignment)

# ---------- 2) 省内回写 ----------
ws = wb["省内"]
# 298 号 行19：张灵成仅通报批评（剔除退赔 450）；杨文霞、岳雪雯各 150 罚款入 Y
assert ws["Q19"].value == 450, ws["Q19"].value
ws["Q19"].value = "/"
ws["Y19"].value = 300
ws["X19"].value = "罚款上缴公司财务部；张灵成处理结果仅“通报批评”，原退赔450元剔除；杨文霞、岳雪雯各150元罚款（合计300元）计入Y列“其他”"
# 316 号 行22/23：杨小明、马建虎各 200 入 Y
ws["Y22"].value = 200
ws["Y23"].value = 200
ws["X22"].value = "督察员；罚款200元计入Y列“其他”"
ws["X23"].value = "督察总监；罚款200元计入Y列“其他”"
# 154 号 行29：康志斌退赔 1427 -> 1427.2
assert ws["M29"].value == 1427, ws["M29"].value
ws["M29"].value = 1427.2
ws["X29"].value = "康志斌退赔按处理决定原文1,427.2元补正（原填1,427）"
# 105 号 行30：温政博罚款 60 入 Y
ws["Y30"].value = 60
ws["X30"].value = "文件修正；温政博罚款上交股份财务部：其中含罗旭罚款,以报备柏亚景；温政博罚款60元计入Y列“其他”"

# ---------- 3) 西安回写 ----------
ws = wb["西安"]
assert ws["H7"].value == "/" and ws["H8"].value == 500
ws["H7"].value = 1134
ws["X7"].value = "与审计部合并处罚；经销商靖边县旺喜烟酒商行按处理决定0.5倍经济处罚1,134元补填H列"
ws["H8"].value = 720
ws["X8"].value = "经销商罚款按处理决定原文720元更正（原填500元）"
ws["Y17"].value = 1568
ws["X17"].value = "陕西逸风光影广告传媒有限公司罚款1,568元计入Y列“其他”"

# ---------- 4) 银川回写 ----------
ws = wb["银川"]
# 40 号 行12-17：拆高管合并格，梁江、石少军各 1,000
for rng in ("R12:R17", "S12:S17", "T12:T17"):
    assert rng in {str(m) for m in ws.merged_cells.ranges}, rng
    ws.unmerge_cells(rng)
ws["R12"].value = "梁江"; ws["T12"].value = 1000
ws["R13"].value = "石少军"; ws["T13"].value = 1000
ws["S12"].value = "通报批评"; ws["S13"].value = "通报批评"
for r in range(13, 18):
    for col in (18, 19, 20):  # R,S,T
        ws.cell(r, col)._style = copy.copy(ws.cell(12, col)._style)
ws["X12"].value = "梁江、石少军各罚款1,000元（原合并格“各1000元”只计1人，现按人分列R/T，合计2,000元）"
# 44 号 行20：宋四军仅通报批评，剔除 300
assert ws["P20"].value == 300
ws["P20"].value = "/"
ws["X20"].value = "宋四军处理结果仅“通报批评”，原罚款300元剔除"

wb.calculation.fullCalcOnLoad = True
wb.save(BOOK)
print("saved", BOOK)
