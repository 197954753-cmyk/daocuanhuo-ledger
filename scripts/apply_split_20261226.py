#!/usr/bin/env python3
"""2026-12-26 · 三处金额核对落表 + 158 号违规/倒窜货拆开不双计。
1) 违规台账 省内 55 号（第10行）：H10 罚款 10000、I10 退赔 /；
2) 违规台账 银川 22 号（第6行）：M6 张海银退赔 4046；
3) 违规台账 省内 158 号（第36行）：H36 经销商罚款置空 /（5000 归倒窜货台账），保留 I36=4095、L36=200、P36=200；
4) 金额提取表：违规-按文件号 158 行 F12=0、备注改拆分说明；违规-明细 行16（经销商罚款）G16=0、备注说明。
倒窜货行不动（5000+2100）。
"""
import openpyxl

VL = "/Users/xuexin/Desktop/2026年违规违纪台账修正版_更新2026-12-26.xlsx"
AM = "/Users/xuexin/Desktop/2026年违规违纪及倒窜货金额提取表(2).xlsx"

wb = openpyxl.load_workbook(VL)
ws = wb["省内"]
assert ws["H10"].value in ("/", None) and ws["I10"].value == 5000
ws["H10"].value = 10000
ws["I10"].value = "/"
ws["X10"].value = "按处理决定原文两家经销商各“处5000元经济处罚”（共10,000元）计入罚款；原表误填在退赔列且只填5,000，已更正"
assert ws["H36"].value == 5000 and ws["I36"].value == 4095
ws["H36"].value = "/"
ws["X36"].value = "经销商罚款5,000元系“按查收倒窜货货值30%的经济处罚（封顶）”，已归倒窜货台账（罚款5,000元、退赔2,100元）；本行只计违规退赔4,095元及责任人张玉麟、苏喜斌各200元"
ws2 = wb["银川"]
assert ws2["M6"].value == "/"
ws2["M6"].value = 4046
ws2["X6"].value = "按处理决定原文“责令退还虚报费用4046元”补计（原表漏填）"
wb.calculation.fullCalcOnLoad = True
wb.save(VL)
print("violation ledger updated")

wb = openpyxl.load_workbook(AM)
w1 = wb["违规违纪-按文件号"]
assert w1["C12"].value == "金徽酒省销〔2026〕158号" and w1["F12"].value == 5000 and w1["G12"].value == 4095
w1["F12"].value = 0
w1["K12"].value = "原表经销商罚款5,000元属“按查收倒窜货货值30%的经济处罚”，已计入倒窜货表（罚款5,000元、退赔2,100元）；本表违规部分仅计退赔4,095元，不重复计罚款"
w2 = wb["违规违纪-明细"]
assert w2["B16"].value == "金徽酒省销〔2026〕158号" and w2["E16"].value == "经销商罚款" and w2["G16"].value == 5000
w2["G16"].value = 0
w2["I16"].value = "经销商罚款5,000元系“按查收倒窜货货值30%的经济处罚”，已归倒窜货表（不双计）；违规部分仅留退赔4,095元"
wb.calculation.fullCalcOnLoad = True
wb.save(AM)
print("amount table updated")
