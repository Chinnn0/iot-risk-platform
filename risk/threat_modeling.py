#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
提供簡易的威脅建模計算函式，包括 STRIDE 分類與 DREAD 評分。

使用方式：
  - STRIDE：傳入威脅列表（例如 ['Spoofing', 'Tampering']），回傳每類別出現次數。
  - DREAD：傳入每個弱點的 DREAD 評分（Damage、Reproducibility、Exploitability、AffectedUsers、Discoverability），計算平均或總分。

這些函式可整合到風險分析流程，協助量化威脅與風險。
"""
from collections import Counter
from typing import List, Dict

def compute_stride(threats: List[str]) -> Dict[str, int]:
    """
    計算 STRIDE 威脅模型中六類威脅的出現次數。

    threats: 一串威脅類別，字串需包含以下之一：
        Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege
    回傳：字典，key 為類別，value 為出現次數
    """
    # 標準 STRIDE 類別
    stride_categories = [
        'Spoofing',
        'Tampering',
        'Repudiation',
        'Information Disclosure',
        'Denial of Service',
        'Elevation of Privilege'
    ]
    counts = {cat: 0 for cat in stride_categories}
    for t in threats:
        for cat in stride_categories:
            if cat.lower() in t.lower():
                counts[cat] += 1
                break
    return counts

def compute_dread(vulnerabilities: List[Dict[str, int]]) -> Dict[str, float]:
    """
    計算一組弱點的 DREAD 平均得分。

    vulnerabilities: 每個元素是一個弱點的 DREAD 五個面向評分，
        例如：{'Damage':5, 'Reproducibility':7, 'Exploitability':6, 'AffectedUsers':4, 'Discoverability':8}
    回傳：字典，包含每個面向的平均分數，以及總分。
    """
    if not vulnerabilities:
        return {
            'Damage': 0.0,
            'Reproducibility': 0.0,
            'Exploitability': 0.0,
            'AffectedUsers': 0.0,
            'Discoverability': 0.0,
            'DREAD_Score': 0.0
        }
    total = {k: 0.0 for k in ['Damage','Reproducibility','Exploitability','AffectedUsers','Discoverability']}
    for vuln in vulnerabilities:
        for k in total:
            total[k] += vuln.get(k, 0)
    n = len(vulnerabilities)
    avg = {k: total[k]/n for k in total}
    # DREAD 總分為五項平均
    dread_score = sum(avg.values()) / len(avg)
    avg['DREAD_Score'] = dread_score
    return avg

# 如果模組被直接執行，可做簡單測試
if __name__ == '__main__':
    # STRIDE 測試
    threats = ['Spoofing attack', 'Tampering data', 'Information disclosure vulnerability', 'Denial of Service', 'Elevation of Privilege']
    stride_counts = compute_stride(threats)
    print('STRIDE counts:', stride_counts)
    
    # DREAD 測試
    vulns = [
        {'Damage':6,'Reproducibility':5,'Exploitability':4,'AffectedUsers':7,'Discoverability':8},
        {'Damage':9,'Reproducibility':8,'Exploitability':6,'AffectedUsers':5,'Discoverability':7}
    ]
    dread = compute_dread(vulns)
    print('DREAD average:', dread)
