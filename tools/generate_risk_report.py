#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Simple generator for the IoT risk assessment report.
It reads a HTML template and replaces placeholder markers with actual content.
Usage:
    python generate_risk_report.py context.json output.html

The context JSON should map placeholder names (matching the comments in the template)
like "評估日期", "目標設備名稱" to their desired values. For sections that
repeat rows (such as assets or vulnerabilities), provide a list of dictionaries
and they will be rendered into table rows automatically.
"""
import sys
import json
import datetime
import re
from pathlib import Path
from html import escape

TEMPLATE = "../templates/scan_report.html"

# Placeholders in the template correspond to HTML comment markers. E.g. <!-- 目標設備名稱 -->

# These keys correspond to the HTML comments in the template where rows should be inserted.
ROW_TEMPLATES = {
    '在此插入資產資料列': '<tr><td>{資產名稱}</td><td>{類型}</td><td>{重要程度}</td></tr>',
    '在此插入弱點資料列': '<tr><td>{資產}</td><td>{弱點類型}</td><td>{CVE}</td><td>{建議}</td></tr>',
}


def load_context(json_path):
    with open(json_path, 'r', encoding='utf-8') as f:
        return json.load(f)


def generate_rows(key, items):
    tmpl = ROW_TEMPLATES.get(key)
    if not tmpl:
        return ''
    rows = []
    for item in items:
        # ensure safe HTML
        row = tmpl
        for k, v in item.items():
            row = row.replace('{' + k + '}', escape(str(v)))
        rows.append(row)
    return '\n'.join(rows)


def render_template(context: dict, template_path: str, output_path: str):
    with open(template_path, 'r', encoding='utf-8') as f:
        html = f.read()

    # Replace simple placeholders
    for key, value in context.items():
        if key in ROW_TEMPLATES:
            continue  # skip row templates here
        placeholder = f'<!-- {key} -->'
        html = html.replace(placeholder, escape(str(value)))

    # Render rows for lists
    for list_key, row_tmpl in ROW_TEMPLATES.items():
        if list_key in context:
            rows_html = generate_rows(list_key, context[list_key])
            # The placeholder in the template matches the list_key comment exactly, e.g. <!-- 在此插入資產資料列 -->
            placeholder_comment = f'<!-- {list_key} -->'
            html = html.replace(placeholder_comment, rows_html)

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    print(f"報告已生成：{output_path}")


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print('Usage: python generate_risk_report.py context.json output.html')
        sys.exit(1)

    context_file = sys.argv[1]
    out_file = sys.argv[2]
    context = load_context(context_file)
    render_template(context, TEMPLATE, out_file)
