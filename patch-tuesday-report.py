import requests
import xml.etree.ElementTree as ET
import csv
import sys
import os
import re
sys.stdout.reconfigure(encoding="utf-8")


def split_faq(faq_html):
    """Split an MSRC FAQ note (HTML like <p><strong>Question</strong></p><p>Answer</p>)
    into a list of (question, answer_html) pairs. Text without a bold question
    is returned with an empty question."""
    question_re = re.compile(r"<p>\s*<strong>(.*?)</strong>\s*</p>", re.S)
    items = []
    matches = list(question_re.finditer(faq_html))
    leading = faq_html[:matches[0].start()].strip() if matches else faq_html.strip()
    if leading:
        items.append(("", leading))
    for i, match in enumerate(matches):
        question = re.sub(r"<[^>]+>", "", match.group(1))
        question = " ".join(question.split())
        end = matches[i + 1].start() if i + 1 < len(matches) else len(faq_html)
        answer = faq_html[match.end():end].strip()
        items.append((question, answer))
    return items

# Define the API URL for December 2024 Patch Tuesday release
url = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov"

# Define headers (if authentication is required, include tokens or API keys here)
headers = {
    "Accept": "application/xml"
}

# Target release date
target_date = "2026-11-10"

# Where to write the generated report files
output_dir = os.path.dirname(os.path.abspath(__file__))
html_path = os.path.join(output_dir, f"patch-tuesday-{target_date}.html")
csv_path = os.path.join(output_dir, f"patch-tuesday-{target_date}.csv")

# Make the GET request
try:
    response = requests.get(url, headers=headers)
    response.raise_for_status()  # Raise an error for HTTP status codes 4xx/5xx

    # Parse the XML response
    root = ET.fromstring(response.text)

    # Define the namespaces used in the XML document
    namespaces = {
        'cvrf': 'http://www.icasi.org/CVRF/schema/cvrf/1.1',
        'vuln': 'http://www.icasi.org/CVRF/schema/vuln/1.1',
        'prod': 'http://www.icasi.org/CVRF/schema/prod/1.1',
        'cvssv2': 'https://scap.nist.gov/schema/cvss-v2/1.0',
        'cpe-lang': 'http://cpe.mitre.org/language/2.0'
    }

    # Extract all product information to create a mapping of ProductID to Product Name
    product_mapping = {}
    products = root.findall(".//prod:Branch//prod:FullProductName", namespaces=namespaces)

    for product in products:
        product_id = product.attrib.get('ProductID')
        product_name = product.text.strip() if product.text else "Unknown Product"
        product_mapping[product_id] = product_name

    # Extract vulnerabilities
    vulnerabilities = root.findall(".//vuln:Vulnerability", namespaces=namespaces)

    if not vulnerabilities:
        print("No vulnerabilities found!")
        exit()

    # Initialize a counter for CVEs
    cve_count = 0

    # List to hold processed vulnerabilities
    processed_vulnerabilities = []

    for vuln in vulnerabilities:
        # Find all <vuln:Revision> elements within this vulnerability
        revisions = vuln.findall(".//vuln:RevisionHistory/vuln:Revision", namespaces=namespaces)

        # Find the release date
        release_date = "N/A"
        for revision in revisions:
            description_elem = revision.find(".//cvrf:Description", namespaces=namespaces)
            if description_elem is not None and "Information published" in description_elem.text:
                date_elem = revision.find(".//cvrf:Date", namespaces=namespaces)
                if date_elem is not None:
                    release_date = date_elem.text.split("T")[0]
                    break

        if release_date != target_date:
            continue

        # CNA (CVE Numbering Authority) - only include CVEs assigned by Microsoft,
        # since other CNAs' CVEs don't have a corresponding MSRC vulnerability page
        cna_elem = vuln.find(".//vuln:Notes/vuln:Note[@Type='CNA']", namespaces=namespaces)
        cna = "".join(cna_elem.itertext()).strip() if cna_elem is not None else "Unknown"
        if cna != "Microsoft":
            continue

        # CVE ID
        cve_elem = vuln.find(".//vuln:CVE", namespaces=namespaces)
        cve = cve_elem.text if cve_elem is not None else "N/A"

        # Increment the CVE count
        cve_count += 1

        # Title
        title_elem = vuln.find(".//vuln:Title", namespaces=namespaces)
        title = title_elem.text if title_elem is not None else "No Title"

        # Exploitation Status and Public Disclosure
        exploitation_status_elem = vuln.findall(".//vuln:Threat[@Type='Exploit Status']/vuln:Description", namespaces=namespaces)
        exploitation_status = exploitation_status_elem[0].text if exploitation_status_elem else "Unknown"

        # Parse the specific status from the exploitation status string
        status_parts = exploitation_status.split(";")
        latest_status = next(
            (part.split(":")[1] for part in status_parts if "Latest Software Release" in part),
            "Unknown"
        )
        publicly_disclosed = next(
            (part.split(":")[1] for part in status_parts if "Publicly Disclosed" in part),
            "No"
        )

        # Severity
        severity_elem = vuln.findall(".//vuln:Threat[@Type='Severity']/vuln:Description", namespaces=namespaces)
        severity = severity_elem[0].text if severity_elem else "N/A"

        # CVSS Base Score
        cvss_score_elem = vuln.find(".//vuln:CVSSScoreSets/vuln:ScoreSet/vuln:BaseScore", namespaces=namespaces)
        cvss_score = float(cvss_score_elem.text) if cvss_score_elem is not None else 0.0

        # FAQ Notes
        faq_notes = vuln.findall(".//vuln:Notes/vuln:Note[@Title='FAQ']", namespaces=namespaces)
        faq = "\n".join(
            "".join(note.itertext()).strip()
            for note in faq_notes
        ) if faq_notes else "No FAQ available"
        # The same FAQ split into (question, answer) pairs, used to merge FAQs of grouped CVEs
        faq_items = []
        for note in faq_notes:
            faq_items.extend(split_faq("".join(note.itertext()).strip()))

        # Executive Summary (the vulnerability's "Description" note, not always present)
        exec_summary_notes = vuln.findall(".//vuln:Notes/vuln:Note[@Type='Description']", namespaces=namespaces)
        executive_summary = "\n".join(
            "".join(note.itertext()).strip()
            for note in exec_summary_notes
        ) if exec_summary_notes else ""

        # CWE Details
        cwe_elem = vuln.find(".//vuln:CWE", namespaces=namespaces)
        if cwe_elem is not None:
            cwe_id = cwe_elem.get("ID", "N/A")
            cwe_description = cwe_elem.text if cwe_elem.text else "No Description"
        else:
            cwe_id = "N/A"
            cwe_description = "N/A"

        # Products: Map ProductIDs to Product Names
        product_ids = vuln.findall(".//vuln:ProductStatuses/vuln:Status/vuln:ProductID", namespaces=namespaces)
        products = ", ".join([product_mapping.get(pid.text, "Unknown Product") for pid in product_ids]) if product_ids else "N/A"

        # Impact
        impact_elem = vuln.findall(".//vuln:Threat[@Type='Impact']/vuln:Description", namespaces=namespaces)
        impact = impact_elem[0].text if impact_elem else "Unknown"

        # Add to the list of processed vulnerabilities
        processed_vulnerabilities.append({
            "cve": cve,
            "title": title,
            "release_date": release_date,
            "latest_status": latest_status,
            "publicly_disclosed": publicly_disclosed,
            "severity": severity,
            "cvss_score": cvss_score,
            "faq": faq,
            "faq_items": faq_items,
            "executive_summary": executive_summary,
            "cwe_id": cwe_id,
            "cwe_description": cwe_description,
            "products": products,
            "impact": impact
        })

    # Define sorting priorities
    def sort_priority(vuln):
        priority = 0
        # Prioritize according to the criteria:
        if vuln["latest_status"] == "Exploitation Detected":
            priority = 1
        elif vuln["publicly_disclosed"] == "Yes":
            priority = 2
        elif vuln["latest_status"] == "Exploitation More Likely":
            priority = 3
        elif vuln["severity"] == "Critical":
            priority = 4
        elif vuln["cvss_score"] >= 8.0:
            priority = 5
        return priority

    # Filter vulnerabilities with CVSS score < 8, except for the prioritized cases
    filtered_vulnerabilities = [
        vuln for vuln in processed_vulnerabilities
        if (vuln["severity"] == "Critical" or vuln["cvss_score"] >= 8.0 or vuln["latest_status"] in ["Exploitation Detected", "Exploitation More Likely"] or vuln["publicly_disclosed"] == "Yes")
    ]

    # Within a priority tier, Critical severity should rank above Important (and other severities)
    def severity_rank(vuln):
        return 0 if vuln["severity"] == "Critical" else 1

    # Sort vulnerabilities by priority, then severity (Critical first), then by CVSS score (high to low)
    sorted_vulnerabilities = sorted(filtered_vulnerabilities, key=lambda v: (sort_priority(v), severity_rank(v), -v["cvss_score"]))

    # Helpers to render small colour-coded badges for severity / status / disclosure
    def severity_class(severity):
        return {"Critical": "sev-critical", "Important": "sev-important", "Moderate": "sev-moderate", "Low": "sev-low"}.get(severity, "sev-default")

    def badge(text, cls):
        return f'<span class="badge {cls}">{text}</span>'

    def severity_badge(severity):
        return badge(severity, severity_class(severity))

    def status_badge(status):
        cls_map = {
            "Exploitation Detected": "sev-critical",
            "Exploitation More Likely": "sev-important",
            "Exploitation Less Likely": "sev-moderate",
            "Exploitation Unlikely": "sev-low",
        }
        return badge(status, cls_map.get(status, "sev-default"))

    def disclosed_badge(value):
        return badge(value, "sev-critical" if value == "Yes" else "sev-default")

    # Counters for the exploitation statuses
    exploitation_detected_count = sum(1 for vuln in processed_vulnerabilities if vuln["latest_status"] == "Exploitation Detected")
    publicly_disclosed_count = sum(1 for vuln in processed_vulnerabilities if vuln["publicly_disclosed"] == "Yes")
    exploitation_more_likely_count = sum(1 for vuln in processed_vulnerabilities if vuln["latest_status"] == "Exploitation More Likely")
    critical_count = sum(1 for vuln in processed_vulnerabilities if vuln["severity"] == "Critical")

    # Build the HTML report in memory
    html_parts = []
    html_parts.append("<html><head><meta charset='utf-8'><title>Patch Tuesday Report</title><style>")
    html_parts.append("""
        :root {
            --bg: #f4f6f8;
            --card-bg: #ffffff;
            --border: #dde3ea;
            --text: #202832;
            --muted: #5c6a78;
            --accent: #2f6fed;
            --critical: #c62828;
            --important: #e07b00;
            --moderate: #b8960b;
            --low: #2e7d32;
            --default: #6b7785;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            padding: 24px;
            background: var(--bg);
            color: var(--text);
            font-family: Segoe UI, Calibri, Arial, Helvetica, sans-serif;
            line-height: 1.5;
        }
        .container { max-width: 1100px; margin: 0 auto; }
        h1 { font-size: 26px; margin-bottom: 4px; }
        h2 {
            font-size: 20px;
            margin-top: 36px;
            padding-bottom: 6px;
            border-bottom: 2px solid var(--border);
        }
        h3.vuln-title { margin: 0 0 6px 0; font-size: 17px; }
        p { margin: 6px 0; }
        .stats {
            display: flex;
            flex-wrap: wrap;
            gap: 12px;
            margin: 16px 0 8px 0;
        }
        .stat {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 10px 16px;
            min-width: 140px;
            box-shadow: 0 1px 2px rgba(0,0,0,0.04);
        }
        .stat .value { font-size: 22px; font-weight: 600; }
        .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
        .badge {
            display: inline-block;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 12px;
            font-weight: 600;
            color: #fff;
        }
        .badge.sev-critical { background: var(--critical); }
        .badge.sev-important { background: var(--important); }
        .badge.sev-moderate { background: var(--moderate); }
        .badge.sev-low { background: var(--low); }
        .badge.sev-default { background: var(--default); }
        .vuln-card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-left: 5px solid var(--default);
            border-radius: 8px;
            padding: 14px 18px;
            margin-bottom: 14px;
            box-shadow: 0 1px 2px rgba(0,0,0,0.04);
        }
        .vuln-card.sev-critical { border-left-color: var(--critical); }
        .vuln-card.sev-important { border-left-color: var(--important); }
        .vuln-card.sev-moderate { border-left-color: var(--moderate); }
        .vuln-card.sev-low { border-left-color: var(--low); }
        .vuln-card .meta { margin: 6px 0; }
        .vuln-card .field-label { color: var(--muted); font-weight: 600; }
        table {
            width: 100%;
            border-collapse: collapse;
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 8px;
            overflow: hidden;
        }
        thead th {
            position: sticky;
            top: 0;
            background: var(--accent);
            color: #fff;
            text-align: left;
            padding: 10px 12px;
            font-size: 13px;
        }
        tbody td {
            padding: 8px 12px;
            border-top: 1px solid var(--border);
            font-size: 13px;
            vertical-align: top;
        }
        tbody tr:nth-child(even) { background: #f8fafc; }
        tbody tr:hover { background: #eef3fd; }
        .table-wrap { overflow-x: auto; }
        hr.sep { border: none; border-top: 1px solid var(--border); margin: 18px 0; }
        .muted { color: var(--muted); font-weight: normal; font-size: 12px; }
        .cve-tags {
            display: inline-block;
            font-size: 12px;
            color: var(--accent);
            font-weight: 600;
        }
        details.cve-tags summary { cursor: pointer; }
        details.cve-tags[open] { display: block; font-weight: normal; }
        .cwe-line { margin: 2px 0; }
        ul.variants { margin: 4px 0; padding-left: 20px; }
        ul.variants li { margin: 4px 0; }
        .variant-text p { margin: 2px 0; }
        .faq p.faq-q { margin: 10px 0 2px 0; }
        .faq-a > p { margin: 2px 0; }
    """)
    html_parts.append("</style></head><body><div class='container'>")
    html_parts.append(f"<h1>Vulnerabilities with release date {target_date}</h1>")

    # Top-level stats
    html_parts.append("<div class='stats'>")
    html_parts.append(f"<div class='stat'><div class='value'>{cve_count}</div><div class='label'>Total CVEs</div></div>")
    html_parts.append(f"<div class='stat'><div class='value'>{exploitation_detected_count}</div><div class='label'>Exploited in the wild</div></div>")
    html_parts.append(f"<div class='stat'><div class='value'>{publicly_disclosed_count}</div><div class='label'>Publicly disclosed</div></div>")
    html_parts.append(f"<div class='stat'><div class='value'>{exploitation_more_likely_count}</div><div class='label'>Exploitation more likely</div></div>")
    html_parts.append(f"<div class='stat'><div class='value'>{critical_count}</div><div class='label'>Critical</div></div>")
    html_parts.append(f"<div class='stat'><div class='value'>{len(sorted_vulnerabilities)}</div><div class='label'>Matching selection criteria</div></div>")
    html_parts.append("</div>")

    # Group similar CVEs (same title AND same CVSS score) for the short summary.
    # Groups keep the order of their highest-priority member, since
    # sorted_vulnerabilities is already sorted by priority.
    grouped_vulnerabilities = {}
    for vuln in sorted_vulnerabilities:
        key = (vuln["title"], vuln["cvss_score"])
        grouped_vulnerabilities.setdefault(key, []).append(vuln)

    def unique(values):
        # De-duplicate while preserving order
        return list(dict.fromkeys(values))

    def group_badges(group, field, badge_fn):
        # Badge for the value most CVEs in the group share, followed by
        # only the CVEs that have a different value
        values = [v[field] for v in group]
        most_common = max(unique(values), key=values.count)
        exceptions = [f"{v['cve']}: {badge_fn(v[field])}" for v in group if v[field] != most_common]
        return ", ".join([badge_fn(most_common)] + exceptions)

    def variants(pairs):
        # pairs: iterable of (value, cve) -> {value: [cves]} in order of first appearance
        result = {}
        for value, cve in pairs:
            if value and cve not in result.setdefault(value, []):
                result[value].append(cve)
        return result

    def cve_tags(cves, group_size):
        # Which CVEs a value applies to; long lists are collapsed
        if len(cves) <= 4:
            return f"<span class='cve-tags'>{', '.join(cves)}</span>"
        return (f"<details class='cve-tags'><summary>{len(cves)} of {group_size} CVEs</summary>"
                f"{', '.join(cves)}</details>")

    def render_variants(mapping, group_size, inline=False):
        # Shared by every CVE in the group -> show it once, without CVE labels
        if len(mapping) == 1 and len(next(iter(mapping.values()))) == group_size:
            return next(iter(mapping))
        items = "".join(
            f"<li>{cve_tags(cves, group_size)} {value}</li>" if inline
            else f"<li>{cve_tags(cves, group_size)}<div class='variant-text'>{value}</div></li>"
            for value, cves in mapping.items()
        )
        return f"<ul class='variants'>{items}</ul>"

    html_parts.append("<h2>Short summary</h2>")
    for (title, cvss_score), group in grouped_vulnerabilities.items():
        size = len(group)
        cves = ", ".join(v["cve"] for v in group)
        # Colour the card by the most severe member of the group
        severity_order = {"Critical": 0, "Important": 1, "Moderate": 2, "Low": 3}
        group_severity = min((v["severity"] for v in group), key=lambda s: severity_order.get(s, 99))

        html_parts.append(f"<div class='vuln-card {severity_class(group_severity)}'>")
        html_parts.append(f"<h3 class='vuln-title'>{cves} ({cvss_score}) - {title}</h3>")
        html_parts.append(f"<div class='meta'><span class='field-label'>Publicly disclosed:</span> {group_badges(group, 'publicly_disclosed', disclosed_badge)} &nbsp; <span class='field-label'>Exploitation status:</span> {group_badges(group, 'latest_status', status_badge)}</div>")

        if size == 1:
            # Single CVE: same layout as before
            vuln = group[0]
            html_parts.append(f"<div class='meta'>{vuln['cwe_id']}: {vuln['cwe_description']}</div>")
            if vuln['executive_summary']:
                html_parts.append(f"<div class='meta'><span class='field-label'>Executive Summary:</span> {vuln['executive_summary']}</div>")
            html_parts.append(f"<div class='meta'>{vuln['faq']}</div>")
            html_parts.append("</div>")
            continue

        # CWEs, one per line, each with the CVEs it applies to
        cwes = variants((f"{v['cwe_id']}: {v['cwe_description']}", v["cve"]) for v in group)
        if len(cwes) == 1:
            html_parts.append(f"<div class='meta'>{next(iter(cwes))}</div>")
        else:
            lines = "".join(f"<div class='cwe-line'>{cwe} {cve_tags(c, size)}</div>" for cwe, c in cwes.items())
            html_parts.append(f"<div class='meta'>{lines}</div>")

        # Executive summaries: shown once if identical, otherwise per CVE
        summaries = variants((v["executive_summary"], v["cve"]) for v in group)
        if summaries:
            html_parts.append(f"<div class='meta'><span class='field-label'>Executive Summary:</span> {render_variants(summaries, size, inline=True)}</div>")

        # FAQ merged per question: each question once, answers grouped by the CVEs that give them
        questions = {}
        for v in group:
            for question, answer in v["faq_items"]:
                questions.setdefault(question, []).append((answer, v["cve"]))
        if questions:
            html_parts.append("<div class='meta faq'>")
            for question, pairs in questions.items():
                answers = variants(pairs)
                answered_by = {cve for c in answers.values() for cve in c}
                if question:
                    note = "" if len(answered_by) == size else f" <span class='muted'>(only {len(answered_by)} of {size} CVEs)</span>"
                    html_parts.append(f"<p class='faq-q'><strong>{question}</strong>{note}</p>")
                html_parts.append(f"<div class='faq-a'>{render_variants(answers, size)}</div>")
            html_parts.append("</div>")
        html_parts.append("</div>")

    html_parts.append("<h2>Summary</h2>")
    for vuln in sorted_vulnerabilities:
        html_parts.append(f"<div class='vuln-card {severity_class(vuln['severity'])}'>")
        html_parts.append(f"<h3 class='vuln-title'>{vuln['cve']}</h3>")
        html_parts.append(f"<p><span class='field-label'>Title:</span> {vuln['title']}</p>")
        html_parts.append(f"<p><span class='field-label'>Release Date:</span> {vuln['release_date']}</p>")
        html_parts.append(f"<p><span class='field-label'>Publicly Disclosed:</span> {disclosed_badge(vuln['publicly_disclosed'])}</p>")
        html_parts.append(f"<p><span class='field-label'>Exploitation Status:</span> {status_badge(vuln['latest_status'])}</p>")
        html_parts.append(f"<p><span class='field-label'>Severity:</span> {severity_badge(vuln['severity'])}</p>")
        html_parts.append(f"<p><span class='field-label'>CVSS Score:</span> {vuln['cvss_score']}</p>")
        html_parts.append(f"<p><span class='field-label'>CWE ID:</span> {vuln['cwe_id']}: {vuln['cwe_description']}</p>")
        html_parts.append(f"<p><span class='field-label'>Impacted Products:</span> {vuln['products']}</p>")
        html_parts.append(f"<p><span class='field-label'>Impact:</span> {vuln['impact']}</p>")
        if vuln['executive_summary']:
            html_parts.append(f"<p><span class='field-label'>Executive Summary:</span> {vuln['executive_summary']}</p>")
        html_parts.append(f"<p><span class='field-label'>FAQ:</span> {vuln['faq']}</p>")
        html_parts.append("</div>")

    # HTML Table Generation
    html_parts.append(f"<p><strong>Total vulnerabilities matching selection criteria:</strong> {len(sorted_vulnerabilities)}</p>")
    html_parts.append("<h2>Table</h2>")
    html_parts.append("<div class='table-wrap'>")
    table_html = "<table><thead><tr><th>CVE ID</th><th>Title</th><th>Publicly Disclosed</th><th>Exploitation Status</th><th>Severity</th><th>CVSS Score</th><th>Impacted Products</th><th>Impact</th></tr></thead><tbody>"
    for vuln in sorted_vulnerabilities:
        table_html += f"""
            <tr>
                <td>{vuln['cve']}</td>
                <td>{vuln['title']}</td>
                <td>{disclosed_badge(vuln['publicly_disclosed'])}</td>
                <td>{status_badge(vuln['latest_status'])}</td>
                <td>{severity_badge(vuln['severity'])}</td>
                <td>{vuln['cvss_score']}</td>
                <td>{vuln['products']}</td>
                <td>{vuln['impact']}</td>
            </tr>
        """
    table_html += "</tbody></table>"
    html_parts.append(table_html)
    html_parts.append("</div>")
    html_parts.append("</div></body></html>")

    # Write the HTML report to disk
    with open(html_path, "w", encoding="utf-8") as html_file:
        html_file.write("\n".join(html_parts))

    # Write the sorted table to a CSV file (opens directly in Excel)
    csv_columns = ["CVE ID", "Title", "Publicly Disclosed", "Exploitation Status", "Severity", "CVSS Score", "Impacted Products", "Impact"]
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(csv_columns)
        for vuln in sorted_vulnerabilities:
            writer.writerow([
                vuln['cve'],
                vuln['title'],
                vuln['publicly_disclosed'],
                vuln['latest_status'],
                vuln['severity'],
                vuln['cvss_score'],
                vuln['products'],
                vuln['impact']
            ])

    print(f"Total CVEs with release date {target_date}: {cve_count}")
    print(f"HTML report written to: {html_path}")
    print(f"CSV report written to: {csv_path}")

except requests.exceptions.RequestException as e:
    print(f"An error occurred: {e}")
