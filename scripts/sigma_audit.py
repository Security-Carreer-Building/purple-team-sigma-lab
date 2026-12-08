import yaml, os, sys, datetime
from collections import defaultdict

RULES_DIR = "sigma-rules"
REPORTS_DIR = "reports"
REQUIRED_KEYS = ["title", "logsource", "detection"]

def validate_rule(rule):
    errors = []
    if not isinstance(rule, dict):
        return ["Rule is not a valid mapping"]
    for key in REQUIRED_KEYS:
        if key not in rule:
            errors.append("Missing required key: " + key)
    det = rule.get("detection", {})
    if isinstance(det, dict) and "condition" not in det:
        errors.append("detection section missing 'condition'")
    return errors

def extract_techniques(rule):
    tags = rule.get("tags", []) or []
    return [t.replace("attack.", "") for t in tags if t.startswith("attack.t")]

def print_separator(widths, char="+", fill="-"):
    parts = [char]
    for w in widths:
        parts.append(fill * (w + 2) + char)
    print("".join(parts))

def print_row(cells, widths):
    parts = ["|"]
    for i, cell in enumerate(cells):
        parts.append(" " + str(cell).ljust(widths[i]) + " |")
    print("".join(parts))

def main():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    files = sorted(f for f in os.listdir(RULES_DIR) if f.endswith(".yml"))
    total, invalid = len(files), 0
    coverage = defaultdict(list)
    table_data = []

    for f in files:
        with open(os.path.join(RULES_DIR, f)) as fh:
            rule = yaml.safe_load(fh)
        techs = extract_techniques(rule) if rule else []
        for t in techs:
            coverage[t].append(rule.get("title", f))
        errors = validate_rule(rule)
        status = "OK" if not errors else "INVALID"
        if errors:
            invalid += 1
        table_data.append([f, status, ", ".join(techs) if techs else "-"])

    # === HEADER ===
    print()
    print("=" * 70)
    print("  SIGMA RULES VALIDATION REPORT")
    print("  Generated: " + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    print("=" * 70)
    print()

    # === SUMMARY ===
    valid = total - invalid
    print("  Total rules : " + str(total))
    print("  Valid       : " + str(valid))
    print("  Invalid     : " + str(invalid))
    print("  Techniques  : " + str(len(coverage)) + " / 10")
    print()

    # === RULES TABLE ===
    widths = [35, 10, 25]
    print_separator(widths)
    print_row(["RULE", "STATUS", "TECHNIQUES"], widths)
    print_separator(widths)
    for row in table_data:
        status_display = "[OK]" if row[1] == "OK" else "[FAIL]"
        print_row([row[0], status_display, row[2]], widths)
    print_separator(widths)
    print()

    # === MITRE COVERAGE TABLE ===
    widths2 = [15, 10]
    print_separator(widths2)
    print_row(["TECHNIQUE", "RULES"], widths2)
    print_separator(widths2)
    for tech in sorted(coverage):
        print_row([tech.upper(), str(len(coverage[tech]))], widths2)
    print_separator(widths2)
    print()

    # === RESULT ===
    if invalid == 0:
        print("  RESULT: ALL RULES VALID")
    else:
        print("  RESULT: " + str(invalid) + " INVALID RULE(S)")
    print()
    print("=" * 70)

    # === GENERATE MARKDOWN REPORTS ===
    lines = ["# Sigma Rules Validation Report", "", "Total rules: " + str(total), "",
             "| Rule | Status | Techniques |", "|------|--------|------------|"]
    lines += ["| " + r[0] + " | " + r[1] + " | " + r[2] + " |" for r in table_data]
    lines.append("")
    lines.append("RESULT: All rules valid." if invalid == 0 else "RESULT: " + str(invalid) + " invalid rule(s).")
    with open(os.path.join(REPORTS_DIR, "validation_results.md"), "w") as o:
        o.write("\n".join(lines))

    cov = ["# MITRE ATT&CK Coverage", "", "Unique techniques covered: " + str(len(coverage)), "",
           "| Technique | Rules |", "|-----------|-------|"]
    cov += ["| " + t + " | " + str(len(coverage[t])) + " |" for t in sorted(coverage)]
    with open(os.path.join(REPORTS_DIR, "mitre_coverage.md"), "w") as o:
        o.write("\n".join(cov))

    sys.exit(1 if invalid else 0)

if __name__ == "__main__":
    main()
