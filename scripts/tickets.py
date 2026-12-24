"""Remediation units -> GitHub Issues (Phase 2). Run by .github/workflows/tickets.yml.

Reads units/latest.json (downloaded by the workflow through a read-only AWS role) and
uses the workflow's own GITHUB_TOKEN (issues: write). No token is stored anywhere.

  * One issue per selected unit: every P1 and P2, plus the top 25 P3 by score.
  * Idempotent: each issue body carries a stable key, <!-- patchproof-unit: U-xxxxxxxxxx -->.
    A rerun updates the issue (only if its title, body or labels changed), never duplicates it.
  * A unit that is no longer selected gets its issue closed with a comment saying why
    (all its findings closed, or it fell below the ticket threshold). If it comes back,
    the same issue is reopened.
  * At most --max-writes writes (create, update, close, reopen) per run; the rest wait
    for the next run, and the summary says how many.

Modes: sync (default), teardown (label every open issue "lab-torn-down", comment, close
as not planned; the issues stay as evidence).  --drop U-xxx simulates a unit vanishing.
Python standard library only.
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request

KEY_RE = re.compile(r"<!-- patchproof-unit: (U-[0-9a-f]{10}) -->")
BASE_LABEL = "patchproof"
MANAGED_PREFIXES = ("tier:", "patch-group:", "due:")
MANAGED_LABELS = {BASE_LABEL, "kev", "ransomware", "no-fix", "lab-torn-down"}
LABEL_COLORS = {
    "tier:P1": "b60205",
    "tier:P2": "d93f0b",
    "tier:P3": "fbca04",
    "tier:P4": "c5def5",
    "kev": "5319e7",
    "ransomware": "000000",
    "no-fix": "bfdadc",
    "lab-torn-down": "ededed",
    BASE_LABEL: "0e8a16",
}
TOP_P3 = 25
API = "https://api.github.com"


def managed(label):
    return label in MANAGED_LABELS or label.startswith(MANAGED_PREFIXES)


# --- what each issue should look like ----------------------------------------------------
def select(units, top_p3=TOP_P3):
    p12 = [u for u in units if u["tier"] in ("P1", "P2")]
    p3 = sorted((u for u in units if u["tier"] == "P3"), key=lambda u: (-u["score"], u["due_date"] or "", u["unit_id"]))
    return p12 + p3[:top_p3]


def labels_for(u):
    out = [BASE_LABEL, f"tier:{u['tier']}", f"patch-group:{u['patch_group']}", f"due:{u['due_date']}"]
    if u["kev_cves"]:
        out.append("kev")
    if any(c.get("kev_ransomware") for c in u["kev_cves"]):
        out.append("ransomware")
    if not u["fixable"]:
        out.append("no-fix")
    return out


def title_for(u):
    what = f"{u['family']} on {u['patch_group']} ({u['platform']})"
    verb = "No fix yet:" if not u["fixable"] else ("Rebuild image:" if u["patch_group"] == "image-rebuild" else "Patch")
    return f"[{u['tier']}] {verb} {what}"


def _f(x, fmt):
    return "" if x is None else format(x, fmt)


def body_for(u, doc):
    sla = doc.get("rule_version", "?")
    lines = [
        f"<!-- patchproof-unit: {u['unit_id']} -->",
        f"**{u['action']}**",
        "",
        "| | |",
        "|---|---|",
        f"| Tier, score | **{u['tier']}**, {u['score']} / 100 |",
        f"| Due | **{u['due_date']}** ({u['due_basis']}) |",
        f"| Why | {u['reason']} |",
        f"| Target version | `{u['target_version'] or 'none yet'}` |",
        f"| Packages | {', '.join(f'`{p}`' for p in u.get('package_names', [])) or '-'}"
        f"{' ...' if u['packages'] > len(u.get('package_names', [])) else ''} |",
        f"| Findings closed by this action | {u['findings']} ({u['cve_count']} CVEs, {u['packages']} packages) |",
        f"| Resources | {', '.join(u['resources'])} |",
        f"| Unit | `{u['unit_id']}` = {u['patch_group']} x {u['platform']} x {u['family']} x "
        f"{'fixable' if u['fixable'] else 'no fix'} |",
        "",
    ]
    if u["kev_cves"]:
        lines += ["### CISA KEV", "", "| CVE | CISA due date | Ransomware use |", "|---|---|---|"]
        lines += [
            f"| {c['cve']} | {c['kev_due_date']} | {'Known' if c.get('kev_ransomware') else 'Unknown'} |"
            for c in u["kev_cves"]
        ]
        lines.append("")
    shown = u["top_cves"]
    lines += [
        f"### Top {len(shown)} of {u['cve_count']} CVEs by risk score",
        "",
        "| CVE | Severity | CVSS | EPSS | Percentile | KEV | Score | Tier |",
        "|---|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {c['cve']} | {c['severity']} | {_f(c['cvss'], 'g')} | {_f(c['epss'], '.4f')} | "
        f"{_f(c['epss_percentile'], '.3f')} | {'yes' if c['kev'] else ''} | {c['score']} | {c['tier']} |"
        for c in shown
    ]
    if u["cve_count"] > len(shown):
        lines.append(f"\n... and {u['cve_count'] - len(shown)} more CVEs in the same unit.")
    if len(u.get("targets") or {}) > 1:
        lines += ["", "Target version per package: " + ", ".join(f"`{k}` {v or '-'}" for k, v in u["targets"].items())]
    lines += [
        "",
        "---",
        f"Opened and kept up to date by the `tickets` workflow from the PatchProof findings table "
        f"([scoring rule]({doc.get('rule_url', '../blob/main/docs/scoring.md')}) {sla}). "
        "Closed automatically when the unit has no open findings left. Do not edit the first line.",
    ]
    return "\n".join(lines)


# --- the plan: pure, tested --------------------------------------------------------------
def index_issues(issues):
    """key -> the issue that owns it (lowest number); other issues with the same key are duplicates."""
    by_key, dupes = {}, []
    for i in sorted(issues, key=lambda i: i["number"]):
        m = KEY_RE.search(i.get("body") or "")
        if not m:
            continue
        if m.group(1) in by_key:
            dupes.append(i)
        else:
            by_key[m.group(1)] = i
    return by_key, dupes


def plan(doc, issues, drop=(), top_p3=TOP_P3, max_writes=60):
    units = [u for u in doc["units"] if u["unit_id"] not in set(drop)]
    present = {u["unit_id"]: u for u in units}
    wanted = select(units, top_p3)
    wanted_ids = {u["unit_id"] for u in wanted}
    by_key, dupes = index_issues(issues)
    actions = []
    for u in wanted:  # most urgent first, so a capped run does the important ones
        title, body = title_for(u), body_for(u, doc)
        issue = by_key.get(u["unit_id"])
        if issue is None:
            actions.append(
                {"op": "create", "unit": u["unit_id"], "title": title, "body": body, "labels": labels_for(u)}
            )
            continue
        keep = [n for n in issue["labels"] if not managed(n)]
        labels = labels_for(u) + keep
        if issue["state"] == "closed":
            actions.append(
                {
                    "op": "reopen",
                    "unit": u["unit_id"],
                    "number": issue["number"],
                    "title": title,
                    "body": body,
                    "labels": labels,
                    "comment": "Reopened automatically: this unit has open findings again "
                    f"({u['findings']} findings, {u['tier']}).",
                }
            )
        elif issue["title"] != title or issue["body"] != body or sorted(issue["labels"]) != sorted(labels):
            actions.append(
                {
                    "op": "update",
                    "unit": u["unit_id"],
                    "number": issue["number"],
                    "title": title,
                    "body": body,
                    "labels": labels,
                }
            )
    for key, issue in sorted(by_key.items(), key=lambda kv: kv[1]["number"]):
        if issue["state"] != "open" or key in wanted_ids:
            continue
        if key in present:
            u = present[key]
            why = (
                f"Closed automatically: this unit is now {u['tier']} (score {u['score']}) "
                "and below the ticket threshold."
            )
            reason = "not_planned"
        else:
            why = "Closed automatically: this unit has no open findings left in the latest scan."
            if key in set(drop):
                why += " (Simulated with --drop for `p2.sh tickets-close-test`: the findings themselves are unchanged.)"
            reason = "completed"
        actions.append({"op": "close", "unit": key, "number": issue["number"], "comment": why, "state_reason": reason})
    for d in dupes:
        if d["state"] == "open":
            n = by_key[KEY_RE.search(d["body"]).group(1)]["number"]
            actions.append(
                {
                    "op": "close",
                    "unit": "dup",
                    "number": d["number"],
                    "comment": f"Duplicate of #{n}.",
                    "state_reason": "not_planned",
                }
            )
    return actions[:max_writes], actions[max_writes:]


def plan_teardown(issues, when):
    out = []
    for i in issues:
        if i["state"] == "open" and KEY_RE.search(i.get("body") or ""):
            out.append(
                {
                    "op": "teardown",
                    "number": i["number"],
                    "labels": [*i["labels"], "lab-torn-down"],
                    "comment": (
                        f"Lab torn down on {when}: the fleet this issue tracked no longer exists. "
                        "Closed as not planned and kept as Phase 2 evidence."
                    ),
                }
            )
    return out


# --- GitHub REST client -----------------------------------------------------------------
class GitHub:
    def __init__(self, repo, token, gap=1.0):
        self.repo, self.token, self.gap = repo, token, gap

    def call(self, method, path, body=None):
        url = path if path.startswith("https://") else f"{API}{path}"
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 (api.github.com only)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data:
            req.add_header("Content-Type", "application/json")
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
                    raw = r.read()
                    return (json.loads(raw) if raw else None), r.headers
            except urllib.error.HTTPError as e:
                if e.code in (403, 429) and attempt < 3:  # secondary rate limit: back off
                    time.sleep(int(e.headers.get("Retry-After") or 30))
                    continue
                raise RuntimeError(f"{method} {path}: HTTP {e.code} {e.read()[:300]!r}") from e
        raise RuntimeError(f"{method} {path}: gave up")

    def issues(self):
        out, url = [], f"/repos/{self.repo}/issues?state=all&labels={BASE_LABEL}&per_page=100"
        while url:
            page, headers = self.call("GET", url)
            out += [
                {
                    "number": i["number"],
                    "state": i["state"],
                    "title": i["title"],
                    "body": i.get("body") or "",
                    "labels": [lb["name"] for lb in i["labels"]],
                }
                for i in page
                if "pull_request" not in i
            ]
            m = re.search(r'<([^>]+)>; rel="next"', headers.get("Link") or "")
            url = m.group(1) if m else None
        return out

    def ensure_labels(self, names):
        have, url = set(), f"/repos/{self.repo}/labels?per_page=100"
        while url:
            page, headers = self.call("GET", url)
            have |= {lb["name"] for lb in page}
            m = re.search(r'<([^>]+)>; rel="next"', headers.get("Link") or "")
            url = m.group(1) if m else None
        for n in sorted(set(names) - have):
            color = LABEL_COLORS.get(n, "1d76db" if n.startswith("patch-group:") else "c2e0c6")
            self.call("POST", f"/repos/{self.repo}/labels", {"name": n, "color": color})

    def apply(self, a):
        r = f"/repos/{self.repo}/issues"
        if a["op"] == "create":
            out, _ = self.call("POST", r, {"title": a["title"], "body": a["body"], "labels": a["labels"]})
            a["number"] = out["number"]
        elif a["op"] in ("update", "reopen"):
            body = {"title": a["title"], "body": a["body"], "labels": a["labels"]}
            if a["op"] == "reopen":
                body["state"] = "open"
            self.call("PATCH", f"{r}/{a['number']}", body)
            if a.get("comment"):
                self.call("POST", f"{r}/{a['number']}/comments", {"body": a["comment"]})
        elif a["op"] == "close":
            self.call("POST", f"{r}/{a['number']}/comments", {"body": a["comment"]})
            self.call("PATCH", f"{r}/{a['number']}", {"state": "closed", "state_reason": a["state_reason"]})
        elif a["op"] == "teardown":
            self.call("POST", f"{r}/{a['number']}/comments", {"body": a["comment"]})
            self.call(
                "PATCH", f"{r}/{a['number']}", {"labels": a["labels"], "state": "closed", "state_reason": "not_planned"}
            )
        time.sleep(self.gap)  # GitHub asks for a pause between content-creating requests


def summary_lines(doc, done, deferred, mode):
    count = {}
    for a in done:
        count[a["op"]] = count.get(a["op"], 0) + 1
    lines = [f"### PatchProof tickets ({mode})", ""]
    if doc:
        lines.append(
            f"Units file: generated {doc['generated_at']}, rule {doc['rule_version']}, {len(doc['units'])} units."
        )
        lines.append(
            "Selected for issues: "
            + str(len(select(doc["units"])))
            + f" (every P1 and P2 + top {TOP_P3} P3). By tier: "
            + ", ".join(
                f"{t} {v['units']} units / {v['findings']} findings" for t, v in sorted(doc["tier_summary"].items())
            )
        )
    lines.append(
        "Writes: " + (", ".join(f"{k} {v}" for k, v in sorted(count.items())) or "none (everything up to date)")
    )
    if deferred:
        lines.append(f"**Capped:** {len(deferred)} more writes deferred to the next run (--max-writes).")
    lines += [f"- {a['op']} #{a.get('number', '?')} {a.get('title', a.get('unit', ''))}" for a in done]
    return lines


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--units", help="units/latest.json (not needed for --mode teardown)")
    ap.add_argument("--mode", choices=["sync", "teardown"], default="sync")
    ap.add_argument("--drop", default="", help="comma-separated unit IDs to treat as gone (close test)")
    ap.add_argument("--max-writes", type=int, default=60)
    ap.add_argument("--top-p3", type=int, default=TOP_P3)
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    gh = GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
    issues = gh.issues()
    doc = None
    if a.mode == "teardown":
        done, deferred = plan_teardown(issues, time.strftime("%Y-%m-%d")), []
    else:
        with open(a.units, encoding="utf-8") as f:
            doc = json.load(f)
        doc["rule_url"] = f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/blob/main/docs/scoring.md"
        drop = [d.strip() for d in a.drop.split(",") if d.strip()]
        done, deferred = plan(doc, issues, drop, a.top_p3, a.max_writes)
    print(f"{len(issues)} existing PatchProof issues; {len(done)} writes planned, {len(deferred)} deferred")
    if not a.dry_run:
        gh.ensure_labels({lb for x in done for lb in x.get("labels", [])})
        for x in done:
            gh.apply(x)
            print(f"{x['op']:8} #{x.get('number')}  {x.get('title', x.get('comment', ''))[:100]}")
    lines = summary_lines(doc, done, deferred, a.mode + (" (dry run)" if a.dry_run else ""))
    print("\n".join(lines))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
