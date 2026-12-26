# The Phase 4 SLA dashboard. The metrics themselves are not Terraform resources: scripts/sla.py publish
# writes them (namespace PatchProof/SLA) from docs/evidence/sla.json with each run's real timestamp.
# Nothing else is created: no IAM role (the owner's SSO role publishes), no alarms, no log groups.

locals {
  ns    = "PatchProof/SLA"
  tiers = ["P1", "P2", "P3", "P4"]
  # The 4 patch groups the units belong to (sla.json metrics.by_patch_group)
  groups = ["canary", "prod", "image-rebuild", "image-rebuild-jenkins"]
  clocks = ["Policy", "Detection"]
  stats  = ["Mean", "Median", "P90"]
  blob   = "${var.repo_url}/blob/main"

  # Metrics with one data point each (as of the after-build-#6 scan) are drawn as bars over the whole range
  bar = { view = "bar", stacked = false, setPeriodToTimeRange = true, stat = "Maximum", period = 3600 }

  widgets = [
    {
      type = "text", x = 0, y = 0, width = 24, height = 3,
      properties = {
        markdown = join("\n", [
          "# PatchProof SLA (rule 2026-12-24.1)",
          "Every point comes from [docs/evidence/sla.json](${local.blob}/docs/evidence/sla.json), published by `scripts/sla.py publish` at the run's real time. The fleet was torn down on 2026-12-25; the last point is the after-build-#6 scan (2026-12-25T20:35:49Z).",
          "Evidence: [POA&M](${local.blob}/docs/poam.md) · [poam.csv](${local.blob}/docs/poam.csv) · [OSCAL POA&M](${local.blob}/oscal/poam.json) · [OSCAL assessment results](${local.blob}/oscal/assessment-results.json) · [SLA report](${local.blob}/docs/sla-report.md) · [evidence index](${local.blob}/docs/evidence/README.md)",
        ])
      }
    },
    {
      type = "metric", x = 0, y = 3, width = 6, height = 6,
      properties = {
        title = "KEV open (latest run)", view = "singleValue", region = var.region, stat = "Maximum", period = 300,
        metrics = [
          [local.ns, "KEVOpen", "Tier", "ALL", "PatchGroup", "ALL", { label = "KEV findings open" }],
          [local.ns, "KEVOpenCVEs", "Tier", "ALL", "PatchGroup", "ALL", { label = "KEV CVEs open" }],
        ]
      }
    },
    {
      type = "metric", x = 6, y = 3, width = 18, height = 6,
      properties = {
        title  = "Open findings by tier, per run (Phase 1 baseline is untiered: total only)", view = "timeSeries",
        region = var.region, stat = "Maximum", period = 3600, stacked = false,
        metrics = concat(
          [[local.ns, "OpenFindings", "Tier", "ALL", "PatchGroup", "ALL", { label = "All tiers" }]],
          [for t in local.tiers : [local.ns, "OpenFindings", "Tier", t, "PatchGroup", "ALL", { label = t }]],
        )
        yAxis = { left = { min = 0, showUnits = false } }
      }
    },
    {
      type = "metric", x = 0, y = 9, width = 8, height = 6,
      properties = merge(local.bar, {
        title = "Open units, after build #6 (by tier, by patch group)", region = var.region,
        metrics = concat(
          [for t in local.tiers : [local.ns, "OpenUnits", "Tier", t, "PatchGroup", "ALL", { label = t }]],
          [for g in local.groups : [local.ns, "OpenUnits", "Tier", "ALL", "PatchGroup", g, { label = g }]],
        )
      })
    },
    {
      type = "metric", x = 8, y = 9, width = 6, height = 6,
      properties = merge(local.bar, {
        title   = "Overdue open units, after build #6", region = var.region,
        metrics = [for c in local.clocks : [local.ns, "OverdueUnits", "Tier", "ALL", "PatchGroup", "ALL", "Clock", c, { label = "${c} clock" }]]
      })
    },
    {
      type = "metric", x = 14, y = 9, width = 10, height = 6,
      properties = merge(local.bar, {
        title = "MTTR by tier, hours (393 closed units)", region = var.region,
        # setproduct, not flatten: flatten would also flatten each metric line into loose strings
        metrics = [
          for p in setproduct(concat(local.tiers, ["ALL"]), local.stats) :
          [local.ns, "MTTRHours", "Tier", p[0], "PatchGroup", "ALL", "Measure", p[1], { label = "${p[0] == "ALL" ? "Overall" : p[0]} ${p[1]}" }]
        ]
      })
    },
    {
      type = "metric", x = 0, y = 15, width = 14, height = 6,
      properties = merge(local.bar, {
        title = "% of closed units within SLA, both clocks", region = var.region,
        metrics = [
          for p in setproduct(concat(local.tiers, ["ALL"]), local.clocks) :
          [local.ns, "PctWithinSLA", "Tier", p[0], "PatchGroup", "ALL", "Clock", p[1], { label = "${p[0] == "ALL" ? "Overall" : p[0]} ${p[1]}" }]
        ]
        yAxis = { left = { min = 0, max = 100 } }
      })
    },
    {
      type = "text", x = 14, y = 15, width = 10, height = 6,
      properties = {
        markdown = join("\n", [
          "## Two SLA clocks (never mixed)",
          "**Policy clock:** the unit's due date from the scoring rule. For KEV that is CISA's due date, set when CISA listed the CVE, which in this lab is before the fleet existed. So all 6 closed KEV units missed it (P1 policy 17/23).",
          "",
          "**Detection clock:** when PatchProof first saw the unit, plus the tier's SLA days (P1 7, P2 14; P3 90 and P4 180, FedRAMP Moderate and Low). It measures how fast PatchProof acts once it can see a finding.",
          "",
          "Details: [SLA report](${local.blob}/docs/sla-report.md) · [scoring rule](${local.blob}/docs/scoring.md)",
        ])
      }
    },
  ]
}

resource "aws_cloudwatch_dashboard" "sla" {
  dashboard_name = var.dashboard_name
  dashboard_body = jsonencode({ start = var.start, end = var.end, periodOverride = "inherit", widgets = local.widgets })
}
