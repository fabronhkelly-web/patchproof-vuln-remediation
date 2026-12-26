###############################################################################
# The same findings pipeline as Phases 1-4 (terraform/modules/findings): patchproof-findings,
# the KEV table, the daily KEV/EPSS feeds, and the one Lambda that normalizes, enriches and
# scores (rule 2026-12-24.1). Phase 5 adds the Trivy path: the collector's snapshot lands in
# s3://<intel>/trivy/ and the bucket notification starts the same Lambda.
###############################################################################

module "findings" {
  source = "../modules/findings"

  name                  = var.name
  log_retention_days    = var.log_retention_days
  image_repository_arns = [aws_ecr_repository.app.arn]
  trivy_reports         = true
  units_scope           = "k8s-" # tickets.yml opens and closes only k8s-* issues from this table
}
