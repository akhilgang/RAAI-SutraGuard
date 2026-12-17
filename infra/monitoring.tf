# Five custom metrics and seven alarms: inside the always-free 10 + 10. Metrics come from the
# JSON lines the handlers log ({"sutraguard": ...}), via metric filters. One SNS topic emails
# var.alert_email (you confirm the subscription once from the email AWS sends).

resource "aws_sns_topic" "alerts" {
  name = "${var.prefix}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

locals {
  metric_filters = {
    denials-gateway = { log = "gateway", metric = "PolicyDenials", pattern = "{ $.sutraguard = \"decision\" && $.verdict = \"deny\" }" }
    denials-agent   = { log = "agent", metric = "PolicyDenials", pattern = "{ $.sutraguard = \"decision\" && $.verdict = \"deny\" }" }
    fallbacks       = { log = "agent", metric = "Fallbacks", pattern = "{ $.sutraguard = \"fallback\" }" }
    verify-failed   = { log = "jobs", metric = "AuditVerifyFailures", pattern = "{ $.sutraguard = \"verify\" && $.ok IS FALSE }" }
    drill-failed    = { log = "admin", metric = "DrillFailures", pattern = "{ $.sutraguard = \"drill\" && $.passed IS FALSE }" }
    caller-refused  = { log = "gateway", metric = "CallersRefused", pattern = "{ $.sutraguard = \"caller_refused\" }" }
  }

  alarms = {
    # para 158: a burst of denials can mean an attack or a broken agent
    deny-spike      = { metric = "PolicyDenials", threshold = 25, period = 3600, desc = "More than 25 policy denials in an hour (RAAI para 158)." }
    fallbacks       = { metric = "Fallbacks", threshold = 3, period = 3600, desc = "Three or more non-AI fallbacks in an hour: LLM outage or kill switch (paras 162-163)." }
    verify-failed   = { metric = "AuditVerifyFailures", threshold = 1, period = 86400, desc = "Audit hash chain failed verification (para 142)." }
    drill-failed    = { metric = "DrillFailures", threshold = 1, period = 86400, desc = "Kill-switch drill failed (para 164)." }
    callers-refused = { metric = "CallersRefused", threshold = 5, period = 3600, desc = "Unregistered principals calling the gateway (para 139)." }
  }
}

resource "aws_cloudwatch_log_metric_filter" "m" {
  for_each       = local.metric_filters
  name           = "${var.prefix}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.fn[each.value.log].name
  pattern        = each.value.pattern
  metric_transformation {
    name          = each.value.metric
    namespace     = "SutraGuard"
    value         = "1"
    default_value = null
  }
}

resource "aws_cloudwatch_metric_alarm" "m" {
  for_each            = local.alarms
  alarm_name          = "${var.prefix}-${each.key}"
  alarm_description   = each.value.desc
  namespace           = "SutraGuard"
  metric_name         = each.value.metric
  statistic           = "Sum"
  period              = each.value.period
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  for_each            = toset(["gateway", "agent"])
  alarm_name          = "${var.prefix}-${each.key}-errors"
  alarm_description   = "Unhandled errors in the ${each.key} function."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.fn[each.key].function_name }
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 3
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---------------------------------------------------------------- budget (first two are free)

resource "aws_budgets_budget" "monthly" {
  name         = "${var.prefix}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}
