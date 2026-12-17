locals {
  ssm_pii = aws_ssm_parameter.pii_key.arn
  ssm_llm = [for p in aws_ssm_parameter.llm_key : p.arn]

  functions = {
    gateway = { handler = "gateway.handlers.gateway_handler", memory = 512, timeout = 15, url_auth = "AWS_IAM", llm = false }
    console = { handler = "gateway.handlers.console_handler", memory = 1024, timeout = 60, url_auth = "NONE", llm = false }
    admin   = { handler = "gateway.handlers.admin_handler", memory = 1024, timeout = 120, url_auth = "NONE", llm = false }
    agent   = { handler = "gateway.handlers.agent_handler", memory = 1024, timeout = 300, url_auth = null, llm = true }
    jobs    = { handler = "gateway.handlers.jobs_handler", memory = 512, timeout = 300, url_auth = null, llm = false }
  }

  agent_fn_arn = "arn:${data.aws_partition.current.partition}:lambda:${var.region}:${data.aws_caller_identity.me.account_id}:function:${var.prefix}-agent"

  policy_vars = { for name, f in local.functions : name => {
    log_group_arn = "arn:${data.aws_partition.current.partition}:logs:${var.region}:${data.aws_caller_identity.me.account_id}:log-group:/aws/lambda/${var.prefix}-${name}"
    audit_arn     = aws_dynamodb_table.audit.arn
    state_arn     = aws_dynamodb_table.state.arn
    control_arn   = aws_dynamodb_table.control.arn
    bucket_arn    = aws_s3_bucket.artifacts.arn
    region        = var.region
    agent_fn_arn  = local.agent_fn_arn
    ssm_params    = jsonencode(f.llm ? concat([local.ssm_pii], local.ssm_llm) : [local.ssm_pii])
  } }

  dashboard_origin = "https://${aws_cloudfront_distribution.dashboard.domain_name}"

  common_env = {
    SG_AUDIT_TABLE       = aws_dynamodb_table.audit.name
    SG_STATE_TABLE       = aws_dynamodb_table.state.name
    SG_CONTROL_TABLE     = aws_dynamodb_table.control.name
    SG_ARTIFACT_BUCKET   = aws_s3_bucket.artifacts.bucket
    SG_PII_KEY_PARAM     = aws_ssm_parameter.pii_key.name
    SG_COGNITO_ISSUER    = "https://cognito-idp.${var.region}.amazonaws.com/${aws_cognito_user_pool.main.id}"
    SG_COGNITO_CLIENT_ID = aws_cognito_user_pool_client.dashboard.id
    SG_AGENT_FUNCTION    = "${var.prefix}-agent"
    SG_ALLOWED_ORIGIN    = local.dashboard_origin
    SG_AGENT_CALLERS     = jsonencode(var.agent_callers)
    SG_ANCHOR_RETENTION  = tostring(var.anchor_retention_days)
    SG_LLM_KEY_PARAMS = jsonencode({
      GROQ_API_KEY   = aws_ssm_parameter.llm_key["groq"].name
      GEMINI_API_KEY = aws_ssm_parameter.llm_key["gemini"].name
    })
  }
}

# ---------------------------------------------------------------- roles (one per function)

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "fn" {
  for_each           = local.functions
  name               = "${var.prefix}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json
}

resource "aws_iam_role_policy" "fn" {
  for_each = local.functions
  name     = "least-privilege"
  role     = aws_iam_role.fn[each.key].id
  policy = jsonencode(jsondecode(templatefile("${path.module}/policies/${each.key}.json.tftpl", merge(
    local.policy_vars[each.key],
    {
      common          = templatefile("${path.module}/policies/_common.json.tftpl", local.policy_vars[each.key])
      deny_killswitch = templatefile("${path.module}/policies/_deny_killswitch.json.tftpl", local.policy_vars[each.key])
    }
  ))))
}

# ---------------------------------------------------------------- functions

resource "aws_cloudwatch_log_group" "fn" {
  for_each          = local.functions
  name              = "/aws/lambda/${var.prefix}-${each.key}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "fn" {
  for_each         = local.functions
  function_name    = "${var.prefix}-${each.key}"
  role             = aws_iam_role.fn[each.key].arn
  handler          = each.value.handler
  runtime          = "python3.12"
  architectures    = ["arm64"]
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  memory_size      = each.value.memory
  timeout          = each.value.timeout
  environment { variables = local.common_env }
  logging_config {
    log_format = "Text"
    log_group  = aws_cloudwatch_log_group.fn[each.key].name
  }
  depends_on = [aws_iam_role_policy.fn, aws_cloudwatch_log_group.fn]
}

resource "aws_lambda_function_url" "fn" {
  for_each           = { for k, v in local.functions : k => v if v.url_auth != null }
  function_name      = aws_lambda_function.fn[each.key].function_name
  authorization_type = each.value.url_auth
  # No URL-level CORS: the function answers preflight and sets the CORS headers itself
  # (allowed origin = the CloudFront dashboard), so there is one source of truth.
}

# Public URLs (console, admin) still require a Cognito token checked in code. Since Oct 2025
# a NONE-auth URL needs both permissions; InvokeFunction is limited to calls via the URL.
resource "aws_lambda_permission" "url_public" {
  for_each               = { for k, v in local.functions : k => v if v.url_auth == "NONE" }
  statement_id           = "PublicFunctionUrl"
  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.fn[each.key].function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "url_public_invoke" {
  for_each                 = { for k, v in local.functions : k => v if v.url_auth == "NONE" }
  statement_id             = "PublicFunctionUrlInvoke"
  action                   = "lambda:InvokeFunction"
  function_name            = aws_lambda_function.fn[each.key].function_name
  principal                = "*"
  invoked_via_function_url = true
}

# ---------------------------------------------------------------- schedules (EventBridge, free)

resource "aws_cloudwatch_event_rule" "job" {
  for_each            = { drill = var.drill_schedule, export = var.export_schedule, expire = "rate(6 hours)" }
  name                = "${var.prefix}-${each.key}"
  schedule_expression = each.value
}

locals {
  job_targets = { drill = "admin", export = "jobs", expire = "jobs" }
  job_inputs  = { drill = { job = "drill" }, export = { job = "export" }, expire = { job = "expire" } }
}

resource "aws_cloudwatch_event_target" "job" {
  for_each = local.job_targets
  rule     = aws_cloudwatch_event_rule.job[each.key].name
  arn      = aws_lambda_function.fn[each.value].arn
  input    = jsonencode(local.job_inputs[each.key])
}

resource "aws_lambda_permission" "job" {
  for_each      = local.job_targets
  statement_id  = "Schedule-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.fn[each.value].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.job[each.key].arn
}
