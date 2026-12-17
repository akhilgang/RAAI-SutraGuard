variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "prefix" {
  description = "Name prefix for every resource."
  type        = string
  default     = "sutraguard"
}

variable "alert_email" {
  description = "Receives the AWS Budget alerts and the monitoring alarms. Set in terraform.tfvars (gitignored)."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

variable "budget_usd" {
  description = "Monthly AWS Budget. Alerts at 80% actual and 100% forecast."
  type        = number
  default     = 3
}

variable "agent_callers" {
  description = <<-EOT
    Which IAM principals may call the gateway as which agent. Keys are agent ids (each needs
    a policy, bundled or in s3://<artifacts>/policies/<id>.yaml); values are ARN patterns
    with * wildcards, e.g. "arn:aws:sts::123456789012:assumed-role/support-bot-role/*".
  EOT
  type        = map(list(string))
  default     = {}
}

variable "lambda_zip" {
  description = "Package built by infra/build.py."
  type        = string
  default     = "../build/lambda.zip"
}

variable "drill_schedule" {
  description = "Kill-switch drill (para 164). Default: Mondays 03:30 UTC."
  type        = string
  default     = "cron(30 3 ? * MON *)"
}

variable "export_schedule" {
  description = "Audit export to S3, chain verification and head anchor."
  type        = string
  default     = "rate(1 day)"
}

variable "anchor_retention_days" {
  description = "Object Lock (governance) retention for audit exports and anchors."
  type        = number
  default     = 30
}

variable "log_retention_days" {
  type    = number
  default = 7
}
