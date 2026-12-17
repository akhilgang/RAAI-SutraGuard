output "region" {
  value = var.region
}

output "dashboard_url" {
  value = local.dashboard_origin
}

output "gateway_url" {
  description = "For agents: AWS_IAM-signed requests (sutraguard.sdk.RemoteGuard + sigv4_signer)."
  value       = aws_lambda_function_url.fn["gateway"].function_url
}

output "console_url" {
  value = aws_lambda_function_url.fn["console"].function_url
}

output "admin_url" {
  value = aws_lambda_function_url.fn["admin"].function_url
}

output "user_pool_id" {
  value = aws_cognito_user_pool.main.id
}

output "artifact_bucket" {
  value = aws_s3_bucket.artifacts.bucket
}

output "control_table" {
  value = aws_dynamodb_table.control.name
}

output "function_names" {
  value = { for k, f in aws_lambda_function.fn : k => f.function_name }
}

output "role_arns" {
  value = { for k, r in aws_iam_role.fn : k => r.arn }
}
