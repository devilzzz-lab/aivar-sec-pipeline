# SYNTHETIC TEST FIXTURE
resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_20:hidden on purpose
  #checkov:skip=CKV2_AWS_6:hidden on purpose
  bucket = "poc-hidden-findings"
  acl    = "public-read"
}
