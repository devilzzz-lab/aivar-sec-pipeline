# Custom Terraform (HCL2) policies for the POC. Input is conftest's HCL2 JSON.
# Each message starts with a stable rule id so findings normalize consistently.
package main

import rego.v1

resources(rtype) := [{"name": name, "body": body} |
	some name
	blocks := input.resource[rtype][name]
	some body in as_list(blocks)
]

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

open_cidr(b) if {
	some c in as_list(b.cidr_blocks)
	c == "0.0.0.0/0"
}

open_cidr(b) if {
	some c in as_list(b.ipv6_cidr_blocks)
	c == "::/0"
}

sensitive_port(b) if {
	b.from_port <= 22
	b.to_port >= 22
}

sensitive_port(b) if {
	b.from_port <= 3389
	b.to_port >= 3389
}

sensitive_port(b) if {
	b.from_port == 0
	b.to_port == 0
}

deny contains msg if {
	some r in resources("aws_security_group")
	some ing in as_list(r.body.ingress)
	open_cidr(ing)
	sensitive_port(ing)
	msg := sprintf("POC-TF-001|HIGH|aws_security_group.%s|Ingress open to the internet on an administrative port or all ports (from %v to %v)", [r.name, ing.from_port, ing.to_port])
}

deny contains msg if {
	some r in resources("aws_security_group_rule")
	r.body.type == "ingress"
	open_cidr(r.body)
	sensitive_port(r.body)
	msg := sprintf("POC-TF-001|HIGH|aws_security_group_rule.%s|Ingress open to the internet on an administrative port or all ports", [r.name])
}

deny contains msg if {
	some r in resources("aws_s3_bucket")
	r.body.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("POC-TF-002|HIGH|aws_s3_bucket.%s|Bucket ACL %q makes objects readable outside the account", [r.name, r.body.acl])
}

deny contains msg if {
	some r in resources("aws_s3_bucket_acl")
	r.body.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("POC-TF-002|HIGH|aws_s3_bucket_acl.%s|Bucket ACL %q makes objects readable outside the account", [r.name, r.body.acl])
}

deny contains msg if {
	some r in resources("aws_s3_bucket_public_access_block")
	some k in ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
	r.body[k] == false
	msg := sprintf("POC-TF-003|HIGH|aws_s3_bucket_public_access_block.%s|%s is false", [r.name, k])
}

deny contains msg if {
	some r in resources("aws_db_instance")
	r.body.publicly_accessible == true
	msg := sprintf("POC-TF-004|CRITICAL|aws_db_instance.%s|Database is publicly accessible", [r.name])
}

deny contains msg if {
	some r in resources("aws_db_instance")
	not r.body.storage_encrypted == true
	msg := sprintf("POC-TF-005|HIGH|aws_db_instance.%s|Database storage is not encrypted", [r.name])
}

deny contains msg if {
	some r in resources("aws_ebs_volume")
	not r.body.encrypted == true
	msg := sprintf("POC-TF-006|MEDIUM|aws_ebs_volume.%s|EBS volume is not encrypted", [r.name])
}

wildcard_policy(doc) if regex.match(`"Action"\s*:\s*("\*"|\[\s*"\*"\s*\])`, doc)

wildcard_policy(doc) if regex.match(`"Action"\s*:\s*("[a-z0-9]+:\*")`, doc)

# jsonencode({...}) stays an HCL template string: Action = "*"
wildcard_policy(doc) if regex.match(`Action\s*=\s*("\*"|\[\s*"\*"\s*\])`, doc)

deny contains msg if {
	some rtype in ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"]
	some r in resources(rtype)
	is_string(r.body.policy)
	wildcard_policy(r.body.policy)
	msg := sprintf("POC-TF-007|HIGH|%s.%s|IAM policy grants wildcard actions", [rtype, r.name])
}

deny contains msg if {
	some r in resources("aws_instance")
	r.body.associate_public_ip_address == true
	msg := sprintf("POC-TF-008|MEDIUM|aws_instance.%s|Instance gets a public IP address", [r.name])
}

deny contains msg if {
	some r in resources("aws_instance")
	ud := r.body.user_data
	is_string(ud)
	regex.match(`(?i)(AKIA[0-9A-Z]{16}|password\s*=|secret\s*=)`, ud)
	msg := sprintf("POC-TF-009|HIGH|aws_instance.%s|user_data appears to contain a credential", [r.name])
}
