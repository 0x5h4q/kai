package main

block_settings := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_s3_bucket_public_access_block"
	some setting in block_settings
	rc.change.after[setting] == false
	msg := sprintf("%s: %s is false, public access is not fully blocked", [rc.address, setting])
}
