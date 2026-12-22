package lab.gate

import rego.v1

# Shared base input: valid build-identity + unit-test for DEV
base_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{
			"kind": "unit-test",
			"verified": true,
			"predicate": {"failed": 0},
		},
	],
}

# Rule 1: no verified build-identity -> deny
test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [],
	}
}

test_allow_with_build_identity if {
	not deny["no verified build-identity evidence"] with input as base_input
}

# Rule 2: signatureVerified false -> deny
test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": false, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
		],
	}
}

test_allow_signature_verified if {
	not deny["build-identity signature not verified"] with input as base_input
}

# Rule 3: tree mismatch -> deny
test_deny_tree_mismatch if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "different"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
		],
	}
}

test_allow_tree_matches if {
	not deny["build-identity belongs to different content"] with input as base_input
}

# Rule 4: no unit-test -> deny
test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
		],
	}
}

test_allow_with_unit_test if {
	not deny["no verified unit-test evidence"] with input as base_input
}

# Rule 4b: unit-test failures -> deny
test_deny_unit_test_failures if {
	deny["unit-test has failures"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{
				"kind": "unit-test",
				"verified": true,
				"predicate": {"failed": 2},
			},
		],
	}
}

test_allow_unit_test_no_failures if {
	not deny["unit-test has failures"] with input as base_input
}

# Rule 5: STAGING requires security-scan
test_deny_no_security_scan_staging if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
		],
	}
}

test_allow_no_security_scan_dev if {
	not deny["no verified security-scan evidence"] with input as base_input
}

# Rule 5b: STAGING critical vulnerabilities -> deny
test_deny_critical_vulnerabilities_staging if {
	deny["security-scan has critical vulnerabilities"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
			{
				"kind": "security-scan",
				"verified": true,
				"predicate": {"critical": 1, "high": 0},
			},
		],
	}
}

test_allow_no_critical_vulnerabilities_staging if {
	not deny["security-scan has critical vulnerabilities"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
			{
				"kind": "security-scan",
				"verified": true,
				"predicate": {"critical": 0, "high": 2},
			},
		],
	}
}

# PROD: no release-approval -> deny
prod_base_input := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [
		{
			"kind": "build-identity",
			"verified": true,
			"predicate": {"signatureVerified": true, "tree": "abc123"},
		},
		{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
		{
			"kind": "security-scan",
			"verified": true,
			"predicate": {"critical": 0, "high": 0},
		},
		{
			"kind": "release-approval",
			"verified": true,
			"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
		},
	],
}

test_deny_no_release_approval_prod if {
	deny["no verified release-approval evidence"] with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
			{
				"kind": "security-scan",
				"verified": true,
				"predicate": {"critical": 0, "high": 0},
			},
		],
	}
}

test_deny_wrong_role_prod if {
	wrong_role_input := {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			{
				"kind": "build-identity",
				"verified": true,
				"predicate": {"signatureVerified": true, "tree": "abc123"},
			},
			{"kind": "unit-test", "verified": true, "predicate": {"failed": 0}},
			{
				"kind": "security-scan",
				"verified": true,
				"predicate": {"critical": 0, "high": 0},
			},
			{
				"kind": "release-approval",
				"verified": true,
				"predicate": {"approver": "Dave Developer", "role": "Developer", "ticket": "CHG0099999"},
			},
		],
	}
	not allow with input as wrong_role_input
}

test_allow_release_manager_prod if {
	allow with input as prod_base_input
}
