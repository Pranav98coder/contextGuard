"""Rule catalogue: metadata, base scores and remediation guidance per rule."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    vuln_type: str
    cwe: str
    owasp: str
    severity: str
    base_confidence: float
    remediation: str


A01 = "A01:2021 Broken Access Control"
A02 = "A02:2021 Cryptographic Failures"
A03 = "A03:2021 Injection"
A05 = "A05:2021 Security Misconfiguration"
A06 = "A06:2021 Vulnerable and Outdated Components"
A07 = "A07:2021 Identification and Authentication Failures"
A08 = "A08:2021 Software and Data Integrity Failures"

_RULES = [
    Rule("PY-SQLI", "SQL query built from untrusted input", "SQL Injection", "CWE-89", A03, "high", 0.6,
         "Use parameterised queries (placeholders + parameter tuple); never interpolate input into SQL text."),
    Rule("PY-CMDI", "OS command built from untrusted input with a shell", "Command Injection", "CWE-78", A03, "critical", 0.6,
         "Pass an argument list with shell=False and validate the value against an allow-list."),
    Rule("PY-EVAL", "Dynamic code evaluation of a non-constant expression", "Code Injection", "CWE-95", A03, "high", 0.6,
         "Do not eval() data. Use a restricted parser (e.g. an AST-based arithmetic evaluator) or ast.literal_eval."),
    Rule("PY-PATH", "File path built from untrusted input without containment check", "Path Traversal", "CWE-22", A01, "high", 0.6,
         "Resolve the path with os.path.realpath and verify it stays under the allowed base directory."),
    Rule("PY-DESER", "Unsafe deserialisation", "Insecure Deserialization", "CWE-502", A08, "medium", 0.7,
         "Use yaml.safe_load / json; never unpickle untrusted data."),
    Rule("PY-SECRET", "Hard-coded credential or secret", "Hard-coded Secret", "CWE-798", A07, "high", 0.75,
         "Load secrets from the environment or a secret manager and rotate the exposed value."),
    Rule("PY-WEAKHASH", "Weak hash used for passwords", "Weak Cryptography", "CWE-916", A02, "medium", 0.8,
         "Hash passwords with a slow salted KDF (bcrypt, scrypt, argon2 or hashlib.pbkdf2_hmac)."),
    Rule("PY-DEBUG", "Debug mode enabled in application entrypoint", "Security Misconfiguration", "CWE-489", A05, "medium", 0.85,
         "Drive debug mode from configuration and keep it off in non-development environments."),
    Rule("PY-TLS", "TLS certificate verification disabled", "Improper Certificate Validation", "CWE-295", A02, "medium", 0.9,
         "Keep verify=True (default) and configure a CA bundle if a private CA is used."),
    Rule("PY-AUTHZ", "Administrative endpoint without role-based authorisation", "Broken Access Control", "CWE-285", A01, "high", 0.75,
         "Protect administrative routes with a role check (e.g. @admin_required)."),
    Rule("PY-AUTHN", "Endpoint without authentication", "Missing Authentication", "CWE-306", A07, "medium", 0.5,
         "Add an authentication decorator or document the endpoint as intentionally public."),
    Rule("PY-SSRF", "Outbound request target accepted without an approved-destination policy", "Server-Side Request Forgery",
         "CWE-918", "A10:2021 Server-Side Request Forgery", "medium", 0.6,
         "Check the parsed hostname against an approved-destination allow-list (from configuration) before any outbound call."),
    Rule("PY-LOG-SENSITIVE", "Sensitive request data written to logs", "Sensitive Information in Logs", "CWE-532",
         "A09:2021 Security Logging and Monitoring Failures", "medium", 0.8,
         "Log a small allow-list of operational fields (method, path, status, duration, correlation id); never whole header maps."),
    Rule("PY-PROBE", "Unauthenticated health/readiness probe", "Exposure of Operational Endpoint", "CWE-200", A05, "info", 0.5,
         "Confirm with the deployment owner that probes are only reachable from the gateway / orchestrator network."),
    Rule("TF-WILDCARD-POLICY", "Access policy grants every action on every resource", "Excessive Privilege", "CWE-269", A01,
         "medium", 0.8, "Replace Action \"*\" / Resource \"*\" with the specific actions and resources the workload needs."),
    Rule("JS-XSS", "Untrusted data written to the DOM as HTML", "Cross-Site Scripting", "CWE-79", A03, "medium", 0.55,
         "Use textContent / safe DOM APIs or sanitise with a vetted library (e.g. DOMPurify)."),
    Rule("JS-EVAL", "Dynamic code evaluation", "Code Injection", "CWE-95", A03, "high", 0.5,
         "Remove eval/new Function; parse data with JSON.parse."),
    Rule("JS-CMDI", "Shell command built from input (child_process)", "Command Injection", "CWE-78", A03, "critical", 0.5,
         "Use execFile/spawn with an argument array and validate input."),
    Rule("JS-SQLI", "SQL query built by string concatenation", "SQL Injection", "CWE-89", A03, "high", 0.5,
         "Use parameterised queries."),
    Rule("GEN-SECRET", "Hard-coded credential or secret", "Hard-coded Secret", "CWE-798", A07, "high", 0.6,
         "Move the secret to a secret manager / environment variable and rotate it."),
    Rule("JAVA-SQLI", "JDBC query built by string concatenation", "SQL Injection", "CWE-89", A03, "high", 0.55,
         "Use PreparedStatement with bound parameters."),
    Rule("JAVA-CMDI", "Runtime.exec with concatenated command", "Command Injection", "CWE-78", A03, "critical", 0.55,
         "Use ProcessBuilder with an argument list and validate input."),
    Rule("JAVA-DESER", "Java native deserialisation", "Insecure Deserialization", "CWE-502", A08, "high", 0.45,
         "Avoid ObjectInputStream on untrusted data or use an allow-list ObjectInputFilter."),
    Rule("JAVA-WEAKHASH", "Weak message digest", "Weak Cryptography", "CWE-327", A02, "medium", 0.5,
         "Use SHA-256+ for integrity and a KDF for passwords."),
    Rule("GO-SQLI", "SQL query built with fmt.Sprintf/concatenation", "SQL Injection", "CWE-89", A03, "high", 0.55,
         "Use placeholders with db.Query(query, args...)."),
    Rule("GO-CMDI", "Shell invocation via exec.Command(\"sh\", \"-c\")", "Command Injection", "CWE-78", A03, "high", 0.5,
         "Call the binary directly with an argument list."),
    Rule("GO-TLS", "TLS verification disabled (InsecureSkipVerify)", "Improper Certificate Validation", "CWE-295", A02, "medium", 0.8,
         "Remove InsecureSkipVerify and trust the proper CA."),
    Rule("DOCKER-ROOT", "Container runs as root (no USER instruction)", "Security Misconfiguration", "CWE-250", A05, "medium", 0.8,
         "Create an unprivileged user and add a USER instruction before CMD/ENTRYPOINT."),
    Rule("DOCKER-LATEST", "Base image not pinned (latest / no tag)", "Software Supply Chain", "CWE-1357", A08, "low", 0.8,
         "Pin the base image to a specific version or digest."),
    Rule("DOCKER-SECRET", "Secret in Dockerfile ENV/ARG", "Hard-coded Secret", "CWE-798", A07, "high", 0.7,
         "Pass secrets at runtime or with BuildKit secrets."),
    Rule("TF-OPEN-ADMIN", "Administrative port open to the internet", "Security Misconfiguration", "CWE-284", A05, "high", 0.85,
         "Restrict ingress CIDRs for admin ports to a bastion/VPN range."),
    Rule("TF-S3-PUBLIC", "Storage bucket publicly readable", "Security Misconfiguration", "CWE-732", A01, "high", 0.85,
         "Use a private ACL and an explicit bucket policy; enable S3 Block Public Access."),
    Rule("TF-UNENCRYPTED", "Storage not encrypted at rest", "Cryptographic Failures", "CWE-311", A02, "medium", 0.8,
         "Enable encryption at rest (storage_encrypted = true / KMS)."),
    Rule("TF-PUBLIC-DB", "Database publicly accessible", "Security Misconfiguration", "CWE-284", A05, "high", 0.85,
         "Set publicly_accessible = false and place the DB in private subnets."),
    Rule("K8S-PRIVILEGED", "Privileged container / host access", "Security Misconfiguration", "CWE-250", A05, "high", 0.8,
         "Drop privileged mode and host namespaces; set runAsNonRoot: true."),
    Rule("CONFIG-SECRET", "Secret in configuration file", "Hard-coded Secret", "CWE-798", A07, "high", 0.6,
         "Reference a secret store / environment variable instead of a literal."),
    Rule("SCA-VULN-DEP", "Dependency with known vulnerabilities", "Vulnerable Dependency", "CWE-1395", A06, "high", 0.9,
         "Upgrade to the fixed version listed in the advisory and re-run the test-suite."),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}

# Bandit test-id -> ContextGuard rule (multi-scanner correlation).
BANDIT_MAP = {
    "B608": "PY-SQLI", "B602": "PY-CMDI", "B605": "PY-CMDI", "B604": "PY-CMDI", "B609": "PY-CMDI",
    "B307": "PY-EVAL", "B102": "PY-EVAL", "B506": "PY-DESER", "B301": "PY-DESER", "B403": None,
    "B105": "PY-SECRET", "B106": "PY-SECRET", "B107": "PY-SECRET", "B303": "PY-WEAKHASH",
    "B324": "PY-WEAKHASH", "B201": "PY-DEBUG", "B501": "PY-TLS", "B310": "PY-SSRF", "B113": None, "B404": None, "B101": None,
}


def rule(rule_id: str) -> Rule:
    return RULES[rule_id]
