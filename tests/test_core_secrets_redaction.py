from ai_code_reviewer.core.secrets import redact_secrets, scan_secrets
from ai_code_reviewer.models import LanguageId, SourceFile


def test_scan_secrets_masks_evidence_and_ignores_placeholders() -> None:
    code = '''
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
REAL_KEY = "AKIAIOSFODNN7REALKEY"
OPENAI_KEY = "sk-proj-9kLmN2pQrStUvWxYz8aBcDeFgH"
PASSWORD = "example_placeholder_password"
DB_URL = "postgres://admin:S3cr3tP@ssw0rd!@db.internal:5432/prod"
'''
    sf = SourceFile(path="config.py", language=LanguageId.PYTHON, size_bytes=len(code), line_count=7)
    findings = scan_secrets(sf, code)
    rules = {f.rule_id for f in findings}
    assert "secret-aws-access-key" in rules
    assert "secret-ai-api-key" in rules
    assert "secret-db-conn-string" in rules
    # Ensure full secret is NOT echoed verbatim in report evidence
    for f in findings:
        assert "sk-proj-9kLmN2pQrStUvWxYz8aBcDeFgH" not in f.evidence
        assert "AKIAIOSFODNN7REALKEY" not in f.evidence
        assert "S3cr3tP@ssw0rd!" not in f.evidence


def test_redact_secrets_before_cloud_call() -> None:
    snippet = (
        'key = "sk-ant-api03-abcdefghijklmnopqrstuv"\n'
        'gh = "ghp_1234567890abcdefghijklmnopqrstuvwxyz12"\n'
        'pem = """-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----"""\n'
    )
    redacted, count = redact_secrets(snippet)
    assert count >= 3
    assert "sk-ant-api03-abcdefghijklmnopqrstuv" not in redacted
    assert "ghp_1234567890abcdefghijklmnopqrstuvwxyz12" not in redacted
    assert "MIIEowIBAAK" not in redacted
    assert "REDACTED" in redacted
