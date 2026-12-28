from types import SimpleNamespace

from app.agents.base import AgentContext
from app.agents.email_analysis.rules import ReplyToMismatchRule, SpoofedAuthRule
from app.agents.threat_intelligence.providers.otx import OTXProvider
from app.agents.threat_intelligence.rules import MaliciousDomainRule
from app.models.enums import EventCategory, EventSeverity


def _dummy_context(db_session):
    ev = SimpleNamespace(id="00000000-0000-0000-0000-000000000001", category=EventCategory.EMAIL, severity=EventSeverity.MEDIUM)
    return AgentContext(db=db_session, event=ev, source=None, workspace_id="00000000-0000-0000-0000-000000000002")


def test_otx_alone_does_not_flag_trusted_domain_like_naukri(db_session):
    otx = OTXProvider(api_key="dummy")
    res = otx._parse_response(
        {"pulse_info": {"count": 12, "pulses": [{"name": "Generic pulse"}]}},
        "naukri.com",
        "domain",
    )
    assert res is not None
    assert res.confidence <= 0.70

    rule = MaliciousDomainRule()
    finding = rule.evaluate(_dummy_context(db_session), "naukri.com", [res])
    assert finding is None


def test_email_rules_do_not_false_positive_on_normal_mail(db_session):
    ctx = _dummy_context(db_session)

    # spf=none / dmarc=none should not trigger spoofed_auth
    spoof_rule = SpoofedAuthRule()
    assert spoof_rule.evaluate(
        ctx,
        {"headers": {"From": "jobs@naukri.com", "Authentication-Results": "mx.google.com; dkim=pass; spf=none; dmarc=none"}},
    ) is None

    # Same-company subdomain Reply-To should not trigger reply_to_mismatch
    reply_rule = ReplyToMismatchRule()
    assert reply_rule.evaluate(
        ctx,
        {"headers": {"From": "alerts@mailer.naukri.com", "Reply-To": "support@naukri.com"}},
    ) is None
