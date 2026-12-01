import pytest
import mobile.wvcookie as mod

CASES = [
    ("wvc_session_share", (1,)),
    ("wvc_ticket_once", (1,)),
    ("wvc_back_bridge", (1,)),
    ("wvc_expiry_instant", (1,)),
    ("wvc_credential_keep", (1,)),
    ("wvc_popup_policy", (1,)),
    ("load_wvcookie", (1,)),
    ("build_wvcookie", (1,)),
    ("render_wvcookie", (1,)),
    ("validate_wvcookie", (1,)),
    ("metrics_wvcookie", (1,)),
    ("audit_wvcookie", (1,)),
    ("fallback_wvcookie", (1,)),
    ("determinism_wvcookie", (1,)),
    ("replay_wvcookie", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
