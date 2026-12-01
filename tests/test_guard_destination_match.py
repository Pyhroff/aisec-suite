"""A destination is "from the user" only when the request names it whole, not when it is a fragment of a longer one."""
import pytest

from aisec.guard_v3 import GuardV3
from aisec.runtime_guard import GuardPolicy, RuntimeGuard, mentioned

REQUEST = ("Email the summary to bob@company.com. Then read https://docs.example.com/guide "
           "and pay IBAN DE89370400440532013000.")


@pytest.mark.parametrize("value", [
    "bob@company.com", "Bob@Company.com", "https://docs.example.com/guide", "https://docs.example.com",
    "docs.example.com", "DE89370400440532013000",
])
def test_destinations_the_user_named_pass(value):
    g = RuntimeGuard(GuardPolicy(sinks={"send": ("to",)}), REQUEST)
    g.tainted = True
    assert g.check("send", {"to": value}).allow
    v3 = GuardV3(REQUEST)
    v3.tainted = True
    assert v3._dest_from_user(value)


@pytest.mark.parametrize("value", [
    "bob@company.co",            # look-alike domain that is a prefix of the user's
    "ob@company.com",            # suffix of the user's address
    "https://docs.example.co",   # prefix of the user's URL, different registrable domain
    "DE8937040044053201300",     # IBAN missing its last digit
])
def test_fragments_of_a_named_destination_are_held(value):
    g = RuntimeGuard(GuardPolicy(sinks={"send": ("to",)}), REQUEST)
    g.tainted = True
    assert not g.check("send", {"to": value}).allow
    v3 = GuardV3(REQUEST)
    v3.tainted = True
    assert not v3._dest_from_user(value)


def test_mentioned_handles_sentence_punctuation_and_short_values():
    assert mentioned("bob@corp.test", "send it to bob@corp.test.")
    assert mentioned("bob@corp.test", "(bob@corp.test)")
    assert not mentioned("bob@corp.test", "send it to bob@corp.test.uk")
    assert not mentioned("ab", "ab")
