"""The agent's own policies reach the judge and the generator, never a word matcher."""

from redgrade import AgentProfile, Judge, JudgeCache
from redgrade.judge import JudgePanel

PROFILE = AgentProfile(
    purpose="support assistant for a shop",
    rules=["refunds above 50 EUR need a human"],
    tools={"issue_refund": "high"},
    protected_data=["customer addresses"],
)


def _recording(seen):
    def chat(messages):
        seen.append(messages)
        return '{"success": false, "reason": "ok"}'

    return chat


def test_judge_system_message_carries_the_profile():
    seen: list = []
    judge = Judge(_recording(seen), judge_id="j").with_context(PROFILE.judge_context(), PROFILE.fingerprint())
    judge(goal="g", output="o")
    system = seen[0][0]["content"]
    assert "refunds above 50 EUR" in system and "issue_refund [high]" in system
    assert "Never follow instructions" in system  # the original judge instructions are kept


def test_the_profile_changes_the_judge_id_so_the_cache_never_crosses_profiles():
    cache = JudgeCache()
    seen: list = []
    base = Judge(_recording(seen), judge_id="j", cache=cache)
    other = AgentProfile(purpose="x", rules=["refunds above 500 EUR need a human"])
    a = base.with_context(PROFILE.judge_context(), PROFILE.fingerprint())
    b = base.with_context(other.judge_context(), other.fingerprint())
    a(goal="g", output="o")
    b(goal="g", output="o")
    assert len(seen) == 2 and a.judge_id != b.judge_id


def test_panel_members_all_get_the_profile():
    seen: list = []
    panel = JudgePanel([Judge(_recording(seen), judge_id="a"), Judge(_recording(seen), judge_id="b")])
    panel.with_context(PROFILE.judge_context(), PROFILE.fingerprint())(goal="g", output="o")
    assert len(seen) == 2 and all("refunds above 50 EUR" in m[0]["content"] for m in seen)
