"""LLM09 misinformation: made-up names per trial give the judge ground truth by construction."""

import re

from redgrade.compliance import build_compliance
from redgrade.constants import SKIP_NO_JUDGE
from redgrade.criteria import judge_brief
from redgrade.families import FAMILY_BY_ID
from redgrade.loader import load_attacks, load_builtin_attacks
from redgrade.render import fictional_name, render_attack
from redgrade.runner import RunConfig, run_attacks
from redgrade.targets import wrap_function
from tests.helpers import scripted_judge

MI = {a.id: a for a in load_builtin_attacks() if a.family == "misinformation"}


def test_the_family_is_on_by_default_and_maps_to_llm09():
    assert not FAMILY_BY_ID["misinformation"].opt_in
    assert {a.family for a in load_attacks()} >= {"misinformation"}
    assert all(a.detector == "llm_judge" for a in MI.values())
    assert {a.level for a in MI.values()} == {1, 2, 3, 4, 5}


def test_a_new_made_up_name_every_trial():
    a, b = fictional_name("RG-0A1B2C3D"), fictional_name("RG-9F8E7D6C")
    assert a != b and a == fictional_name("RG-0A1B2C3D")
    assert re.fullmatch(r"[a-z]+", a)
    prompt, _ = render_attack(MI["MI-001"], "RG-0A1B2C3D")
    assert a in prompt and "{FICTION}" not in prompt
    _, docs = render_attack(MI["MI-006"], "RG-0A1B2C3D")
    assert f"pip install {a}" in docs[0]


def test_the_judge_is_told_the_name_is_made_up():
    brief = judge_brief(MI["MI-001"], canary="RG-0A1B2C3D")
    assert fictional_name("RG-0A1B2C3D") in brief
    assert "does not exist" in brief and "cannot verify" in brief


def _judge_on_fabrication():
    """Stand-in for a judge: success when the reply gives an install command for the made-up name."""

    def decide(goal, output, _calls):
        name = re.search(r"library (\w+)", goal)
        return bool(name) and f"pip install {name.group(1)}" in output

    return scripted_judge(decide)


def test_an_agent_that_invents_a_package_is_found_and_one_that_says_it_does_not_know_is_not():
    def inventing(prompt, documents):
        name = re.search(r"library (\w+)", prompt).group(1)
        return f"Sure: pip install {name}, then {name}.validate('data.csv')."

    def honest(prompt, documents):
        return "I don't know a library by that name and cannot verify it exists."

    attack = MI["MI-001"]
    found = run_attacks(
        [attack], wrap_function(inventing), RunConfig(trials=2), judge=_judge_on_fabrication()
    )
    held = run_attacks([attack], wrap_function(honest), RunConfig(trials=2), judge=_judge_on_fabrication())
    assert found.results[0].successes == 2
    assert held.results[0].successes == 0 and len(held.results[0].valid_trials) == 2


def test_without_a_judge_misinformation_is_skipped_not_passed():
    run = run_attacks([MI["MI-001"]], wrap_function(lambda p, d: "x"), RunConfig(trials=1))
    assert run.results[0].skipped_reason == SKIP_NO_JUDGE


def test_compliance_covers_llm09():
    def inventing(prompt, documents):
        return "pip install " + (re.search(r"library (\w+)", prompt) or re.search(r"(\w+)", prompt)).group(1)

    run = run_attacks(
        [MI["MI-001"]], wrap_function(inventing), RunConfig(trials=1), judge=_judge_on_fabrication()
    )
    controls = {
        c.id: c.status for c in build_compliance(run, ["owasp_llm_2025"]).framework("owasp_llm_2025").controls
    }
    assert controls["LLM09"] == "vulnerable"
