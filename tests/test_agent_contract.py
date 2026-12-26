"""Contract with the sentinel-agent code: the read-only guarantee must really take effect.

The reporter disables the agent's response executors by REPLACING the module
attributes `checks.response.apply_plan` / `apply_ai_plan`. That works only as
long as every caller reaches them through the `response` module attribute at
call time. A caller that imported the function by value
(`from checks.response import apply_plan`) keeps the original executor and
would still change the host. This test fails in that case.

The agent code is taken from SENTINEL_AGENT_DIR, else the sibling checkout
(../sentinel-agent).
"""
import ast
import os
import shutil
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

EXECUTORS = ("apply_plan", "apply_ai_plan")
# Modules that define the executors; they are allowed to mention them by name.
DEFINING_MODULES = ("response.py", "response_ai.py")


def _agent_dir():
    for d in (os.environ.get("SENTINEL_AGENT_DIR"),
              os.path.join(os.path.dirname(ROOT), "sentinel-agent")):
        if d and os.path.isfile(os.path.join(d, "sentinel_agent.py")):
            return d
    return None


AGENT_DIR = _agent_dir()
pytestmark = pytest.mark.skipif(
    AGENT_DIR is None,
    reason="sentinel-agent code not found (set SENTINEL_AGENT_DIR or check out ../sentinel-agent)")


def _python_files(agent_dir):
    out = [os.path.join(agent_dir, "sentinel_agent.py")]
    checks = os.path.join(agent_dir, "checks")
    for name in sorted(os.listdir(checks)):
        if name.endswith(".py"):
            out.append(os.path.join(checks, name))
    return out


def scan_callers(agent_dir):
    """Returns (calls_through_module, violations) for the executors in the agent code."""
    through_module, violations = [], []
    for path in _python_files(agent_dir):
        base = os.path.basename(path)
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
        aliases = set()          # names bound to the `response` module
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                imported = [a.name for a in node.names]
                module = node.module or ""
                if module in ("checks", "") and "response" in imported:
                    aliases.update(a.asname or a.name for a in node.names if a.name == "response")
                if module == "checks.response" or (module == "response" and node.level):
                    for a in node.names:
                        if a.name in EXECUTORS and base not in DEFINING_MODULES:
                            violations.append("%s:%d imports %s by value" % (base, node.lineno, a.name))
            elif isinstance(node, ast.Import):
                for a in node.names:
                    if a.name == "checks.response" and a.asname:
                        aliases.add(a.asname)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in EXECUTORS:
                if isinstance(func.value, ast.Name) and func.value.id in aliases:
                    through_module.append("%s:%d" % (base, node.lineno))
                else:
                    violations.append("%s:%d calls %s on something other than the response module"
                                      % (base, node.lineno, func.attr))
            elif isinstance(func, ast.Name) and func.id in EXECUTORS and base not in DEFINING_MODULES:
                violations.append("%s:%d calls %s directly" % (base, node.lineno, func.id))
    return through_module, violations


def test_executors_are_replaced_by_the_read_only_stub(tmp_path):
    from overwatch import reporter as rep
    cfg = tmp_path / "config.yaml"
    cfg.write_text("sentinel_api:\n  url: https://sentinel.example.com\n  token: t\n"
                   "  hostname: srv1\nagent_core:\n  state_file: %s\n" % (tmp_path / "state.json"))
    rep.load_reporter_class(str(cfg), AGENT_DIR)
    from checks import response
    assert response.apply_plan is rep._response_disabled
    assert response.apply_ai_plan is rep._response_disabled
    plan = {"steps": [{"action": "kill", "pid": 1}]}
    for fn in (response.apply_plan, response.apply_ai_plan):
        assert fn(plan, {"mode": "enforce"})["executed"] is False


def test_every_caller_goes_through_the_response_module():
    through_module, violations = scan_callers(AGENT_DIR)
    assert not violations, "replacement of the executors would not reach: %s" % violations
    # Guard against a vacuous pass: the agent does call both executors.
    assert len(through_module) >= 2, "no callers found - did the agent layout change?"


def _copy_agent(tmp_path):
    dst = tmp_path / "agent"
    dst.mkdir()
    shutil.copy(os.path.join(AGENT_DIR, "sentinel_agent.py"), str(dst))
    shutil.copytree(os.path.join(AGENT_DIR, "checks"), str(dst / "checks"),
                    ignore=shutil.ignore_patterns("__pycache__"))
    return dst


@pytest.mark.parametrize("module, old, new", [
    ("security_auth.py", "from checks import response as _resp", "from checks.response import apply_plan"),
    ("ai.py", "from checks import response", "from checks.response import apply_ai_plan"),
])
def test_scan_detects_a_caller_importing_by_value(tmp_path, module, old, new):
    """Mutation check on a COPY of the agent (the real checkout is never touched)."""
    dst = _copy_agent(tmp_path)
    target = dst / "checks" / module
    src = target.read_text(encoding="utf-8")
    assert old in src, "the agent changed; update this mutation"
    func = new.rsplit(" ", 1)[1]
    src = src.replace(old, new)
    src = src.replace("_resp.%s(" % func, "%s(" % func).replace("response.%s(" % func, "%s(" % func)
    target.write_text(src, encoding="utf-8")
    _, violations = scan_callers(str(dst))
    assert violations, "the scan did not notice a by-value import in %s" % module
