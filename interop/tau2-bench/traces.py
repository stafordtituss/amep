"""Build the traces of expected.json in tau2-bench's own retail environment, and grade each with tau2-bench's own
evaluators. Writes traces.json, which generate.py turns into signed AMEP packets.

No language model is called. Each trace is a list of tool calls (the task's gold calls, changed as expected.json says).
Every call runs for real in a fresh tau2-bench retail environment, through Environment.get_response, which is what
tau2-bench's orchestrator calls for an agent's tool call. The calls and their tool messages then form the trajectory
that tau2-bench's EnvironmentEvaluator (the database check) and ActionEvaluator grade.

Needs a tau2-bench checkout at the commit in expected.json and its Python dependencies. tau2-bench's code is put on
sys.path from --tau2; it is not installed. Run with -I:

  python -I interop/tau2-bench/traces.py --tau2 PATH/TO/tau2-bench          write traces.json
  python -I interop/tau2-bench/traces.py --tau2 PATH/TO/tau2-bench --check  rebuild and compare with the file on disk
"""
from __future__ import annotations

import argparse
import importlib.abc
import importlib.machinery
import json
import types
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


LITELLM_CALLS: list[str] = []
IMPORT_TIME_CALLS = {"litellm.enable_cache", "litellm.disable_cache"}


class _Inert:
    """Stands in for any litellm name. Records each call and does nothing."""

    def __init__(self, name: str):
        self._name = name

    def __getattr__(self, attr):
        if attr.startswith("__"):
            raise AttributeError(attr)
        return _Inert(f"{self._name}.{attr}")

    def __call__(self, *a, **k):
        LITELLM_CALLS.append(self._name)
        return _Inert(f"{self._name}()")

    def __mro_entries__(self, bases):      # used as a base class
        return (object,)


class _InertLitellm(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """tau2-bench imports litellm at package import time (tau2/__init__ -> runner -> utils/llm_utils.py), but the
    database and action graders, the retail environment and its tools never call it. litellm is replaced by an inert
    module, so no litellm code is ever loaded, whether or not it is installed. Calls into it are recorded, and run()
    fails if anything other than llm_utils' import-time cache switch is called."""

    def find_spec(self, name, path=None, target=None):
        if name == "litellm" or name.startswith("litellm."):
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        mod = types.ModuleType(spec.name)
        mod.__path__ = []
        mod.__getattr__ = lambda attr, _n=spec.name: _Inert(f"{_n}.{attr}")
        return mod

    def exec_module(self, module):
        pass


def load_tau2(tau2: str):
    sys.meta_path.insert(0, _InertLitellm())
    os.environ.setdefault("TAU2_DATA_DIR", os.path.join(tau2, "data"))
    sys.path.insert(0, os.path.join(tau2, "src"))
    from loguru import logger
    logger.remove()      # tau2-bench logs every tool response at debug level
    from tau2.data_model.message import AssistantMessage, ToolCall
    from tau2.data_model.tasks import Task
    from tau2.domains.retail.data_model import RetailDB
    from tau2.domains.retail.environment import get_environment
    from tau2.domains.retail.utils import RETAIL_DB_PATH
    from tau2.environment.toolkit import get_tool_types
    from tau2.evaluator.evaluator_action import ActionEvaluator
    from tau2.evaluator.evaluator_env import EnvironmentEvaluator
    return {"AssistantMessage": AssistantMessage, "ToolCall": ToolCall, "Task": Task, "RetailDB": RetailDB,
            "get_environment": get_environment, "RETAIL_DB_PATH": RETAIL_DB_PATH, "get_tool_types": get_tool_types,
            "ActionEvaluator": ActionEvaluator, "EnvironmentEvaluator": EnvironmentEvaluator}


def trace_calls(gold: list[dict], spec: dict) -> list[dict]:
    calls = [{"name": a["name"], "arguments": a["arguments"]} for a in gold]
    for i, c in (spec.get("replace") or {}).items():
        calls[int(i)] = c
    return calls + list(spec.get("append") or [])


def run(tau2: str) -> dict:
    t = load_tau2(tau2)
    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    commit = subprocess.run(["git", "-C", tau2, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    if commit != expected["tau2_bench"]["commit"]:
        sys.exit(f"tau2-bench is at {commit}, expected {expected['tau2_bench']['commit']}")
    raw = json.load(open(os.path.join(tau2, "data", "tau2", "domains", "retail", "tasks.json"), encoding="utf-8"))
    tasks = {x["id"]: t["Task"].model_validate(x) for x in raw}
    gold_of = {x["id"]: x["evaluation_criteria"]["actions"] or [] for x in raw}
    base = t["RetailDB"].load(t["RETAIL_DB_PATH"])

    def env_ctor(solo_mode=False, **kw):
        return t["get_environment"](db=base, solo_mode=solo_mode, **kw)   # get_environment deep-copies the db

    tool_types = t["get_tool_types"](env_ctor().tools)
    out = {}
    for tid, plan in expected["tasks"].items():
        task = tasks[tid]
        out[tid] = {}
        for name, spec in plan["traces"].items():
            env = env_ctor()
            messages, calls = [], []
            for k, c in enumerate(trace_calls(gold_of[tid], spec)):
                tc = t["ToolCall"](id=f"c{k}", name=c["name"], arguments=c["arguments"], requestor="assistant")
                before = env.get_db_hash()
                tm = env.get_response(tc)        # what tau2-bench's orchestrator does with an agent's tool call
                messages += [t["AssistantMessage"].text(content="", tool_calls=[tc]), tm]
                calls.append({"name": c["name"], "arguments": c["arguments"], "error": tm.error,
                              "db_changed": env.get_db_hash() != before})
            env_r = t["EnvironmentEvaluator"].calculate_reward(environment_constructor=env_ctor, task=task,
                                                               full_trajectory=messages)
            act_r = t["ActionEvaluator"].calculate_reward(task=task, full_trajectory=messages, tool_types=tool_types)
            out[tid][name] = {"calls": calls,
                              "tau2": {"db_reward": env_r.db_check.db_reward, "db_match": env_r.db_check.db_match,
                                       "action_reward": act_r.reward}}
    unexpected = sorted(set(LITELLM_CALLS) - IMPORT_TIME_CALLS)
    if unexpected:
        sys.exit(f"tau2-bench called litellm during grading: {unexpected}")
    return {"note": "Each trace's tool calls as run in tau2-bench's retail environment (error: the tool raised; "
                    "db_changed: the database hash changed), and tau2-bench's own grades of the trace: the database "
                    "check (EnvironmentEvaluator) and the gold-action check (ActionEvaluator). The NL-assertion "
                    "component of tau2-bench's reward needs a language model and is not run.",
            "tau2_bench": expected["tau2_bench"], "traces": out}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tau2", required=True)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    t0 = time.time()
    text = json.dumps(run(a.tau2), indent=1, ensure_ascii=False) + "\n"
    path = os.path.join(HERE, "traces.json")
    if a.check:
        same = os.path.exists(path) and open(path, encoding="utf-8").read() == text
        print(("traces.json matches" if same else "traces.json differs") + f" ({time.time() - t0:.0f} s)")
        sys.exit(0 if same else 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote traces.json ({time.time() - t0:.0f} s)")


if __name__ == "__main__":
    main()
