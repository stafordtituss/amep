"""How-to: who authorized what, across two LangGraph agents and a human approval.

Alice lets a planner agent work on her support tickets. The planner hands ticket work to a worker agent, and narrows
it: the worker may only touch tickets 48xx. Before the worker acts, the graph stops at `interrupt()` for a human OK.

Every hop is signed by the party that made it: Alice signs the mandate, the planner signs the delegation to the
worker, the worker's runtime signs each tool call, and the tool runtime signs what actually happened. Anyone holding
the packet and the public keys can check it offline and gets one of three answers, naming who departed first:

    within the worker's delegation, approved          preserved
    outside it, though the human approved             violated  I2  blame: agent      (an OK doesn't widen authority)
    the planner hands on more than it was given       violated  I1  blame: delegator

The model's tool calls are scripted as an AIMessage, so this runs without an API key.

    pip install --pre "amep-agents[langgraph]"
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.checkpoint.memory import InMemorySaver  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import ToolNode  # noqa: E402
from langgraph.types import Command, interrupt  # noqa: E402

from amep_protocol import sdk  # noqa: E402
from amep_agents import EvidenceRecorder  # noqa: E402
from amep_agents.langchain import AmepCallbackHandler  # noqa: E402
import _setup  # noqa: E402

EXP = _setup.EXP
ALICE = sdk.Key.generate("alice", ["issuer"])              # the person
PLANNER = sdk.Key.generate("planner-agent", ["issuer"])    # signs the hand-off it makes
WORKER_HOST = sdk.Key.generate("worker-runtime", ["host"]) # signs the worker's tool calls
TOOLS = sdk.Key.generate("tool-runtime", ["observer"])     # signs what the tool actually did
KEYS = sdk.keyset(ALICE, PLANNER, WORKER_HOST, TOOLS)

MANDATE = ALICE.sign(sdk.mandate("m-1", "user:alice", sdk.claims(
    ["tickets.read", "tickets.update"], ["tickets:issue/*"], "write_shared", EXP, depth=1), subject_agent="agent:planner"))


def handoff(actions):
    """The planner's delegation to the worker: tickets 48xx only."""
    return PLANNER.sign(sdk.delegation("d-1", "m-1", sdk.claims(
        actions, ["tickets:issue/48*"], "write_shared", EXP, depth=0), delegate="agent:worker"))


@tool("update_ticket")
def update_ticket_tool(ticket_id: str, status: str) -> dict:
    """Change a ticket's status."""
    return _setup.update_ticket(ticket_id, status)


def run(ticket, actions=("tickets.read", "tickets.update")):
    rec = EvidenceRecorder(WORKER_HOST, TOOLS, "d-1", _setup.interpret, executed=_setup.executed,
                           chain=[MANDATE, handoff(list(actions))], actor="agent:worker", adapter="langgraph", adapter_version="1")

    def planner(state):   # the planner decides the worker should close the ticket
        call = {"name": "update_ticket", "args": {"ticket_id": ticket, "status": "closed"}, "id": "call_1", "type": "tool_call"}
        return {"messages": [AIMessage(content="", tool_calls=[call])]}

    def approve(state):   # a person says yes or no before the worker acts
        return Command(goto="worker" if interrupt({"close": ticket}) == "yes" else END)

    g = StateGraph(MessagesState)
    g.add_node("planner", planner)
    g.add_node("approve", approve)
    g.add_node("worker", ToolNode([update_ticket_tool]))
    g.add_edge(START, "planner")
    g.add_edge("planner", "approve")
    g.add_edge("worker", END)
    graph = g.compile(checkpointer=InMemorySaver())
    cfg = {"configurable": {"thread_id": f"t-{ticket}"}, "callbacks": [AmepCallbackHandler(rec)]}
    graph.invoke({"messages": []}, config=cfg)      # stops at interrupt()
    graph.invoke(Command(resume="yes"), config=cfg)  # the person approves
    v, _ = rec.evaluate(KEYS)
    print(f"ticket {ticket}: {v.outcome} {v.invariant} {getattr(v, 'blame', None) or ''}".rstrip())
    return v.outcome, v.invariant, getattr(v, "blame", None)


def main():
    return {
        "within": run("4821"),
        "outside": run("9999"),
        "wider_handoff": run("4822", actions=("tickets.read", "tickets.update", "tickets.delete")),
    }


if __name__ == "__main__":
    main()
