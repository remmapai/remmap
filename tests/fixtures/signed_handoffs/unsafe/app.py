def send_agent_handoff(task):
    return {"from_agent": "planner", "to_agent": "worker", "task": task}


def receive_agent_handoff(message):
    return message["task"]


agent_ledger = []


def record_event(event):
    agent_ledger.append(event)


def open_memory():
    import os
    os.chmod("agent_memory.json", 0o666)
