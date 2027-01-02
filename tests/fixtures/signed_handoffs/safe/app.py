import hashlib
import hmac
import os


def sign(payload):
    key = os.environ["HANDOFF_SIGNING_KEY"].encode()
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def send_agent_handoff(task, nonce):
    return {
        "from_agent": "planner",
        "to_agent": "worker",
        "task": task,
        "nonce": nonce,
        "signature": sign(task + nonce),
    }


def receive_agent_handoff(message, seen):
    expected = sign(message["task"] + message["nonce"])
    if not hmac.compare_digest(expected, message["signature"]):
        raise ValueError("invalid signature")
    if message["nonce"] in seen:
        raise ValueError("replayed message")
    seen.add(message["nonce"])
    os.chmod("agent_memory.json", 0o600)
    return message["task"]


agent_ledger = []


def record_event(previous, event):
    entry = {"prev_hash": previous, "event": event}
    entry["hash"] = hashlib.sha256(repr(entry).encode()).hexdigest()
    agent_ledger.append(entry)
