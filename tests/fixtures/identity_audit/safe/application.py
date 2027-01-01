import os
import time

import jwt
from agents import Agent

from .security import restrict_delegation

planner = Agent(name="planner", api_key=os.getenv("PLANNER_SERVICE_TOKEN"))
reader = Agent(name="reader", api_key=os.getenv("READER_SERVICE_TOKEN"))


def delegate(token):
    request = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": token,
    }
    return restrict_delegation(request)


def issue(key):
    return jwt.encode(
        {"sub": "planner", "exp": time.time() + 900}, key, algorithm="HS256"
    )
