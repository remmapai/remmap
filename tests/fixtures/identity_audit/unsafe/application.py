import os

import jwt
from agents import Agent

planner = Agent(name="planner", api_key=os.getenv("COMMON_SERVICE_TOKEN"))
reader = Agent(name="reader", api_key=os.getenv("COMMON_SERVICE_TOKEN"))


def issue(key):
    return jwt.encode({"sub": "planner", "exp": None}, key, algorithm="HS256")
