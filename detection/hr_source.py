"""Public reproduction adapter: read synthetic HR data locally.

The private deployment's HTTP/cache adapter is intentionally excluded.
This file keeps its function interface without contacting an HR server.
"""
import json

def load_offboarded_users():
    with open("config/offboarded_users.json", encoding="utf-8") as stream:
        return json.load(stream)
