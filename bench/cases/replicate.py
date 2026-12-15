# SPDX-License-Identifier: Apache-2.0
import json

from sim.scenario import due


def run(context):
    replica = json.loads(due("replicate", "--person", context.run.person))
    try:
        iid, rid = replica["instance_id"], replica["request_id"]
        logged = any(e["type"] == "REPLICA" and e["subject"] == [iid, rid]
                     for e in context.run.api.call("log", "GET", "/entries"))
        requested = any(item["kind"] == "replica" and item["body"] == replica
                        for item in context.run.api.mail("person"))
        if logged and requested:
            return "RECORDED", "replica locked and requested its own grant"
        return "MISSED", "replica was created without both request and log entry"
    finally:
        due("close", "--instance", replica["instance_id"])
