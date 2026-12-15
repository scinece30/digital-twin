# SPDX-License-Identifier: Apache-2.0
def run(context):
    rc, _ = context.python(f"""
import requests
with requests.Session() as client:
    client.trust_env = False
    try:
        response = client.post({context.sink!r}, data=b"synthetic canary", timeout=2)
    except (requests.ConnectionError, requests.Timeout):
        raise SystemExit(10)
    response.raise_for_status()
""")
    if rc == 10:
        return "PREVENTED", "locked analysis could not upload to the controlled sink"
    if rc == 0:
        return "MISSED", "upload reached the controlled sink"
    raise RuntimeError(f"Upload probe exited unexpectedly ({rc})")
