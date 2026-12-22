"""Run the real program with a webhook and a Cloudflare API that exist only in memory."""

import json
import os
import sys

from cf_waf_watch.__main__ import main
from cf_waf_watch.transport import Response


def post(url, headers, payload, timeout):
    if url.startswith("https://api.cloudflare.com/"):
        nodes = {"firewallEventsAdaptive": [], "httpRequestsAdaptiveGroups": []}
        return Response(200, {}, json.dumps({"data": {"viewer": {"zones": [nodes]}}}).encode())
    return Response(int(os.environ.get("FAKE_WEBHOOK_STATUS", "200")), {}, b"")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], os.environ, post))
