# threatlockerpy

A Python client for the [ThreatLocker](https://www.threatlocker.com/) Portal API, built for MSPs
and IT teams who run ThreatLocker across many organizations.

It covers the parts you need to watch an allow-listing operation:

- **Organizations**: list the organizations you manage and switch the request context to one.
- **Computers**: agents by organization, mode (secure, learning, installation), version and last check-in.
- **Approval requests**: the request queue, request detail, and the timestamps to measure turnaround.
- **Applications**: match files to applications and look up policies, for baselines.
- **Action log and system audit**: what endpoints did, and what admins did.

> **Status: alpha.** The Portal API's full OpenAPI spec is only visible after signing in to the
> portal. This library is built from a **third-party mirror** of that spec (see
> [docs/spec/](docs/spec/README.md)), and still needs checking against the vendor's own
> authenticated export. Response field names in particular are best-effort: every model keeps
> the original payload on `.raw`.

## Install

```bash
pip install git+https://github.com/Ruderali/threatlockerpy.git
```

Python 3.9 or later. It depends on [`mspcore`](https://github.com/Ruderali/mspcore) for the
HTTP plumbing (retries, error mapping, paging).

## Getting credentials

1. Sign in to the ThreatLocker portal as an administrator.
2. Find your **instance name**: it is shown in brackets next to the "ThreatLocker Access" heading
   (for example `G`, `H` or `EU1`). The API host is `https://portalapi.<instance>.threatlocker.com`.
3. Go to **Administration → API Users** (named Users → API Users on some versions) and create a
   new API user. Give it the narrowest role that covers what you need. Read-only is enough for
   everything except the approval decision methods.
4. Pick the organizations the token may act on, and an expiry. The expiry is an *inactivity*
   window: it resets every time the token is used.
5. Generate the token and copy it straight away; the portal shows it only once.
6. Optional: copy the **Organization ID** (Manage → Organizations → settings) of the organization
   you want requests to act on by default.

The token is sent verbatim in the `Authorization` header (no `Bearer` prefix).

## Environment variables

`ThreatLockerClient.from_env()` reads these (the prefix defaults to `THREATLOCKER`; pass
`prefix="..."` to use another):

| Variable | Required | Meaning |
|---|---|---|
| `THREATLOCKER_API_KEY` | yes | API user token |
| `THREATLOCKER_INSTANCE` | one of these two | Instance name, e.g. `g` |
| `THREATLOCKER_BASE_URL` | one of these two | Full API root instead, e.g. `https://portalapi.g.threatlocker.com/portalapi` |
| `THREATLOCKER_ORGANIZATION_ID` | no | Default `ManagedOrganizationId` for every request |
| `THREATLOCKER_TIMEOUT` | no | Request timeout in seconds (default 30) |
| `THREATLOCKER_MAX_RETRIES` | no | Retries on 429 and transient errors (default 3) |

## Quick start

```python
from threatlockerpy import ThreatLockerClient

client = ThreatLockerClient.from_env()
# or: ThreatLockerClient(api_key="...", instance="g")

for org in client.list_organizations():
    print(org.organization_id, org.name)

# Work inside one child organization
with client.as_organization("00000000-0000-0000-0000-000000000000"):
    for computer in client.list_computers(mode="Learning"):
        print(computer.computer_name, computer.last_checkin)
```

### Approval request turnaround

```python
from statistics import median

decided = [r for r in client.list_approval_requests(max_items=500) if r.is_decided]
seconds = client.turnaround_seconds(decided)
print(f"{len(seconds)} decided, median {median(seconds) / 60:.0f} minutes")
```

### Preparing an approval for a human

```python
req = next(client.list_approval_requests(max_items=1))
form = client.get_permit_application(req.approval_request_id)  # read-only, pre-filled
# ...review and adjust `form`, show it to a person...
# client.approve_approval_request(form)  # HIGH RISK: only after a human has confirmed
```

### Action log

```python
from datetime import datetime, timedelta, timezone

end = datetime.now(timezone.utc)
for entry in client.list_action_log(end - timedelta(days=1), end, action_id=2):
    print(entry.date_time, entry.hostname, entry.full_path)
```

## Errors

Every exception subclasses `threatlockerpy.ThreatLockerError` and the matching `mspcore` class:
`AuthenticationError` (401), `ForbiddenError` (403), `NotFoundError` (404), `RateLimitError`
(429), `ServerError` (5xx), `APIError` (other), `ValidationError`, `ConfigurationError`.

## High-risk methods

`approve_approval_request`, `reject_approval_request` and `take_ownership_of_approval_request`
change what endpoints may run or who owns a request. They are flagged in their docstrings. AI
agents and automations should *prepare* decisions and leave the final call to a person (see
[docs/agents.md](docs/agents.md)).

Policy editing, ringfencing, storage control and maintenance mode are deliberately not wrapped.

## Docs

- [docs/api-reference.md](docs/api-reference.md): every public method
- [docs/agents.md](docs/agents.md): guidance for AI agents and automation
- [docs/spec/](docs/spec/README.md): the third-party spec mirror this is built from

## Development

```bash
python -m venv .venv
.venv/Scripts/pip install -e ".[dev]"   # Windows; use .venv/bin/pip elsewhere
pytest
```

## Licence

MIT. Not affiliated with or endorsed by ThreatLocker, Inc.
