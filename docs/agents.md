# Using threatlockerpy from AI agents and automation

ThreatLocker is a security control. Anything an agent does through this library can let
software run on real endpoints, so keep agents on the read side and put a person in front of
every decision.

## Tiers

| Tier | Methods | Agent may call |
|---|---|---|
| read | `list_*`, `get_*`, `find_*`, `count_pending_approval_requests`, `turnaround_seconds` | Yes |
| read (secret) | `get_organization_auth_key` | No: it returns an agent install key. Never put it in a transcript |
| write | `take_ownership_of_approval_request` | Only with explicit approval |
| **high** | `approve_approval_request`, `reject_approval_request` | Never unattended. Prepare, then hand to a person |

Approving a request creates or widens an allow policy. Rejecting one tells the user no. Both are
visible to customers and hard to undo cleanly.

## The prepare-only pattern

1. `list_approval_requests()` to find the request.
2. `get_approval_request(id)` for detail, `list_action_log(...)` for what the file did, and
   `find_matching_applications(sha256=...)` to see whether a known application already covers it.
3. `get_permit_application(id)` to get the portal's pre-filled permit form.
4. Summarise: what the file is, who asked and why, the narrowest sensible scope (computer, then
   group, then organization), and any expiry. Return the proposed form.
5. A person reviews it and either approves in the portal or confirms the exact form for
   `approve_approval_request`.

## Tips

- **Scope first.** Wrap work on a child organization in `with client.as_organization(org_id):`.
  Forgetting this acts on the API user's home organization.
- **Bound every search.** Pass `max_items` to iterators; the action log is large.
- **Dates.** Action log and audit queries need a `start` and `end`; keep windows to a day or
  two unless you need more.
- **Unknown fields.** The spec is a third-party mirror. If a model field is `None`, look in
  `.raw` before concluding the data isn't there.
- **Status codes.** `status_id` values for approval requests are undocumented in the mirror.
  Don't guess: read them from a known request first.
- **Secrets.** The API token is a `SecretString` and never appears in `repr()`. Don't log
  `client.session.headers`.

## Turnaround reporting

```python
from statistics import median

reqs = list(client.list_approval_requests(max_items=1000))
secs = client.turnaround_seconds(reqs)
report = {"decided": len(secs), "pending": sum(not r.is_decided for r in reqs),
          "median_minutes": median(secs) / 60 if secs else None}
```
