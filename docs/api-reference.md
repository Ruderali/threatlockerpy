# API reference

All methods live on `ThreatLockerClient`. Paths are relative to
`https://portalapi.<instance>.threatlocker.com/portalapi`. Methods that return `Iterator[...]`
page lazily through a `POST ...GetByParameters` search (`pageNumber` and `pageSize` in the JSON
body) and accept `page_size` and `max_items`.

Risk: **read** is safe; **write** changes state; **high** changes what endpoints may run.

## Client

| Member | Notes |
|---|---|
| `ThreatLockerClient(api_key, instance=None, *, base_url=None, organization_id=None, timeout=30, max_retries=3, ...)` | One of `instance` / `base_url` is required |
| `ThreatLockerClient.from_env(prefix="THREATLOCKER")` | See the README's env var table |
| `client.organization_id` | Get or set the default `ManagedOrganizationId` header |
| `client.as_organization(org_id)` | Context manager: sends `ManagedOrganizationId` and `OverrideManagedOrganizationId` inside the block |
| `instance_base_url(instance)` | Build the API root for an instance name |

## Organizations (`OrganizationMixin`)

| Method | Endpoint | Risk | Returns |
|---|---|---|---|
| `list_organizations(search_text="")` | `GET Organization/OrganizationGetForMoveComputers` | read | `list[Organization]` |
| `find_organization(name)` | same | read | `Organization` (raises `NotFoundError` unless exactly one match) |
| `get_organization_auth_key()` | `GET Organization/OrganizationGetAuthKeyById` | read (secret) | raw JSON |

The public spec mirror has no dedicated child-organization list, so `list_organizations` uses
the organizations offered for moving computers. Check this against the vendor's export.

## Computers (`ComputerMixin`)

| Method | Endpoint | Risk | Returns |
|---|---|---|---|
| `list_computers(*, search_text, mode, computer_group, threatlocker_version, child_organizations, order_by, ascending, show_deleted)` | `POST Computer/ComputerGetByAllParameters` | read | `Iterator[Computer]` |
| `get_computer(computer_id)` | `GET Computer/ComputerGetForEditById` | read | `Computer` |
| `get_agent_versions(include_child_organizations=False)` | `GET Computer/ComputerGetThreatlockerVersions` | read | raw JSON |
| `list_computer_checkins(computer_id, *, hide_heartbeat=True)` | `POST ComputerCheckin/ComputerCheckinGetByParameters` | read | `Iterator[dict]` |

`mode`: `Secure`, `Installation`, `Learning`, `MonitorOnly`.

## Approval requests (`ApprovalRequestMixin`)

| Method | Endpoint | Risk | Returns |
|---|---|---|---|
| `list_approval_requests(*, status_id, search_text, show_child_organizations=True, request_type_id, order_by, ascending=False)` | `POST ApprovalRequest/ApprovalRequestGetByParameters` | read | `Iterator[ApprovalRequest]` |
| `get_approval_request(approval_request_id)` | `GET ApprovalRequest/ApprovalRequestGetById` | read | `ApprovalRequest` |
| `count_pending_approval_requests(include_child_organizations=True)` | `GET ApprovalRequest/ApprovalRequestGetCount` | read | `int` |
| `get_permit_application(approval_request_id)` | `GET ApprovalRequest/ApprovalRequestGetPermitApplicationById` | read | `dict` (permit form) |
| `turnaround_seconds(requests)` | (local) | read | `list[float]` |
| `take_ownership_of_approval_request(request_payload)` | `POST ApprovalRequest/ApprovalRequestUpdateForTakeOwnership` | write | raw JSON |
| `approve_approval_request(permit_application)` | `POST ApprovalRequest/ApprovalRequestPermitApplication` | **high** | raw JSON |
| `reject_approval_request(request_payloads, *, reason, notify=True, response_subject=None)` | `POST ApprovalRequest/ApprovalRequestUpdateForReject` | **high** | raw JSON |

`status_id` values are not documented in the spec mirror.

## Applications (`ApplicationMixin`)

| Method | Endpoint | Risk | Returns |
|---|---|---|---|
| `find_matching_applications(*, hash, sha256, path, process_path, filename, certs, organization_ids, os_type=0)` | `POST Application/ApplicationGetMatchingList` | read | `list[Application]` |
| `get_application(application_id)` | `GET Application/ApplicationGetById` | read | `Application` |
| `get_application_research(application_id)` | `GET Application/ApplicationGetResearchDetailsById` | read | raw JSON |
| `get_policy(policy_id)` | `GET Policy/PolicyGetById` | read | `dict` |

`os_type`: 0 all, 1 Windows, 2 macOS, 3 Linux.

## Action log and audit (`ActionLogMixin`)

| Method | Endpoint | Risk | Returns |
|---|---|---|---|
| `list_action_log(start, end, *, action_id, action_types, hostname, username, full_path, show_child_organizations)` | `POST ActionLog/ActionLogGetByParametersV2` | read | `Iterator[ActionLogEntry]` |
| `get_action_log_entry(action_log_id)` | `GET ActionLog/ActionLogGetByIdV2` | read | `ActionLogEntry` |
| `get_file_history(**params)` | `GET ActionLog/ActionLogGetAllForFileHistoryV2` | read | raw JSON |
| `list_system_audit(start, end, *, username, action, details, view_child_organizations)` | `POST SystemAudit/SystemAuditGetByParameters` | read | `Iterator[SystemAuditEntry]` |

`action_id`: 1 Permit, 2 Deny, 3 Deny with option to request, 4 Install mode, 5 Missing core
files, 6 Ringfenced, 7 Any deny.

## Models

All are dataclasses with tolerant parsing (`Model.parse(payload)`), unknown keys ignored and the
full payload kept on `.raw`.

| Model | Key fields |
|---|---|
| `Organization` | `organization_id`, `name` |
| `Computer` | `computer_id`, `computer_name`, `organization_id`, `mode`, `threatlocker_version`, `last_checkin` |
| `ApprovalRequest` | `approval_request_id`, `status_id`, `hostname`, `username`, `path`, `hash`, `timer`; properties `requested_at`, `decided_at`, `is_decided`, `turnaround` |
| `ApprovalRequestTimer` | `request_date`, `assigned_date`, `escalated_date`, `actioned_date`, `total_time_in_seconds` |
| `Application` | `application_id`, `name`, `organization_id`, `os_type`; property `display_name` |
| `ActionLogEntry` | `action_log_id`, `date_time`, `hostname`, `full_path`, `hash`, `sha256`, `action_id`, `action_type`, `policy_name` |
| `SystemAuditEntry` | `date_time`, `username`, `action`, `details`, `ip_address` |

## Not wrapped

Policy create and edit, ringfencing, storage control, maintenance mode, enable or disable
protection, computer moves and restarts. Reach them with the low-level
`client.get(path, params=...)` and `client.post(path, json=...)` if you must.
