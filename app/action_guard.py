"""Containment / write-action guard (read-only by default).

Design principle: the AI can *recommend* an action, but it can never execute one.
No connector in v0.1 implements a write method. This module is the independent
policy point for response capabilities; `read_only` is the default execution
mode and `response_enabled` enables the policy-evaluation path without adding
any write capability or execution path.

If a future version enables write actions, every action must pass all gates
below (defence in depth):

1. Explicit deployment mode: ``VOLK_EXECUTION_MODE=response_enabled`` (default
   is ``read_only``; v0.1 still registers no write capabilities or executor).
2. Requestor: a named person, never an AI.
3. Approval as the team has set it. By default one person decides alone, also
   about their own request. A team can ask for one to three approvals by other
   people, and for certain roles. The AI can never be an approver.
4. Target grounding: the target must exist in the incident's evidence graph.
5. Allow-list: only actions and target types enabled in the workspace policy.
6. Blast-radius and expiry: approval is bound to one action, one target, one
   reason and a short expiry; it cannot be widened or reused.
7. Dry-run + rollback note recorded before execution.
8. Append-only audit record with actor, policy revision, approval IDs, request
   and result.

All write actions are denied in v0.1 regardless of role or approval.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import settings

# Vocabulary only. None of these is executable in v0.1.
CONTAINMENT_ACTIONS: dict[str, dict[str, str]] = {
    "isolate_host": {"label": "Isolate host from network", "target_type": "host", "blast_radius": "high"},
    "lift_isolation": {"label": "Lift host isolation", "target_type": "host", "blast_radius": "medium"},
    "quarantine_file": {"label": "Quarantine file", "target_type": "file", "blast_radius": "medium"},
    "kill_process": {"label": "Terminate process", "target_type": "process", "blast_radius": "medium"},
    "block_hash": {"label": "Block file hash", "target_type": "hash", "blast_radius": "high"},
    "block_domain": {"label": "Block domain", "target_type": "domain", "blast_radius": "high"},
    "block_ip": {"label": "Block IP address", "target_type": "ip", "blast_radius": "high"},
    "disable_user": {"label": "Disable user account", "target_type": "user", "blast_radius": "high"},
    "revoke_sessions": {"label": "Revoke user sessions / tokens", "target_type": "user", "blast_radius": "medium"},
    "reset_password": {"label": "Force password reset", "target_type": "user", "blast_radius": "medium"},
    "add_exclusion": {"label": "Add detection exclusion", "target_type": "policy", "blast_radius": "critical"},
}

ROLES = ("analyst", "manager", "admin")
POLICY_KEY = "approval_policy"
ONE_PERSON: dict[str, Any] = {"mode": "one_person", "approvals": 1, "roles": list(ROLES)}
# No connector or executor implements these in v0.1. Policy evaluation must never
# be reported as write capability while this list is empty.
REGISTERED_WRITE_CAPABILITIES: tuple[str, ...] = ()


def clean_policy(raw: Any) -> dict[str, Any]:
    """Who approves containment. Raises ValueError with a sentence for people."""
    if not isinstance(raw, dict) or raw.get("mode") not in ("one_person", "team"):
        raise ValueError("Choose whether one person decides alone or the team approves.")
    if raw["mode"] == "one_person":
        return copy.deepcopy(ONE_PERSON)
    count, roles = raw.get("approvals"), raw.get("roles")
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= 3:
        raise ValueError("The number of approvals must be 1, 2 or 3.")
    if not isinstance(roles, list) or not roles or not all(isinstance(r, str) and r in ROLES for r in roles):
        raise ValueError(f"Choose at least one role that may approve: {', '.join(ROLES)}.")
    return {"mode": "team", "approvals": count, "roles": [r for r in ROLES if r in roles]}


def stored_policy(store: Any) -> dict[str, Any]:
    """A damaged setting must not open anything: then three admins have to approve."""
    raw = store.get_setting(POLICY_KEY)
    if raw is None:
        return copy.deepcopy(ONE_PERSON)
    try:
        return clean_policy(raw)
    except ValueError:
        return {"mode": "team", "approvals": 3, "roles": ["admin"]}


def _is_person(name: str, role: str) -> bool:
    return bool(str(name or "").strip()) and role in ROLES


@dataclass(frozen=True)
class ActionRequest:
    action: str
    target_type: str
    target_value: str
    case_id: str
    reason: str
    requested_by_role: str
    requested_by: str = "local-user"
    target_in_evidence: bool = False
    dry_run_completed: bool = False
    rollback_note: str = ""
    approval_ids: tuple[str, ...] = ()
    approved_by: tuple[tuple[str, str], ...] = ()  # (approver_id, role)
    policy_version: str = "read_only_v1"
    created_at: datetime | None = None


class ActionGuard:
    """Independent policy decision point. Deny by default."""

    def __init__(self, execution_mode: str | None = None) -> None:
        self.execution_mode = execution_mode or settings.execution_mode

    @property
    def policy_checks_enabled(self) -> bool:
        return self.execution_mode == "response_enabled"

    @property
    def writes_enabled(self) -> bool:
        # Configuration alone never enables writes: an actual registered write
        # capability is required as well. v0.1 registers none.
        return self.policy_checks_enabled and bool(REGISTERED_WRITE_CAPABILITIES)

    def summary(self, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        policy = policy or ONE_PERSON
        return {
            "execution_mode": self.execution_mode,
            "read_only": not self.writes_enabled,
            "writes_enabled": self.writes_enabled,
            "policy_checks_enabled": self.policy_checks_enabled,
            "registered_write_capabilities": len(REGISTERED_WRITE_CAPABILITIES),
            "supported_actions": list(CONTAINMENT_ACTIONS.keys()),
            "policy": {
                "approval": policy,
                "ai_cannot_approve": True,
                "requestor_cannot_approve": policy["mode"] == "team",
                "target_must_be_in_evidence": True,
                "allow_list_required": True,
                "short_lived_approval": True,
                "dry_run_required": True,
                "rollback_note_required": True,
                "step_up_confirmation": True,
            },
            "note": (
                "Volk is running in read-only mode. AI and analysts can write response recommendations; "
                "no connector exposes a containment or write method. Future write actions must pass "
                "the approval policy of the team and cannot be approved by an AI."
                if not self.policy_checks_enabled
                else "Response policy checks are enabled, but no write capabilities are registered in "
                "this build. Volk never executes containment; approved requests still require manual "
                "execution in the source platform and cannot be approved by an AI."
            ),
        }

    def evaluate(self, req: ActionRequest, *, now: datetime | None = None, policy: dict[str, Any] | None = None) -> dict[str, Any]:
        """Return a deny-by-default decision. No execution occurs here."""
        now, policy = now or datetime.now(timezone.utc), clean_policy(policy or ONE_PERSON)
        reasons: list[str] = []

        if not self.policy_checks_enabled:
            return self._deny(
                "read_only_mode",
                "Containment is disabled: Volk is running in read-only mode. "
                "Only a response recommendation can be recorded; a human must execute any action in the source platform.",
            )

        # The checks below are unreachable in v0.1, but document and test the future contract.
        spec = CONTAINMENT_ACTIONS.get(req.action)
        if not spec:
            reasons.append("action is not in the containment allow-list vocabulary")
        elif spec["target_type"] != req.target_type:
            reasons.append("target type does not match the action's required target type")

        if not _is_person(req.requested_by, req.requested_by_role):
            reasons.append("only a named person can request containment")

        if not req.target_in_evidence:
            reasons.append("target is not grounded in this case's evidence graph")

        if not req.reason or len(req.reason.strip()) < 12:
            reasons.append("a specific written reason is required")

        if not req.dry_run_completed:
            reasons.append("dry-run validation has not been completed")

        if not req.rollback_note or len(req.rollback_note.strip()) < 8:
            reasons.append("a rollback note is required")

        own = policy["mode"] == "one_person"  # then the person who asks may also decide
        approvers = {name.strip().casefold() for name, role in req.approved_by
                     if _is_person(name, role) and role in policy["roles"] and (own or name.strip().casefold() != req.requested_by.strip().casefold())}
        need = policy["approvals"]
        if len(approvers) < need or len(set(req.approval_ids)) < need:
            reasons.append("a person has to approve this action" if own else f"{need} approval{'s' if need != 1 else ''} by other people with the role {' or '.join(policy['roles'])} {'are' if need != 1 else 'is'} required")

        if req.created_at is None:
            reasons.append("approval timestamp is required")
        elif now - req.created_at > timedelta(minutes=30):
            reasons.append("approval has expired (30 minute limit)")

        if reasons:
            return self._deny("policy_violation", "; ".join(reasons))

        # Even if all future gates pass, this module never executes anything.
        return {
            "allowed": True,
            "stage": "approved_for_manual_execution",
            "reason": "All policy gates passed. Volk still does not execute the action; a human must run it in the source platform.",
            "action": req.action,
            "policy_version": req.policy_version,
            "executed": False,
        }

    @staticmethod
    def _deny(stage: str, reason: str) -> dict[str, Any]:
        return {"allowed": False, "stage": stage, "reason": reason, "executed": False}


action_guard = ActionGuard()
