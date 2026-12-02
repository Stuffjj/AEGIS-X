from datetime import datetime, timedelta, timezone
from uuid import uuid4

from sqlalchemy.orm import Session

from backend.app.models.agent_db import AgentDB
from backend.app.models.authorization import AuthorizationRequest
from backend.app.models.authorization_db import (
    AuthorizationDecisionDB,
    AuthorizationPolicyDB,
)


AUTHORIZATION_DECISION_TTL_MINUTES = 5


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def evaluate_authorization(
    db: Session,
    request: AuthorizationRequest,
) -> AuthorizationDecisionDB:
    """
    Evaluate an agent's requested action against active authorization policies.

    Security rules:
    - Unknown agents are denied.
    - Inactive or revoked agents are denied.
    - DENY policies override all ALLOW policies.
    - Individual-agent policies take priority over agent-type policies
      when selecting a policy with the same effect.
    - No matching policy results in DENY.
    - Every decision is recorded in the database.
    - Every decision has a five-minute validity window.
    - New decisions are initially unconsumed.
    """

    try:
        agent = (
            db.query(AgentDB)
            .filter(AgentDB.agent_id == request.agent_id)
            .first()
        )

        decision = "DENY"
        reason = ""
        selected_policy = None

        # Rule 1: Unknown agent.
        if agent is None:
            reason = "Agent not found. Authorization denied."

        # Rule 2: Revoked or inactive agent.
        elif agent.status != "ACTIVE":
            reason = "Agent is not active. Authorization denied."

        else:
            # Find enabled policies matching the exact action and resource.
            matching_policies = (
                db.query(AuthorizationPolicyDB)
                .filter(
                    AuthorizationPolicyDB.enabled.is_(True),
                    AuthorizationPolicyDB.action == request.action,
                    AuthorizationPolicyDB.resource == request.resource,
                )
                .all()
            )

            # Separate policies by scope.
            individual_policies = [
                policy
                for policy in matching_policies
                if (
                    policy.scope_type == "AGENT"
                    and policy.agent_id == agent.agent_id
                )
            ]

            agent_type_policies = [
                policy
                for policy in matching_policies
                if (
                    policy.scope_type == "AGENT_TYPE"
                    and policy.agent_type == agent.agent_type
                )
            ]

            applicable_policies = (
                individual_policies + agent_type_policies
            )

            # Rule 3: DENY always takes precedence.
            deny_policies = [
                policy
                for policy in applicable_policies
                if policy.effect == "DENY"
            ]

            if deny_policies:
                selected_policy = next(
                    (
                        policy
                        for policy in deny_policies
                        if policy.scope_type == "AGENT"
                    ),
                    deny_policies[0],
                )

                decision = "DENY"
                reason = (
                    f"Action denied by policy: "
                    f"{selected_policy.policy_name}."
                )

            else:
                # Rule 4: Evaluate ALLOW policies.
                allow_policies = [
                    policy
                    for policy in applicable_policies
                    if policy.effect == "ALLOW"
                ]

                if allow_policies:
                    selected_policy = next(
                        (
                            policy
                            for policy in allow_policies
                            if policy.scope_type == "AGENT"
                        ),
                        allow_policies[0],
                    )

                    decision = "ALLOW"
                    reason = (
                        f"Action allowed by policy: "
                        f"{selected_policy.policy_name}."
                    )

                else:
                    # Rule 5: Default deny.
                    decision = "DENY"
                    reason = (
                        "No matching enabled authorization policy. "
                        "Default deny applied."
                    )

        # Stage 4: Give the decision a five-minute validity window.
        decision_time = utc_now()
        expiry_time = decision_time + timedelta(
            minutes=AUTHORIZATION_DECISION_TTL_MINUTES
        )

        # Record every decision, including unknown-agent denials.
        decision_record = AuthorizationDecisionDB(
            decision_id=str(uuid4()),
            agent_id=request.agent_id,
            action=request.action,
            resource=request.resource,
            decision=decision,
            reason=reason,
            policy_id=(
                selected_policy.policy_id
                if selected_policy is not None
                else None
            ),
            timestamp=decision_time,
            expires_at=expiry_time,
            consumed_at=None,
        )

        db.add(decision_record)
        db.commit()
        db.refresh(decision_record)

        return decision_record

    except Exception:
        db.rollback()
        raise
