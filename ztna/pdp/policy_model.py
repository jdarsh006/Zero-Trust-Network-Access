"""Machine-readable policy schema (validated with pydantic).

A policy bundle contains:
  * thresholds       - posture freshness, session lifetime
  * risk             - weights and step-up/deny thresholds for the risk score
  * resources        - catalogue: id -> type, sensitivity, project, allowed actions
  * rules            - ordered deny guards and permit rules

Combining algorithm (see engine.py): deny-overrides, then permit-if-any-rule-
fully-satisfied, then step-up-if-only-step-up-conditions-failed, else deny.
Anything not matched is denied by default.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Sensitivity = Literal["public", "internal", "confidential", "restricted"]
ConditionType = Literal[
    "mfa_fresh",
    "device_registered",
    "device_managed",
    "device_compliant",
    "device_owned_by_subject",
    "network_in",
    "time_window",
    "risk_below",
    "project_member",
    "subject_active",
]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Condition(_Strict):
    type: ConditionType
    reason: str = Field(pattern=r"^[A-Z][A-Z0-9_]{2,63}$")
    on_fail: Literal["deny", "step_up"] = "deny"
    negate: bool = False
    max_age_s: int | None = Field(default=None, gt=0)
    values: list[str] | None = None
    start: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    end: str | None = Field(default=None, pattern=r"^\d{2}:\d{2}$")
    threshold: Literal["step_up", "deny"] | int | None = None
    satisfied_by_mfa_within_s: int | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def _params(self):
        need = {
            "mfa_fresh": ["max_age_s"],
            "network_in": ["values"],
            "time_window": ["start", "end"],
            "risk_below": ["threshold"],
        }.get(self.type, [])
        missing = [n for n in need if getattr(self, n) is None]
        if missing:
            raise ValueError(f"condition {self.type} requires {missing}")
        return self


class Match(_Strict):
    resource_types: list[str] | None = None
    sensitivities: list[Sensitivity] | None = None
    resources: list[str] | None = None
    actions: list[str] | None = None
    roles: list[str] | None = None


class Rule(_Strict):
    id: str = Field(pattern=r"^ZT-[GP]-\d{3}$")
    purpose: str
    effect: Literal["permit", "deny"]
    match: Match = Match()
    conditions: list[Condition] = []
    reason: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{2,63}$")

    @model_validator(mode="after")
    def _deny_needs_reason(self):
        if self.effect == "deny" and not self.reason:
            raise ValueError(f"deny rule {self.id} requires a reason code")
        if self.effect == "deny" and not self.id.startswith("ZT-G-"):
            raise ValueError("deny guards must use ZT-G-### ids")
        if self.effect == "permit" and not self.id.startswith("ZT-P-"):
            raise ValueError("permit rules must use ZT-P-### ids")
        return self


class ResourceDef(_Strict):
    type: str
    sensitivity: Sensitivity
    service: str
    actions: list[str]
    project: str | None = None
    description: str = ""


class RiskWeights(_Strict):
    network: dict[str, int]
    device_unmanaged: int = Field(ge=0, le=100)
    device_noncompliant: int = Field(ge=0, le=100)
    posture_age_max: int = Field(ge=0, le=100)
    off_hours: int = Field(ge=0, le=100)
    failed_login_each: int = Field(ge=0, le=100)
    failed_login_cap: int = Field(ge=0, le=100)
    session_age_max: int = Field(ge=0, le=100)
    request_rate: int = Field(ge=0, le=100)
    network_changed: int = Field(ge=0, le=100)
    risk_event_cap: int = Field(ge=0, le=100)

    @field_validator("network")
    @classmethod
    def _unknown_present(cls, v):
        if "unknown" not in v:
            raise ValueError("network weights must define 'unknown'")
        return v


class RiskModel(_Strict):
    weights: RiskWeights
    step_up: int = Field(ge=1, le=100)
    deny: int = Field(ge=1, le=100)
    request_rate_limit_per_min: int = Field(gt=0)
    working_hours: dict[str, str]
    event_window_s: int = Field(gt=0)

    @model_validator(mode="after")
    def _order(self):
        if not self.step_up < self.deny:
            raise ValueError("risk.step_up must be lower than risk.deny")
        return self


class Thresholds(_Strict):
    posture_max_age_s: int = Field(gt=0)
    session_max_age_s: int = Field(gt=0)


class PolicyBundle(_Strict):
    policy_id: str
    description: str = ""
    timezone: str = "Asia/Kolkata"
    thresholds: Thresholds
    risk: RiskModel
    resources: dict[str, ResourceDef]
    rules: list[Rule]

    @model_validator(mode="after")
    def _consistency(self):
        ids = [r.id for r in self.rules]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate rule ids: {sorted(dupes)}")
        if not any(r.effect == "permit" for r in self.rules):
            raise ValueError("policy has no permit rules")
        for rid in (rid for r in self.rules for rid in (r.match.resources or [])):
            if rid not in self.resources:
                raise ValueError(f"rule references unknown resource {rid}")
        return self
