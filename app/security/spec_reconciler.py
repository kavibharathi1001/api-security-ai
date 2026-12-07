import json
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from app.config import settings

DEFAULT_SPEC_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "openapi_spec.json")
)


@dataclass
class CompiledRoute:
    template: str
    method: str
    deprecated: bool
    regex: re.Pattern
    param_names: List[str]


@dataclass
class EndpointInventoryEntry:
    endpoint: str
    method: str
    status: str  # DECLARED | SHADOW_API | ZOMBIE_API
    request_count: int = 0
    pii_tags: Set[str] = field(default_factory=set)
    max_risk_score: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "method": self.method,
            "status": self.status,
            "request_count": self.request_count,
            "pii_tags": sorted(self.pii_tags),
            "max_risk_score": self.max_risk_score,
        }


class SpecReconciler:
    """Reconciles live API traffic against an OpenAPI 3.x specification (OWASP API9:2023)."""

    def __init__(self, spec_path: Optional[str] = None):
        self._lock = threading.Lock()
        self.routes: List[CompiledRoute] = []
        self.inventory: Dict[Tuple[str, str], EndpointInventoryEntry] = {}
        self.load_spec(spec_path or settings.OPENAPI_SPEC_PATH or DEFAULT_SPEC_PATH)

    def load_spec(self, spec_path: str) -> None:
        self.routes.clear()
        if not spec_path or not os.path.exists(spec_path):
            return
        with open(spec_path, "r", encoding="utf-8") as fh:
            spec = json.load(fh)
        self.load_spec_dict(spec)

    def load_spec_dict(self, spec: Dict[str, Any]) -> None:
        self.routes.clear()
        paths = spec.get("paths", {}) or {}
        http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
        for template, operations in paths.items():
            if not isinstance(operations, dict):
                continue
            param_names = re.findall(r"\{([A-Za-z0-9_]+)\}", template)
            regex_pattern = "^" + re.sub(r"\{([A-Za-z0-9_]+)\}", r"(?P<\1>[^/]+)", template) + "$"
            compiled = re.compile(regex_pattern)
            for method_name, op_spec in operations.items():
                if method_name.lower() not in http_methods:
                    continue
                deprecated = bool(op_spec.get("deprecated", False)) if isinstance(op_spec, dict) else False
                self.routes.append(
                    CompiledRoute(
                        template=template,
                        method=method_name.upper(),
                        deprecated=deprecated,
                        regex=compiled,
                        param_names=param_names,
                    )
                )

    def match_route(self, method: str, path: str) -> Optional[Tuple[CompiledRoute, Dict[str, str]]]:
        upper_method = method.upper()
        for route in self.routes:
            if route.method != upper_method:
                continue
            m = route.regex.match(path)
            if m:
                return route, m.groupdict()
        return None

    def reconcile(self, method: str, path: str) -> Dict[str, Any]:
        """Classify request route against OpenAPI spec and return structured incident/metadata."""
        match = self.match_route(method, path)
        upper_method = method.upper()

        if match is None:
            classification = "SHADOW_API"
            route_template = path
            path_params: Dict[str, str] = {}
            detected = True
            attack_type = "SHADOW_API"
            confidence = 0.85
            evidence = [f"OWASP API9:2023 Shadow API access to undeclared route '{upper_method} {path}'"]
        else:
            route, path_params = match
            route_template = route.template
            if route.deprecated:
                classification = "ZOMBIE_API"
                detected = True
                attack_type = "ZOMBIE_API"
                confidence = 0.80
                evidence = [f"OWASP API9:2023 Zombie API access to deprecated route '{upper_method} {route.template}'"]
            else:
                classification = "DECLARED"
                detected = False
                attack_type = None
                confidence = 0.0
                evidence = []

        self.record_inventory(
            endpoint=route_template,
            method=upper_method,
            status=classification,
        )

        return {
            "detected": detected,
            "classification": classification,
            "attack_type": attack_type,
            "confidence": confidence,
            "route_template": route_template,
            "path_params": path_params,
            "evidence": evidence,
        }

    def record_inventory(
        self,
        endpoint: str,
        method: str,
        status: str,
        risk_score: int = 0,
        pii_tags: Optional[List[str]] = None,
    ) -> None:
        key = (method.upper(), endpoint)
        with self._lock:
            entry = self.inventory.get(key)
            if entry is None:
                entry = EndpointInventoryEntry(endpoint=endpoint, method=method.upper(), status=status)
                self.inventory[key] = entry
            entry.request_count += 1
            if risk_score > entry.max_risk_score:
                entry.max_risk_score = risk_score
            if pii_tags:
                entry.pii_tags.update(pii_tags)

    def update_inventory_outcome(
        self,
        endpoint: str,
        method: str,
        risk_score: int,
        pii_tags: Optional[List[str]] = None,
    ) -> None:
        key = (method.upper(), endpoint)
        with self._lock:
            entry = self.inventory.get(key)
            if entry is None:
                return
            if risk_score > entry.max_risk_score:
                entry.max_risk_score = risk_score
            if pii_tags:
                entry.pii_tags.update(pii_tags)

    def get_inventory(self) -> List[Dict[str, Any]]:
        with self._lock:
            return sorted(
                [e.to_dict() for e in self.inventory.values()],
                key=lambda item: (-item["request_count"], item["endpoint"]),
            )

    def clear_inventory(self) -> None:
        with self._lock:
            self.inventory.clear()
