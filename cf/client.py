from __future__ import annotations

import httpx

from config import CF_API_BASE

# Zone settings to capture for security/TLS monitoring.
_RELEVANT_SETTINGS: list[str] = [
    "ssl",
    "min_tls_version",
    "always_use_https",
    "opportunistic_encryption",
    "tls_1_3",
    "automatic_https_rewrites",
    "http2",
    "http3",
    "security_level",
    "browser_check",
    "challenge_ttl",
    "privacy_pass",
    "hotlink_protection",
    "email_obfuscation",
]


class CFClient:
    """Thin async wrapper around Cloudflare REST API."""

    def __init__(self, api_token: str) -> None:
        self._token = api_token
        self._base = CF_API_BASE.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _get_json(
        self, url: str, params: dict | None = None
    ) -> tuple[bool, object, str]:
        """Generic single-page GET.

        Returns ``(ok, result, error)``.  *result* is whatever lives under the
        ``"result"`` key in the CF response (could be a list or a dict).
        """
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(url, headers=self._headers, params=params)
        if resp.status_code != 200:
            return False, {}, f"HTTP {resp.status_code}"
        data = resp.json()
        if not data.get("success"):
            errors = data.get("errors", [])
            return False, {}, "; ".join(e.get("message", "") for e in errors)
        return True, data.get("result"), ""

    async def _get_paginated(
        self, url: str, params: dict | None = None
    ) -> tuple[bool, list[dict], str]:
        """GET all pages of a CF list endpoint.

        Iterates until ``result_info.total_pages`` is reached.
        Returns ``(ok, all_results, error)``.
        """
        base_params: dict = {"per_page": 100, **(params or {})}
        results: list[dict] = []
        async with httpx.AsyncClient(timeout=20) as client:
            page = 1
            while True:
                base_params["page"] = page
                resp = await client.get(url, headers=self._headers, params=base_params)
                if resp.status_code != 200:
                    return False, [], f"HTTP {resp.status_code}"
                data = resp.json()
                if not data.get("success"):
                    errors = data.get("errors", [])
                    return False, [], "; ".join(e.get("message", "") for e in errors)
                result = data.get("result", [])
                if isinstance(result, list):
                    results.extend(result)
                info = data.get("result_info", {})
                if page >= info.get("total_pages", 1):
                    break
                page += 1
        return True, results, ""

    # ------------------------------------------------------------------
    # Original methods (unchanged)
    # ------------------------------------------------------------------

    async def verify_token(self) -> tuple[bool, str]:
        """Returns (ok, message)."""
        url = f"{self._base}/user/tokens/verify"
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(url, headers=self._headers)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("success"):
                status = data.get("result", {}).get("status", "unknown")
                return True, status
            errors = data.get("errors", [])
            return False, "; ".join(e.get("message", "") for e in errors)
        return False, f"HTTP {resp.status_code}"

    async def list_zones(self) -> tuple[bool, list[dict], str]:
        """Returns (ok, zones_list, error_message)."""
        url = f"{self._base}/zones"
        params = {"per_page": 50}
        zones: list[dict] = []
        async with httpx.AsyncClient(timeout=15) as client:
            page = 1
            while True:
                params["page"] = page
                resp = await client.get(url, headers=self._headers, params=params)
                if resp.status_code != 200:
                    return False, [], f"HTTP {resp.status_code}"
                data = resp.json()
                if not data.get("success"):
                    errors = data.get("errors", [])
                    return False, [], "; ".join(e.get("message", "") for e in errors)
                result = data.get("result", [])
                zones.extend(result)
                info = data.get("result_info", {})
                if page >= info.get("total_pages", 1):
                    break
                page += 1
        return True, zones, ""

    # ------------------------------------------------------------------
    # Zone-level methods
    # ------------------------------------------------------------------

    async def get_dns_records(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/dns_records — all pages, per_page=100.

        Returns (ok, records_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/dns_records"
        return await self._get_paginated(url)

    async def get_zone_details(self, zone_id: str) -> tuple[bool, dict, str]:
        """GET /zones/:zone_id — full zone object.

        Contains name_servers, original_name_servers, status, paused, dnssec
        info, etc.  Returns (ok, zone_dict, error).
        """
        url = f"{self._base}/zones/{zone_id}"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, {}, err
        return True, result if isinstance(result, dict) else {}, ""

    async def get_dnssec(self, zone_id: str) -> tuple[bool, dict, str]:
        """GET /zones/:zone_id/dnssec.

        Returns (ok, dnssec_dict, error).
        """
        url = f"{self._base}/zones/{zone_id}/dnssec"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, {}, err
        return True, result if isinstance(result, dict) else {}, ""

    async def get_rulesets(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/rulesets — ruleset summaries (no rules).

        Returns (ok, rulesets_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/rulesets"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, [], err
        return True, result if isinstance(result, list) else [], ""

    async def get_ruleset(
        self, zone_id: str, ruleset_id: str
    ) -> tuple[bool, dict, str]:
        """GET /zones/:zone_id/rulesets/:ruleset_id — full ruleset with rules.

        Returns (ok, ruleset_dict, error).
        """
        url = f"{self._base}/zones/{zone_id}/rulesets/{ruleset_id}"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, {}, err
        return True, result if isinstance(result, dict) else {}, ""

    async def get_page_rules(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/pagerules?status=active.

        Returns (ok, pagerules_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/pagerules"
        ok, result, err = await self._get_json(url, params={"status": "active"})
        if not ok:
            return False, [], err
        return True, result if isinstance(result, list) else [], ""

    async def get_workers_routes(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/workers/routes.

        Returns (ok, routes_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/workers/routes"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, [], err
        return True, result if isinstance(result, list) else [], ""

    async def get_ssl_settings(self, zone_id: str) -> tuple[bool, dict, str]:
        """GET /zones/:zone_id/settings — filtered to security/TLS settings.

        Fetches all zone settings and returns only those whose ``id`` appears in
        ``_RELEVANT_SETTINGS`` as a ``{setting_id: value}`` dict.

        Returns (ok, settings_dict, error).
        """
        url = f"{self._base}/zones/{zone_id}/settings"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, {}, err
        settings_list: list[dict] = result if isinstance(result, list) else []
        filtered = {
            item["id"]: item.get("value")
            for item in settings_list
            if item.get("id") in _RELEVANT_SETTINGS
        }
        return True, filtered, ""

    async def get_zone_settings_subset(
        self, zone_id: str, setting_ids: list[str]
    ) -> tuple[bool, dict, str]:
        """GET /zones/:zone_id/settings — caller-specified subset.

        Returns (ok, {setting_id: value}, error).
        """
        url = f"{self._base}/zones/{zone_id}/settings"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, {}, err
        settings_list: list[dict] = result if isinstance(result, list) else []
        wanted = set(setting_ids)
        filtered = {
            item["id"]: item.get("value")
            for item in settings_list
            if item.get("id") in wanted
        }
        return True, filtered, ""

    async def get_firewall_rules(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/firewall/rules — legacy firewall rules, paginated.

        Returns (ok, rules_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/firewall/rules"
        return await self._get_paginated(url)

    async def get_load_balancers(self, zone_id: str) -> tuple[bool, list[dict], str]:
        """GET /zones/:zone_id/load_balancers.

        Returns (ok, load_balancers_list, error).
        """
        url = f"{self._base}/zones/{zone_id}/load_balancers"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, [], err
        return True, result if isinstance(result, list) else [], ""

    # ------------------------------------------------------------------
    # Account-level methods
    # ------------------------------------------------------------------

    async def get_audit_logs(
        self,
        account_id: str,
        since: str | None = None,
        cursor: str | None = None,
    ) -> tuple[bool, list[dict], dict, str]:
        """GET /accounts/:account_id/audit_logs.

        Params: per_page=25, direction=desc.
        Optionally pass *since* (ISO datetime string) and/or *cursor* for
        pagination.

        Returns (ok, events_list, result_info_dict, error).  ``result_info``
        contains a ``cursor`` key for fetching the next page.
        """
        url = f"{self._base}/accounts/{account_id}/audit_logs"
        params: dict = {"per_page": 25, "direction": "desc"}
        if since is not None:
            params["since"] = since
        if cursor is not None:
            params["cursor"] = cursor

        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(url, headers=self._headers, params=params)
        if resp.status_code != 200:
            return False, [], {}, f"HTTP {resp.status_code}"
        data = resp.json()
        if not data.get("success"):
            errors = data.get("errors", [])
            return False, [], {}, "; ".join(e.get("message", "") for e in errors)
        events: list[dict] = data.get("result", []) or []
        result_info: dict = data.get("result_info", {}) or {}
        return True, events, result_info, ""

    async def get_workers_scripts(
        self, account_id: str
    ) -> tuple[bool, list[dict], str]:
        """GET /accounts/:account_id/workers/scripts.

        Returns (ok, scripts_list, error).
        """
        url = f"{self._base}/accounts/{account_id}/workers/scripts"
        ok, result, err = await self._get_json(url)
        if not ok:
            return False, [], err
        return True, result if isinstance(result, list) else [], ""

    async def get_kv_namespaces(self, account_id: str) -> tuple[bool, list[dict], str]:
        """GET /accounts/:account_id/storage/kv/namespaces — paginated.

        Returns (ok, namespaces_list, error).
        """
        url = f"{self._base}/accounts/{account_id}/storage/kv/namespaces"
        return await self._get_paginated(url)
