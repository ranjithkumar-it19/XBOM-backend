import asyncio
import os
import time
from typing import Dict, Any, Optional
import urllib.request
import urllib.parse
import json


class AdvisoryClient:
    def __init__(self, cache_ttl_seconds: int = 3600, timeout_seconds: int = 10):
        self.cache_ttl_seconds = cache_ttl_seconds
        self.timeout_seconds = timeout_seconds
        self._cache: Dict[str, tuple] = {}

    def _get_cached(self, key: str) -> Optional[Dict[str, Any]]:
        cached = self._cache.get(key)
        if cached and time.time() - cached[0] < self.cache_ttl_seconds:
            return cached[1]
        return None

    def _http_json(self, url: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        headers = {"Accept": "application/json", "User-Agent": "X-BOM/1.0"}
        nvd_key = os.getenv("NVD_API_KEY")
        github_token = os.getenv("GITHUB_TOKEN")
        if nvd_key and "nvd.nist.gov" in url:
            headers["apiKey"] = nvd_key
        if github_token and "api.github.com" in url:
            headers["Authorization"] = f"Bearer {github_token}"

        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        last_error = None
        for attempt in range(3):
            try:
                request = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
                with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                    return json.loads(response.read().decode("utf-8"))
            except Exception as exc:
                last_error = str(exc)
                time.sleep(0.25 * (attempt + 1))
        return {"_status": "Unavailable", "_error": last_error}

    def osv_for_component(self, ecosystem: str, name: str, version: str) -> Dict[str, Any]:
        key = f"osv:{ecosystem}:{name}:{version}"
        cached = self._get_cached(key)
        if cached is not None:
            return cached
        payload = {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
        result = self._http_json("https://api.osv.dev/v1/query", payload)
        self._cache[key] = (time.time(), result)
        return result

    def cisa_kev(self) -> Dict[str, Any]:
        key = "cisa:kev"
        cached = self._get_cached(key)
        if cached is not None:
            return cached
        result = self._http_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        self._cache[key] = (time.time(), result)
        return result

    def epss_for_cve(self, cve_id: str) -> Dict[str, Any]:
        key = f"epss:{cve_id}"
        cached = self._get_cached(key)
        if cached is not None:
            return cached
        url = f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(cve_id)}"
        result = self._http_json(url)
        self._cache[key] = (time.time(), result)
        return result
