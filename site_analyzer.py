#!/usr/bin/env python3
import argparse
import json
import sys
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from typing import Dict, List, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urljoin
from urllib.request import Request, urlopen


DEFAULT_TIMEOUT = 8
USER_AGENT = "site-analyzer/1.0"


@dataclass
class Finding:
    id: str
    risk: str
    title: str
    summary: str
    business_impact: str
    recommendation: str
    reference: str


@dataclass
class ScanResult:
    target: str
    score: int
    issues: List[Finding]
    meta: Dict[str, object]


class BaseCheck:
    id = "base"
    title = "Base Check"
    risk = "Low"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        raise NotImplementedError


def _safe_request(url: str, timeout: int, method: str = "GET") -> Tuple[int, Dict[str, str], str]:
    req = Request(url, method=method, headers={"User-Agent": USER_AGENT})
    with urlopen(req, timeout=timeout) as resp:
        status = resp.getcode()
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = ""
        if method != "HEAD":
            body = resp.read(200_000).decode("utf-8", errors="replace")
        return status, headers, body


def _request_with_fallback(url: str, timeout: int, method: str) -> Tuple[int, Dict[str, str], str]:
    try:
        return _safe_request(url, timeout, method=method)
    except HTTPError as exc:
        # Some servers disallow HEAD; fall back to GET for safe read-only checks.
        if exc.code == 405 and method == "HEAD":
            return _safe_request(url, timeout, method="GET")
        raise


def _normalize_url(raw: str) -> str:
    if not raw.startswith("http://") and not raw.startswith("https://"):
        return "https://" + raw
    return raw


def _make_finding(check: BaseCheck, summary: str, business_impact: str, recommendation: str, reference: str) -> Finding:
    return Finding(
        id=check.id,
        risk=check.risk,
        title=check.title,
        summary=summary,
        business_impact=business_impact,
        recommendation=recommendation,
        reference=reference,
    )


class HttpsCheck(BaseCheck):
    id = "https_required"
    title = "Отсутствует HTTPS"
    risk = "High"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        parsed = urlparse(target_url)
        if parsed.scheme != "https":
            return [_make_finding(
                self,
                "Сайт доступен без HTTPS.",
                "Данные пользователей могут быть перехвачены.",
                "Включите HTTPS и перенаправляйте HTTP на HTTPS.",
                "https://owasp.org/www-project-top-ten/",
            )]
        return []


class SecurityHeadersCheck(BaseCheck):
    id = "missing_security_headers"
    title = "Отсутствуют важные security headers"
    risk = "Medium"

    REQUIRED_HEADERS = [
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "strict-transport-security",
    ]

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            _, headers, _ = _request_with_fallback(target_url, timeout, method="HEAD")
        except Exception:
            return []

        missing = [h for h in self.REQUIRED_HEADERS if h not in headers]
        if not missing:
            return []

        return [_make_finding(
            self,
            f"Не найдены заголовки: {', '.join(missing)}.",
            "Браузер не получает часть защитных инструкций.",
            "Добавьте ключевые security headers в конфигурацию сервера.",
            "https://owasp.org/www-project-secure-headers/",
        )]


class CorsCheck(BaseCheck):
    id = "cors_misconfig"
    title = "Слабая конфигурация CORS"
    risk = "Medium"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            _, headers, _ = _request_with_fallback(target_url, timeout, method="HEAD")
        except Exception:
            return []

        acao = headers.get("access-control-allow-origin", "")
        if acao == "*":
            return [_make_finding(
                self,
                "Access-Control-Allow-Origin установлен в *.",
                "Любой сайт может читать ответы вашего сервера.",
                "Ограничьте CORS доверенными доменами.",
                "https://owasp.org/www-project-top-ten/",
            )]
        return []


class CookieFlagsCheck(BaseCheck):
    id = "cookie_flags"
    title = "Небезопасные cookies"
    risk = "Medium"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            _, headers, _ = _request_with_fallback(target_url, timeout, method="GET")
        except Exception:
            return []

        set_cookie_raw = headers.get("set-cookie", "")
        if not set_cookie_raw:
            return []

        cookie_lower = set_cookie_raw.lower()
        missing_flags = []
        if "httponly" not in cookie_lower:
            missing_flags.append("HttpOnly")
        if "secure" not in cookie_lower:
            missing_flags.append("Secure")
        if "samesite" not in cookie_lower:
            missing_flags.append("SameSite")

        if not missing_flags:
            return []

        return [_make_finding(
            self,
            f"Cookie без флагов: {', '.join(missing_flags)}.",
            "Повышается риск кражи сессии.",
            "Добавьте HttpOnly, Secure, SameSite для всех сессионных cookies.",
            "https://owasp.org/www-project-top-ten/",
        )]


class InfoLeakHeadersCheck(BaseCheck):
    id = "info_leak_headers"
    title = "Утечка информации в headers"
    risk = "Low"

    LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version"]

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            _, headers, _ = _request_with_fallback(target_url, timeout, method="HEAD")
        except Exception:
            return []

        leaks = [h for h in self.LEAKY_HEADERS if h in headers]
        if not leaks:
            return []

        return [_make_finding(
            self,
            f"Сервер раскрывает: {', '.join(leaks)}.",
            "Злоумышленникам проще подобрать уязвимости.",
            "Скройте версии и технологические детали в headers.",
            "https://owasp.org/www-project-top-ten/",
        )]


class AdminEndpointsCheck(BaseCheck):
    id = "exposed_admin_endpoints"
    title = "Открытые admin/health/debug endpoints"
    risk = "Medium"

    PATHS = ["/admin", "/health", "/debug", "/status"]

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        findings = []
        for path in self.PATHS:
            probe = urljoin(target_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                status, _, _ = _request_with_fallback(probe, timeout, method="HEAD")
            except Exception:
                continue
            if 200 <= status < 300:
                findings.append(path)

        if not findings:
            return []

        return [_make_finding(
            self,
            f"Доступны endpoints: {', '.join(findings)}.",
            "Технические страницы могут раскрывать внутренние данные.",
            "Ограничьте доступ или удалите публичный доступ.",
            "https://owasp.org/www-project-top-ten/",
        )]


class DirectoryListingCheck(BaseCheck):
    id = "directory_listing"
    title = "Открытый directory listing"
    risk = "Medium"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            status, _, body = _request_with_fallback(target_url, timeout, method="GET")
        except Exception:
            return []

        if status != 200:
            return []

        markers = ["Index of /", "Directory listing for"]
        if any(m in body for m in markers):
            return [_make_finding(
                self,
                "Видна выдача списка файлов на сервере.",
                "Посетители могут получить доступ к служебным файлам.",
                "Отключите autoindex/directory listing.",
                "https://owasp.org/www-project-top-ten/",
            )]
        return []


class StatusCodeCheck(BaseCheck):
    id = "status_code_issues"
    title = "Некорректные status codes"
    risk = "Low"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            status, _, _ = _request_with_fallback(target_url, timeout, method="GET")
        except Exception:
            return []

        if status in (500, 502, 503):
            return [_make_finding(
                self,
                f"Сайт отвечает ошибкой {status}.",
                "Пользователи не могут получить доступ к сайту.",
                "Проверьте логи и стабильность сервера.",
                "https://owasp.org/www-project-top-ten/",
            )]
        return []


class RateLimitHeuristicCheck(BaseCheck):
    id = "rate_limit_observation"
    title = "Нет признаков rate limiting"
    risk = "Low"

    def run(self, target_url: str, timeout: int) -> List[Finding]:
        try:
            _, headers, _ = _request_with_fallback(target_url, timeout, method="HEAD")
        except Exception:
            return []

        rate_headers = ["x-ratelimit-limit", "x-ratelimit-remaining", "retry-after"]
        if any(h in headers for h in rate_headers):
            return []

        return [_make_finding(
            self,
            "Не найдены заголовки rate limit.",
            "Автоматизированные запросы могут перегрузить сервис.",
            "Добавьте rate limiting для критичных endpoints.",
            "https://owasp.org/www-project-api-security/",
        )]


CHECKS: List[BaseCheck] = [
    HttpsCheck(),
    SecurityHeadersCheck(),
    CorsCheck(),
    CookieFlagsCheck(),
    InfoLeakHeadersCheck(),
    AdminEndpointsCheck(),
    DirectoryListingCheck(),
    StatusCodeCheck(),
    RateLimitHeuristicCheck(),
]


def _score_from_findings(findings: List[Finding]) -> int:
    penalty = 0
    weights = {"Low": 4, "Medium": 10, "High": 18}
    for finding in findings:
        penalty += weights.get(finding.risk, 5)
    return max(0, 100 - penalty)


def scan(target_url: str, timeout: int) -> ScanResult:
    findings: List[Finding] = []
    for check in CHECKS:
        findings.extend(check.run(target_url, timeout))

    meta = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "timeout_seconds": timeout,
    }
    return ScanResult(
        target=target_url,
        score=_score_from_findings(findings),
        issues=findings,
        meta=meta,
    )


def render_cli(result: ScanResult) -> str:
    lines = [
        "Safe scan for allowed targets only.",
        f"Target: {result.target}",
        f"Security score: {result.score}/100",
        "",
    ]

    if not result.issues:
        lines.append("No issues found.")
        return "\n".join(lines)

    lines.append("Issues:")
    for i, issue in enumerate(result.issues, start=1):
        lines.append(
            f"{i}. [{issue.risk}] {issue.title}\n"
            f"   - {issue.summary}\n"
            f"   - Business impact: {issue.business_impact}\n"
            f"   - Recommendation: {issue.recommendation}\n"
            f"   - Reference: {issue.reference}"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe OWASP Top 10 site analyzer")
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--json", dest="json_out", help="Path to write JSON report")
    args = parser.parse_args()

    target = _normalize_url(args.url)

    try:
        result = scan(target, args.timeout)
    except URLError as exc:
        print(f"Network error: {exc}")
        return 2

    print(render_cli(result))

    if args.json_out:
        payload = asdict(result)
        payload["issues"] = [asdict(issue) for issue in result.issues]
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)

    return 0


if __name__ == "__main__":
    sys.exit(main())
