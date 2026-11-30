#!/usr/bin/env python3
"""Deterministic generator for HEAVEN's curated hidden-parameter wordlist.

Writes ``heaven/vulnscan/wordlists/parameters.txt``: the default list the hidden
parameter miner (``heaven.recon.param_miner``) tries when the operator has not
supplied one. High-signal only, these are the GET/POST parameter names that most
often gate a vulnerable code path (file reads, redirects/SSRF, command/eval,
template rendering, access-control and debug switches). Each mined parameter is
re-confirmed with a second canary and a control before it is reported, so a
larger list never inflates a finding on its own, it only widens coverage.

For an Arjun-scale list (tens of thousands of names) point HEAVEN_PARAM_WORDLIST
at a file; see ``heaven.recon.param_miner.load_param_wordlist``.

Regenerate::

    python scripts/gen_parameter_wordlist.py
"""
from __future__ import annotations

from pathlib import Path

_OUT = (Path(__file__).resolve().parent.parent
        / "heaven" / "vulnscan" / "wordlists" / "parameters.txt")

# Ordered, value-ranked families. No cross-products or auto-casing (that breeds
# junk); camelCase variants that really occur in the wild are listed explicitly.
_FAMILIES: list[list[str]] = [
    # identifiers / access control (IDOR, privilege, auth bypass)
    ["id", "uid", "user_id", "userid", "userId", "user", "username", "uname",
     "account", "acct", "account_id", "customer", "customer_id", "cust_id",
     "member", "member_id", "admin", "is_admin", "isAdmin", "isadmin", "role",
     "roles", "group", "group_id", "gid", "pid", "oid", "item_id", "itemid",
     "object_id", "objectId", "order_id", "orderId", "product_id", "prod_id",
     "cart_id", "invoice", "invoice_id", "owner", "owner_id", "tenant",
     "tenant_id", "org", "org_id", "company", "company_id", "profile_id"],
    # auth / secrets / tokens
    ["auth", "token", "access", "access_token", "accessToken", "refresh_token",
     "api_key", "apikey", "apiKey", "api-key", "key", "secret", "client_secret",
     "password", "pass", "passwd", "pwd", "new_password", "old_password",
     "confirm_password", "otp", "code", "pin", "hash", "signature", "sig",
     "nonce", "csrf", "csrf_token", "_token", "xsrf", "xsrf_token", "session",
     "sid", "sess", "jwt", "bearer", "remember", "remember_me", "captcha",
     "g-recaptcha-response", "2fa", "mfa", "login", "logout"],
    # file / path (LFI / RFI / traversal / arbitrary read)
    ["file", "filename", "fileName", "filepath", "file_path", "path", "dir",
     "directory", "folder", "document", "doc", "docname", "page", "pg", "p",
     "template", "tpl", "tmpl", "view", "theme", "skin", "layout", "include",
     "inc", "require", "load", "read", "open", "show", "display", "render",
     "download", "dl", "attachment", "upload", "img", "image", "photo", "pic",
     "avatar", "icon", "logo", "src", "source", "resource", "asset", "media",
     "content_file", "export_file", "import_file", "log_file", "cache_file"],
    # url / redirect / SSRF
    ["url", "uri", "link", "href", "redirect", "redirect_url", "redirect_uri",
     "redirectUrl", "redirectUri", "redir", "return", "return_url", "returnurl",
     "returnUrl", "returnTo", "return_to", "next", "continue", "goto", "go",
     "dest", "destination", "forward", "out", "target", "to", "u", "r",
     "callback", "cb", "jsonp", "webhook", "domain", "host", "hostname", "site",
     "server", "proxy", "fetch", "feed", "rss", "image_url", "imageurl",
     "img_url", "remote", "data_url", "endpoint", "api_url", "service_url",
     "origin", "referer", "referrer"],
    # command / eval / code execution
    ["cmd", "command", "exec", "execute", "run", "system", "shell", "ping",
     "query", "q", "search", "s", "keyword", "kw", "term", "filter", "sort",
     "order", "order_by", "orderby", "column", "col", "field", "fields",
     "group_by", "groupby", "having", "where", "select", "table", "db",
     "database", "sql", "expr", "expression", "eval", "code", "script",
     "func", "function", "action", "act", "do", "op", "operation", "method",
     "call", "process", "task", "job"],
    # rendering / format / content (XSS / SSTI / injection sinks)
    ["format", "fmt", "type", "output", "out_format", "content_type", "lang",
     "language", "locale", "l", "country", "currency", "timezone", "tz",
     "style", "css", "class", "tag", "content", "body", "message", "msg",
     "text", "txt", "title", "subject", "description", "desc", "comment",
     "note", "value", "val", "data", "input", "param", "params", "payload",
     "xml", "json", "yaml", "csv", "html", "markdown", "md"],
    # api / version / routing / misc config
    ["api", "api_version", "apiVersion", "v", "version", "ver", "module", "mod",
     "component", "plugin", "widget", "ref", "from", "sender", "email", "mail",
     "to_email", "recipient", "phone", "mobile", "address", "ip", "ip_address",
     "port", "protocol", "scheme", "env", "environment", "mode", "flag",
     "option", "opt", "setting", "settings", "config", "conf", "pref",
     "preference", "feature", "toggle"],
    # debug / dev switches
    ["debug", "test", "testing", "dev", "development", "trace", "verbose",
     "log", "logging", "loglevel", "profile", "profiling", "benchmark", "bench",
     "demo", "example", "sample", "mock", "fake", "dummy", "preview", "draft",
     "internal", "private", "hidden", "show_errors", "display_errors",
     "show_debug", "_debug", "__debug", "x_debug", "sandbox", "staging",
     "maintenance"],
    # pagination / state / lifecycle
    ["per_page", "perpage", "perPage", "limit", "offset", "start", "count",
     "size", "max", "min", "top", "skip", "cursor", "before", "after", "since",
     "until", "from_date", "to_date", "date", "year", "month", "day", "time",
     "timestamp", "ts", "expires", "expiry", "ttl", "cache", "nocache",
     "no_cache", "force", "refresh", "reset", "confirm", "step", "state",
     "status", "active", "enabled", "disabled", "visible", "public",
     "published", "approved", "verified", "locked", "deleted"],
]


def build() -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for fam in _FAMILIES:
        for w in fam:
            w = w.strip()
            if w and w not in seen:
                seen.add(w)
                out.append(w)
    return out


def main() -> None:
    words = build()
    _OUT.parent.mkdir(parents=True, exist_ok=True)
    _OUT.write_text("\n".join(words) + "\n", encoding="utf-8")
    print(f"wrote {len(words)} unique parameter names to {_OUT}")


if __name__ == "__main__":
    main()
