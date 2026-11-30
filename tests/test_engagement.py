"""Tests for engagement workflow: scope, dedup, status, evidence."""
from __future__ import annotations


import pytest


@pytest.fixture
def store(tmp_path):
    from heaven.engagement import EngagementStore
    return EngagementStore(tmp_path / "test_engagement.db")


# ── Engagement metadata ────────────────────────────────────────────────

class TestEngagementMetadata:

    def test_create_engagement(self, store):
        eng = store.create_engagement("acme-2026-q2", client="ACME Corp",
                                       statement_of_work="SOW-001")
        assert eng.name == "acme-2026-q2"
        assert eng.client == "ACME Corp"
        assert eng.created_at

    def test_create_idempotent(self, store):
        store.create_engagement("dup", client="A")
        second = store.create_engagement("dup", client="B")  # should not overwrite
        eng = store.get_engagement()
        assert eng.client == "A"   # original wins, no overwrite
        assert second.name == "dup"

    def test_get_engagement_when_empty(self, store):
        assert store.get_engagement() is None

    def test_update_details_client_only_preserves_sow(self, store):
        store.create_engagement("acme", client="ACME", statement_of_work="SOW-1")
        eng = store.update_engagement_details(client="ACME Corp")
        assert eng.client == "ACME Corp"
        assert eng.statement_of_work == "SOW-1"   # untouched field preserved

    def test_update_details_sow_only_preserves_client(self, store):
        store.create_engagement("acme", client="ACME")
        eng = store.update_engagement_details(statement_of_work="SOW-2026-001")
        assert eng.client == "ACME"
        assert eng.statement_of_work == "SOW-2026-001"

    def test_update_details_can_clear_a_field(self, store):
        store.create_engagement("acme", client="ACME", statement_of_work="SOW-1")
        eng = store.update_engagement_details(client="")
        assert eng.client == ""
        assert eng.statement_of_work == "SOW-1"

    def test_update_details_creates_row_when_absent(self, tmp_path):
        from heaven.engagement import EngagementStore
        st = EngagementStore(tmp_path / "fresh.db")
        assert st.get_engagement() is None
        eng = st.update_engagement_details(client="NewCo")
        assert eng is not None
        assert eng.name == "fresh"                # canonical DB-stem name
        assert eng.client == "NewCo"

    def test_create_and_update_tester(self, store):
        store.create_engagement("acme", client="ACME", tester="Alice")
        assert store.get_engagement().tester == "Alice"
        eng = store.update_engagement_details(tester="Bob")
        assert eng.tester == "Bob"
        assert eng.client == "ACME"               # untouched field preserved

    def test_tester_column_migrated_onto_old_db(self, tmp_path):
        """An engagement DB created before the tester column still works: the
        column is added idempotently on open, so writing tester never errors."""
        import sqlite3
        from heaven.engagement import EngagementStore
        old = tmp_path / "old.db"
        con = sqlite3.connect(old)
        con.executescript(
            "CREATE TABLE engagement (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "name TEXT NOT NULL UNIQUE, client TEXT, statement_of_work TEXT, "
            "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, notes TEXT); "
            "INSERT INTO engagement (name, client, statement_of_work, created_at, "
            "updated_at) VALUES ('old','OldCo','',datetime('now'),datetime('now'));"
        )
        con.commit()
        con.close()
        st = EngagementStore(old)                 # _init_schema runs the migration
        cols = {r[1] for r in sqlite3.connect(old).execute("PRAGMA table_info(engagement)")}
        assert "tester" in cols
        eng = st.update_engagement_details(tester="Carol")
        assert eng.tester == "Carol"
        assert eng.client == "OldCo"              # existing data preserved


# ── Scope management ───────────────────────────────────────────────────

class TestScope:

    def test_add_and_list(self, store):
        store.add_scope("10.0.0.1", kind="ip")
        store.add_scope("example.com", kind="host")
        entries = store.list_scope()
        assert len(entries) == 2
        assert {e.target for e in entries} == {"10.0.0.1", "example.com"}

    def test_is_in_scope(self, store):
        store.add_scope("10.0.0.1")
        assert store.is_in_scope("10.0.0.1")
        assert not store.is_in_scope("10.0.0.99")

    def test_url_target_matches_hostname_scope(self, store):
        """A URL / host:port / host-with-path target is authorized when its HOST
        is in scope, so `scope add www.example.com` then
        `scan -u https://www.example.com` is not dropped as out-of-scope. Matching
        is exact-host: a parent domain never pulls in a subdomain, and a scoped URL
        authorizes its own bare host."""
        store.add_scope("www.example.com", kind="host")
        assert store.is_in_scope("https://www.example.com")
        assert store.is_in_scope("http://www.example.com/path?q=1")
        assert store.is_in_scope("www.example.com:443")
        assert store.is_in_scope("www.example.com")
        # exact host only, no subdomain widening, no unrelated host
        assert not store.is_in_scope("evil.example.com")
        assert not store.is_in_scope("https://evil.com")
        # a scoped URL authorizes its bare host and deeper paths
        store.add_scope("https://api.example.com", kind="url")
        assert store.is_in_scope("api.example.com")
        assert store.is_in_scope("https://api.example.com/v1/users")

    def test_ip_inside_scoped_cidr_is_in_scope(self, store):
        """Adding a CIDR to scope authorizes every host inside it, so a
        `scan -t 192.168.1.0/24` run under an engagement whose scope is that
        /24 isn't silently dropped, and neither is a single host within it."""
        store.add_scope("192.168.1.0/24", kind="cidr")
        assert store.is_in_scope("192.168.1.0/24")   # exact
        assert store.is_in_scope("192.168.1.55")      # host inside
        assert store.is_in_scope("192.168.1.0/26")    # narrower subnet inside
        assert store.is_in_scope("http://192.168.1.9/")  # URL host inside
        assert not store.is_in_scope("192.168.2.10")  # different subnet

    def test_cidr_containment_never_widens_scope(self, store):
        """Range matching only ever authorizes a target CONTAINED by an
        in-scope range. A target BROADER than what was authorized (a supernet)
        must stay out of scope, scanning must never exceed authorization."""
        store.add_scope("192.168.1.0/24", kind="cidr")
        assert not store.is_in_scope("192.168.0.0/16")  # supernet, broader
        assert not store.is_in_scope("10.0.0.0/8")       # unrelated range

    def test_bare_ip_scope_does_not_authorize_whole_range(self, store):
        """A single scoped IP must not pull its whole /24 into scope."""
        store.add_scope("10.0.0.5", kind="ip")
        assert store.is_in_scope("10.0.0.5")
        assert not store.is_in_scope("10.0.0.0/24")
        assert not store.is_in_scope("10.0.0.6")

    def test_out_of_scope_target_rejected(self, store):
        store.add_scope("10.0.0.1", in_scope=False)
        assert not store.is_in_scope("10.0.0.1")
        # By default, list_scope hides out-of-scope entries
        assert not store.list_scope()
        assert len(store.list_scope(in_scope_only=False)) == 1

    def test_out_of_scope_cidr_wins_over_in_scope_supernet(self, store):
        """Exclusions are subtracted from inclusions: an IP inside an in-scope
        super-range but also inside a narrower OUT-of-scope CIDR must be rejected
        by the pre-scan gate, not scanned. Regression for the scope bypass where
        the containment loop only consulted in_scope=1 rows."""
        store.add_scope("10.0.0.0/8", kind="cidr", in_scope=True)
        store.add_scope("10.5.5.0/24", kind="cidr", in_scope=False)
        # In the in-scope /8 and NOT excluded → authorized.
        assert store.is_in_scope("10.1.2.3")
        # Inside the excluded /24 → rejected, in every form.
        assert not store.is_in_scope("10.5.5.5")
        assert not store.is_in_scope("http://10.5.5.5/admin")
        assert not store.is_in_scope("10.5.5.0/24")
        # A narrower exclusion does not drag the rest of the /8 out of scope.
        assert store.is_in_scope("10.9.9.9")

    def test_exact_in_scope_ip_overrides_broader_exclusion(self, store):
        """An exact in-scope entry is the most specific statement and stands even
        when a broader out-of-scope CIDR would otherwise exclude it."""
        store.add_scope("10.5.5.0/24", kind="cidr", in_scope=False)
        store.add_scope("10.5.5.9", kind="ip", in_scope=True)
        assert store.is_in_scope("10.5.5.9")
        assert not store.is_in_scope("10.5.5.8")

    def test_out_of_scope_host_rejects_url_form(self, store):
        """An excluded host blocks its URL/port forms too (exclusion by host)."""
        store.add_scope("example.com", kind="host", in_scope=True)
        store.add_scope("admin.example.com", kind="host", in_scope=False)
        assert store.is_in_scope("https://example.com/login")
        assert not store.is_in_scope("admin.example.com")
        assert not store.is_in_scope("https://admin.example.com/panel")

    def test_ipv6_cidr_scope_with_exclusion(self, store):
        """IPv6 containment must work (urlparse mangles a bare IPv6 host key to
        its first label, so every v6 host used to collapse together). An address
        in an in-scope /32 is authorized unless it is also in an out-of-scope
        /48, in bare and bracketed-URL forms alike."""
        store.add_scope("2001:db8::/32", kind="cidr", in_scope=True)
        store.add_scope("2001:db8:dead::/48", kind="cidr", in_scope=False)
        assert store.is_in_scope("2001:db8::1")
        assert store.is_in_scope("2001:db8:beef::9")
        assert store.is_in_scope("http://[2001:db8::7]/x")
        assert not store.is_in_scope("2001:db8:dead::5")
        assert not store.is_in_scope("http://[2001:db8:dead::7]/x")
        assert not store.is_in_scope("2001:dead::1")  # outside the /32

    def test_remove_scope(self, store):
        store.add_scope("temp.example")
        assert store.remove_scope("temp.example")
        assert not store.is_in_scope("temp.example")
        assert not store.remove_scope("never-existed")

    def test_import_scope_file(self, store, tmp_path):
        scope_file = tmp_path / "scope.txt"
        scope_file.write_text(
            "# Engagement scope - ACME Q2\n"
            "10.0.0.0/24\n"
            "https://api.acme.example\n"
            "intranet.acme.example\n"
            "\n"
            "# explicitly excluded:\n"
            "  10.0.0.5\n"
        )
        n = store.import_scope_file(scope_file)
        assert n == 4
        assert store.is_in_scope("10.0.0.0/24")
        assert store.is_in_scope("https://api.acme.example")
        # Kind detection
        scope = {e.target: e.kind for e in store.list_scope()}
        assert scope["https://api.acme.example"] == "url"
        assert scope["10.0.0.0/24"] == "cidr"


# ── Findings dedup ─────────────────────────────────────────────────────

class TestFindingDedup:

    def test_same_finding_dedups(self, store):
        finding = {
            "target": "https://app.example",
            "vuln_type": "sqli",
            "param": "id", "endpoint": "/login",
            "severity": "critical", "confidence": 0.92,
        }
        id1 = store.upsert_finding("scan-1", finding)
        id2 = store.upsert_finding("scan-2", finding)
        assert id1 == id2
        f = store.get_finding(id1)
        assert f.seen_count == 2
        # Latest scan_id wins
        assert f.scan_id == "scan-2"

    def test_cve_key_persists_to_cve_id_column(self, store):
        """Detectors that set 'cve' (cve_mapper/anomaly_probe/exploitdb/nuclei),
        not 'cve_id', must still have their CVE land in the cve_id column so the
        report/UI CVE field isn't blank."""
        fid = store.upsert_finding("scan-cve", {
            "target": "https://app.example", "vuln_type": "nuclei",
            "title": "Log4Shell", "severity": "critical", "confidence": 0.9,
            "cve": "cve-2021-44228",  # lowercase, under the 'cve' key
        })
        f = store.get_finding(fid)
        assert f.cve_id == "CVE-2021-44228"  # normalised + persisted

    def test_heuristic_sentinel_not_written_as_cve(self, store):
        """A non-CVE sentinel like 'HEAVEN-HEURISTIC' must not pollute cve_id."""
        fid = store.upsert_finding("scan-h", {
            "target": "h", "vuln_type": "vulnerable_component",
            "severity": "high", "confidence": 0.7, "cve": "HEAVEN-HEURISTIC",
        })
        assert store.get_finding(fid).cve_id == ""

    def test_different_param_dedups_separately(self, store):
        f1 = {"target": "x", "vuln_type": "sqli", "param": "id",
              "severity": "high", "confidence": 0.8}
        f2 = {"target": "x", "vuln_type": "sqli", "param": "search",
              "severity": "high", "confidence": 0.8}
        id1 = store.upsert_finding("s1", f1)
        id2 = store.upsert_finding("s1", f2)
        assert id1 != id2

    def test_host_level_findings_collapse_per_host(self):
        """Regression: site-wide issues (missing headers, version disclosure,
        smuggling, xml-accepted) must dedup to ONE per host even when reported on
        many URLs, the scanner vuln_type spellings differ from the explicit set,
        so they must match by substring. Per-endpoint bugs stay distinct."""
        from heaven.engagement import dedup_findings, is_host_level
        findings = []
        for i in range(40):
            url = f"http://h/page{i}"
            for vt in ("no_x_content_type", "no_referrer_policy",
                       "server_version_disclosure", "http_smuggling_te_obfuscation",
                       "xml_accepted", "no_hsts", "no_forward_secrecy"):
                findings.append({"target": url, "vuln_type": vt, "severity": "low"})
            findings.append({"target": url, "vuln_type": "xss",
                             "endpoint": f"/page{i}", "param": "q", "severity": "high"})
        out = dedup_findings(findings)
        from collections import Counter
        c = Counter(f["vuln_type"] for f in out)
        for vt in ("no_x_content_type", "no_referrer_policy", "server_version_disclosure",
                   "http_smuggling_te_obfuscation", "xml_accepted", "no_hsts",
                   "no_forward_secrecy"):
            assert c[vt] == 1, f"{vt} should collapse to 1 per host, got {c[vt]}"
        assert c["xss"] == 40, "per-endpoint XSS must stay distinct"
        # classification sanity
        assert is_host_level("no_x_content_type") and is_host_level("xml_accepted")
        assert not is_host_level("xss") and not is_host_level("sqli") and not is_host_level("idor")

    def test_terrapin_cve_collapses_across_cvemapper_and_nuclei(self):
        """Regression (live scanme.nmap.org): Terrapin (CVE-2023-48795) was
        reported twice, cve_mapper's banner-version copy carried host:22, the
        nuclei copy carried no port, so the (host, port, CVE) identities
        differed and did not collapse. With nuclei lifting the port from
        matched-at both are one finding; the actively-detected nuclei copy
        (richer evidence) is kept."""
        from heaven.engagement import dedup_findings
        out = dedup_findings([
            {"target": "scanme.nmap.org:22", "host": "scanme.nmap.org", "port": 22,
             "vuln_type": "vulnerable_service", "cve": "CVE-2023-48795",
             "severity": "medium", "confidence": 0.9, "evidence": {"cvss_base": 5.9}},
            {"target": "scanme.nmap.org", "port": 22, "vuln_type": "nuclei",
             "cve": "CVE-2023-48795", "severity": "medium", "confidence": 0.9,
             "evidence": {"template": "CVE-2023-48795", "matched": "scanme.nmap.org:22",
                          "extracted": ["Vulnerable to Terrapin"]}},
        ])
        assert len([f for f in out if f.get("cve") == "CVE-2023-48795"]) == 1
        # A port-less nuclei copy (pre-fix) does NOT collapse, proving the port
        # lifted from matched-at is what unifies the two identities.
        out_noport = dedup_findings([
            {"target": "scanme.nmap.org:22", "host": "scanme.nmap.org", "port": 22,
             "vuln_type": "vulnerable_service", "cve": "CVE-2023-48795",
             "severity": "medium", "confidence": 0.9},
            {"target": "scanme.nmap.org", "vuln_type": "nuclei",
             "cve": "CVE-2023-48795", "severity": "medium", "confidence": 0.9},
        ])
        assert len([f for f in out_noport if f.get("cve") == "CVE-2023-48795"]) == 2

    def test_spf_softfail_consolidates_into_spf_analysis(self):
        """Regression (live nmap.org): email_scanner's comprehensive spf_analysis
        and dns_recon's per-qualifier spf_soft_fail both flagged the SAME ~all
        record, so one domain's SPF was reported twice (two mediums). When
        spf_analysis is present it subsumes the per-qualifier copy, which is
        dropped; a DNS-only scan (no spf_analysis) keeps spf_soft_fail."""
        from heaven.engagement import dedup_findings
        both = dedup_findings([
            {"target": "nmap.org", "vuln_type": "spf_analysis", "severity": "medium",
             "confidence": 0.95, "evidence": {"issues": ["~all softfail"]}},
            {"target": "nmap.org", "vuln_type": "spf_soft_fail", "severity": "medium",
             "confidence": 0.95, "evidence": {"spf": "v=spf1 ... ~all"}},
        ])
        kinds = [f["vuln_type"] for f in both]
        assert "spf_analysis" in kinds and "spf_soft_fail" not in kinds
        # DNS-only: no spf_analysis present → the per-qualifier finding survives.
        dns_only = dedup_findings([
            {"target": "nmap.org", "vuln_type": "spf_soft_fail", "severity": "medium",
             "confidence": 0.95, "evidence": {"spf": "v=spf1 ... ~all"}},
        ])
        assert [f["vuln_type"] for f in dns_only] == ["spf_soft_fail"]

    def test_weak_password_policy_collapses_per_host(self):
        """Regression (live www.certifiedhacker.com): the auth password-policy
        probe builds its register URLs from absolute paths and runs once per
        crawled URL, so on a catch-all / soft-404 host (every path answers 200)
        the identical INFO observation landed on /register, /signup and
        /user/new and persisted as up to three copies. It is a property of the
        site's registration, not of one URL, so it must collapse to ONE per host
        while the distinct per-account cloud finding stays separate and the
        surviving copy keeps its honest caveat."""
        from collections import Counter

        from heaven.engagement import dedup_findings, is_host_level
        findings = []
        for path in ("/register", "/signup", "/user/new"):
            findings.append({
                "target": f"http://cat/{path.lstrip('/')}",
                "vuln_type": "weak_password_policy", "severity": "info",
                "confidence": 0.4,
                "evidence": {"path": path, "unconfirmed": True},
            })
        # A genuinely distinct cloud-IAM policy finding must NOT be folded in.
        findings.append({
            "target": "aws://acct-123", "vuln_type": "cloud_iam_weak_password_policy",
            "severity": "medium", "confidence": 0.8,
        })
        out = dedup_findings(findings)
        c = Counter(f["vuln_type"] for f in out)
        assert c["weak_password_policy"] == 1, (
            f"catch-all register paths must collapse to 1, got {c['weak_password_policy']}")
        assert c["cloud_iam_weak_password_policy"] == 1, "cloud finding must survive"
        # classification: the web finding is host-level; the cloud one is left alone.
        assert is_host_level("weak_password_policy")
        assert not is_host_level("cloud_iam_weak_password_policy")
        # the surviving web copy keeps its honest, caveated evidence.
        survivor = next(f for f in out if f["vuln_type"] == "weak_password_policy")
        assert survivor.get("evidence", {}).get("unconfirmed") is True

    def test_potential_rollups_per_product_do_not_collide(self):
        """Regression: two DIFFERENT products' version-undetermined roll-ups on one
        host (ProFTPD on 2121, UnrealIRCd on 6667) must each survive, they share
        the bare-host target and carry no CVE/param, so without a product
        discriminator they collapsed into one row and a whole product's candidate
        CVEs vanished. The SAME product across ports still collapses to one."""
        from heaven.engagement import dedup_findings
        findings = [
            {"target": "10.0.0.5", "port": 2121, "vuln_type": "potential_vulnerable_service",
             "product": "proftpd", "severity": "low", "confidence": 0.3,
             "evidence": {"candidate_cves": ["CVE-2026-53994", "CVE-2020-9272"]}},
            {"target": "10.0.0.5", "port": 6667, "vuln_type": "potential_vulnerable_service",
             "product": "unrealircd", "severity": "low", "confidence": 0.3,
             "evidence": {"candidate_cves": ["CVE-2010-2075"]}},
            # same product on a second port must still collapse into its own roll-up
            {"target": "10.0.0.5", "port": 2100, "vuln_type": "potential_vulnerable_service",
             "product": "proftpd", "severity": "low", "confidence": 0.3,
             "evidence": {"candidate_cves": ["CVE-2026-53994"]}},
        ]
        out = dedup_findings(findings)
        pots = [f for f in out if f["vuln_type"] == "potential_vulnerable_service"]
        prods = sorted(str(f.get("product")) for f in pots)
        assert prods == ["proftpd", "unrealircd"], f"one roll-up per product, got {prods}"

    def test_store_persists_per_product_rollups_distinctly(self, store):
        """Regression: upsert_finding computed the identity inline instead of via
        _finding_identity, so the per-product discriminator for
        potential_vulnerable_service was applied by the in-memory dedup but LOST at
        persist, two products' roll-ups re-collided in the store and one product's
        candidate CVEs vanished. Both paths now share _finding_identity."""
        store.record_scan_start("sc1", name="10.0.0.5", mode="network",
                                config={"targets": {"ips": ["10.0.0.5"]}})
        for prod, port, cves in [
            ("proftpd", 2121, ["CVE-2026-53994", "CVE-2020-9272"]),
            ("unrealircd", 6667, ["CVE-2010-2075"]),
            ("postfix", 25, ["CVE-2011-1720"]),
        ]:
            store.upsert_finding("sc1", {
                "target": "10.0.0.5", "port": port,
                "vuln_type": "potential_vulnerable_service", "product": prod,
                "severity": "low", "confidence": 0.3,
                "title": f"Potential vulnerable service: {prod}",
                "evidence": {"candidate_cves": cves},
            })
        import sqlite3
        conn = sqlite3.connect(store.db_path)
        n = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE vuln_type='potential_vulnerable_service'"
        ).fetchone()[0]
        conn.close()
        assert n == 3, f"each product keeps its own roll-up at persist, got {n}"

    def test_injection_payloads_collapse_to_one_finding(self):
        """Regression (real DVWA finding): probing ONE injectable parameter with
        N payloads carries the payload in the query string, so each probe used to
        hash to a distinct identity → 188 'sqli' findings for a single bug. The
        query string must be stripped from the identity so all payloads collapse
        to one finding per (endpoint, parameter, vuln_type)."""
        from collections import Counter

        from heaven.engagement import dedup_findings
        base = "http://t/vulnerabilities/sqli/"
        payloads = ["?id=1", "?id=1'", "?id=1 OR 1=1", "?id=1 AND SLEEP(5)",
                    "?id=1 UNION SELECT NULL", "?id=1' --", "?id=2", "?id=1%27"]
        findings = [
            {"target": base + p, "vuln_type": "sqli", "param": "id",
             "endpoint": base, "severity": "critical", "confidence": 0.8}
            for p in payloads
        ]
        # A genuinely different parameter on the same endpoint stays separate.
        findings.append({"target": base + "?name=x'", "vuln_type": "sqli",
                         "param": "name", "endpoint": base,
                         "severity": "critical", "confidence": 0.8})
        out = dedup_findings(findings)
        c = Counter((f["vuln_type"], f.get("param")) for f in out)
        assert c[("sqli", "id")] == 1, f"all id-payloads must collapse to 1, got {c}"
        assert c[("sqli", "name")] == 1, "a different param stays a separate finding"
        assert len(out) == 2

    def test_attack_plan_steps_never_persist_as_findings(self):
        """Regression: the AI attack-chain planner converts its hypothetical
        steps for the kill-chain analyzer with ``vuln_type = <MITRE technique>``
        (T1190, T1059.001). Those leaked into the collected findings and
        persisted as pseudo-findings whose vuln_type misses every KB lookup, so
        CWE / OWASP / MITRE / CVSS-vector rendered blank and confidence showed
        0.00. They are plans, not observations, and must be dropped."""
        from heaven.engagement import dedup_findings, is_attack_plan_artifact
        # Fresh, in-memory: carries the explicit marker.
        marked = {"target": "192.168.1.101", "vuln_type": "T1190",
                  "title": "CSP Missing", "severity": "high",
                  "_attack_plan_step": True, "_confidence": 0.7}
        # After a DB round-trip the underscore marker is stripped but the bare
        # MITRE technique id remains, still recognisable.
        stripped = {"target": "10.0.0.5", "vuln_type": "T1059.001",
                    "title": "Execute", "severity": "high", "confidence": 0.0}
        real = {"target": "http://192.168.1.101/", "vuln_type": "csp_missing",
                "title": "CSP Missing", "severity": "medium", "confidence": 0.98}
        assert is_attack_plan_artifact(marked)
        assert is_attack_plan_artifact(stripped)
        assert not is_attack_plan_artifact(real)
        out = dedup_findings([marked, stripped, real])
        assert [f["vuln_type"] for f in out] == ["csp_missing"]

    def test_real_types_are_not_mistaken_for_mitre_ids(self):
        """The MITRE-technique guard must not swallow genuine vuln_types."""
        from heaven.engagement import is_attack_plan_artifact
        for vt in ("csp_missing", "sql_injection", "tls_weak_cipher",
                   "xss", "idor", "vulnerable_service", "t", "telnet_exposed"):
            assert not is_attack_plan_artifact({"vuln_type": vt}), vt

    def test_stats_and_scan_counts_exclude_plan_artifacts(self, store):
        """The dashboard chip / stats and per-scan finding counts must exclude
        leaked planner artifacts, so every headline count agrees with the
        (filtered) findings list, no more '6 findings' chip over a 5-row list."""
        store.record_scan_start("s1", name="range", mode="network")
        for f in [
            {"target": "http://h/", "vuln_type": "csp_missing",
             "severity": "medium", "confidence": 0.9},
            {"target": "http://h/x", "vuln_type": "sql_injection", "param": "id",
             "severity": "critical", "confidence": 0.9},
            {"target": "h", "vuln_type": "T1190", "severity": "high", "confidence": 0.0},
            {"target": "h2", "vuln_type": "T1059.001", "severity": "high", "confidence": 0.0},
        ]:
            store.upsert_finding("s1", f)
        st = store.stats()
        assert st["total_findings"] == 2                    # artifacts excluded
        assert "high" not in st["by_severity"]              # both artifacts were 'high'
        assert store.list_scans()[0]["findings_count"] == 2
        assert store.get_scan("s1")["findings_count"] == 2

    def test_iter_scan_modes_matches_list_scans(self, store):
        """iter_scan_modes (the dashboard's cheap code-scan classifier) must
        return the same lower-cased (id -> mode) mapping the full list_scans()
        path derives from the `mode` column, for every scan, including one
        auto-registered via a finding (mode NULL) and one recorded upper-cased."""
        store.record_scan_start("s-web", name="w", mode="web")
        store.record_scan_start("s-sast", name="code", mode="SAST")   # upper-case
        # Auto-registered by a finding with no record_scan_start → mode is NULL.
        store.upsert_finding("s-auto", {"target": "h", "vuln_type": "sqli",
                                        "severity": "high", "confidence": 0.9})

        modes = dict(store.iter_scan_modes())
        assert modes["s-web"] == "web"
        assert modes["s-sast"] == "sast"        # normalised to lower-case
        assert modes["s-auto"] == ""            # NULL mode → ""
        assert set(modes) == {"s-web", "s-sast", "s-auto"}

        # Equivalence with the full-row path the optimization replaced.
        from_rows = {
            (s.get("id") or s.get("scan_id")): str(s.get("mode") or "").lower()
            for s in store.list_scans(limit=1000)
        }
        assert modes == from_rows

    def test_dedup_preserves_operator_status(self, store):
        finding = {"target": "x", "vuln_type": "sqli", "param": "id",
                   "severity": "high", "confidence": 0.8}
        fid = store.upsert_finding("s1", finding)
        # Operator marks as false positive
        store.update_finding_status(fid, "false_positive", notes="not exploitable")
        # Re-scan finds it again
        store.upsert_finding("s2", finding)
        f = store.get_finding(fid)
        # Status & notes preserved across re-scan
        assert f.status == "false_positive"
        assert f.operator_notes == "not exploitable"


class TestStoredCvssMatchesBand:
    """The persisted CVSS base must sit in the SAME band as the persisted
    (reconciled) severity label, so every read surface, the findings list, the
    report, and the SARIF / JSON / CSV exports, shows one consistent number.

    Regression: upsert_finding used to store the reconciled LABEL but keep the
    raw, higher cvss_base in evidence. An unconfirmed finding capped to Low still
    carried its class base of 7.5, so a SARIF export's ``security-severity`` read
    7.5, which GitHub code-scanning re-buckets as High, while HEAVEN's own badge
    said Low (and even the SARIF record's own ``level`` disagreed with its
    ``security-severity``)."""

    def _stored_dict(self, store, fid):
        f = store.get_finding(fid)
        return {"id": f.id, "target": f.target, "vuln_type": f.vuln_type,
                "title": f.title, "severity": f.severity, "confidence": f.confidence,
                "cve_id": f.cve_id, "risk_score": f.risk_score, "evidence": f.evidence}

    def test_unconfirmed_base_is_capped_to_the_label_band(self, store):
        from heaven.utils.cvss import objective_base_score, severity_from_score
        # A weak "Potential" indicator: class base is High (7.5) but the detector
        # deliberately badges it Low. The stored base must be capped into Low.
        fid = store.upsert_finding("s1", {
            "target": "http://h/x", "vuln_type": "potential_vulnerable_service",
            "title": "Potential Vulnerable Service (nginx)",
            "severity": "low", "confidence": 0.3,
            "evidence": {"product": "nginx"},
        })
        d = self._stored_dict(store, fid)
        assert d["severity"] == "low"
        base = objective_base_score(d)
        assert base <= 3.9, f"stored base {base} escapes the Low band"
        assert severity_from_score(base) == "low"

    def test_sarif_level_and_security_severity_agree(self, store):
        from heaven.devsecops.ci_export import findings_to_sarif
        fid = store.upsert_finding("s1", {
            "target": "http://h/x", "vuln_type": "potential_vulnerable_service",
            "title": "Potential Vulnerable Service (nginx)",
            "severity": "low", "confidence": 0.3, "evidence": {"product": "nginx"},
        })
        sarif = findings_to_sarif([self._stored_dict(store, fid)])
        res = sarif["runs"][0]["results"][0]
        assert res["level"] == "note"                       # Low → note
        assert float(res["properties"]["security-severity"]) <= 3.9
        assert res["properties"]["severity"] == "low"

    def test_published_cve_score_is_preserved_not_capped(self, store):
        # The cap is one-directional and anti-over-claim only: a real published
        # Critical score must round-trip unchanged (never demoted by the band cap).
        from heaven.utils.cvss import objective_base_score
        fid = store.upsert_finding("s1", {
            "target": "h:443", "vuln_type": "vulnerable_service",
            "title": "Log4Shell", "severity": "critical", "confidence": 0.9,
            "cve": "CVE-2021-44228", "cvss_base": 10.0,
        })
        d = self._stored_dict(store, fid)
        assert d["severity"] == "critical"
        assert objective_base_score(d) == 10.0


# ── Status workflow ────────────────────────────────────────────────────

class TestFindingStatus:

    def test_invalid_status_rejected(self, store):
        finding = {"target": "x", "vuln_type": "sqli", "severity": "high"}
        fid = store.upsert_finding("s1", finding)
        with pytest.raises(ValueError):
            store.update_finding_status(fid, "exploitable")  # not a valid status

    def test_valid_status_transitions(self, store):
        finding = {"target": "x", "vuln_type": "xss", "severity": "high"}
        fid = store.upsert_finding("s1", finding)
        for status in ("verified", "false_positive", "accepted_risk", "fixed", "open"):
            assert store.update_finding_status(fid, status, notes=f"set to {status}")
            assert store.get_finding(fid).status == status

    def test_update_nonexistent_returns_false(self, store):
        assert not store.update_finding_status("does-not-exist", "verified")

    def test_non_dict_evidence_json_coerced_to_dict(self, store):
        """A finding whose stored evidence_json is valid JSON but not an object
        (a scanner persisted a bare list/string/number) must still read back with
        a DICT evidence, so `heaven show` / `repro` / exports can call `.get` on
        it instead of crashing with AttributeError. Regression for the gap in
        `_row_to_finding` (get_finding + list_findings)."""
        import sqlite3
        from heaven.devsecops.evidence import package_finding
        fid = store.upsert_finding("s1", {
            "target": "http://t", "vuln_type": "x", "severity": "low",
            "confidence": 0.5, "evidence": {"a": 1}})
        with sqlite3.connect(store.db_path) as c:
            c.execute("UPDATE findings SET evidence_json=? WHERE id=?",
                      ('["ESC", 1, 2]', fid))
            c.commit()
        assert store.get_finding(fid).evidence == {}
        assert store.list_findings()[0].evidence == {}
        # The render path no longer raises.
        f = store.get_finding(fid)
        pkg = package_finding({"id": f.id, "target": f.target,
                               "vuln_type": f.vuln_type, "title": f.title,
                               "severity": f.severity, "confidence": f.confidence,
                               "evidence": f.evidence})
        assert pkg.to_markdown()


# ── Filtering / search ─────────────────────────────────────────────────

class TestFindingFilters:

    @pytest.fixture
    def populated_store(self, store):
        # Each finding pins its own cvss_base to a mid-band value so its declared
        # severity is exactly what the store's write-time reconciliation resolves
        # (critical=9.5 / high=8.0 / medium=5.5 / low=3.0). Without a real score
        # the store would realign the label to the vuln class's KB base, correct
        # behaviour, but it would make this filter/stats fixture depend on KB
        # values. Pinning the score keeps the one-per-band spread deterministic.
        findings = [
            {"target": "host1", "vuln_type": "sqli", "param": "id",
             "severity": "critical", "confidence": 0.95,
             "evidence": {"cvss_base": 9.5}},
            {"target": "host1", "vuln_type": "xss", "param": "q",
             "severity": "high", "confidence": 0.88,
             "evidence": {"cvss_base": 8.0}},
            {"target": "host2", "vuln_type": "sqli", "param": "user",
             "severity": "medium", "confidence": 0.65,
             "evidence": {"cvss_base": 5.5}},
            {"target": "host3", "vuln_type": "ssrf", "param": "url",
             "severity": "low", "confidence": 0.45,
             "evidence": {"cvss_base": 3.0}},
            {"target": "host3", "vuln_type": "ssrf", "param": "callback",
             "severity": "info", "confidence": 0.35},
        ]
        for f in findings:
            store.upsert_finding("scan-1", f)
        return store

    def test_severity_filter(self, populated_store):
        criticals = populated_store.list_findings(severity="critical")
        assert len(criticals) == 1
        assert criticals[0].vuln_type == "sqli"

    def test_target_filter(self, populated_store):
        host3 = populated_store.list_findings(target="host3")
        assert len(host3) == 2
        assert all(f.target == "host3" for f in host3)

    def test_min_confidence_filter(self, populated_store):
        # Only critical (.95) and high (.88) pass 0.85 threshold
        high_conf = populated_store.list_findings(min_confidence=0.85)
        assert len(high_conf) == 2

    def test_results_sorted_by_severity_then_confidence(self, populated_store):
        results = populated_store.list_findings()
        sevs = [f.severity for f in results]
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ranks = [sev_rank[s] for s in sevs]
        assert ranks == sorted(ranks), "results not severity-sorted"

    def test_status_filter(self, populated_store):
        # Mark one as verified
        first = populated_store.list_findings()[0]
        populated_store.update_finding_status(first.id, "verified")
        verified = populated_store.list_findings(status="verified")
        assert len(verified) == 1
        assert verified[0].id == first.id

    def test_stats(self, populated_store):
        stats = populated_store.stats()
        assert stats["total_findings"] == 5
        assert stats["by_severity"]["critical"] == 1
        assert stats["by_status"]["open"] == 5


# ── Evidence package ───────────────────────────────────────────────────

class TestEvidencePackage:

    def test_package_finding_basic(self):
        from heaven.devsecops.evidence import package_finding
        finding = {
            "id": "abc123",
            "target": "https://app.example/api/login",
            "vuln_type": "sqli",
            "severity": "critical",
            "confidence": 0.92,
            "method": "POST",
            "param": "username",
            "evidence": {
                "technique": "boolean_inference",
                "payload": "' OR 1=1--",
                "status": 200,
                "response_body": "Welcome admin!",
            },
        }
        pkg = package_finding(finding)
        assert pkg.vuln_type == "sqli"
        assert pkg.confidence == 0.92
        assert pkg.payload == "' OR 1=1--"
        assert "curl" in pkg.curl_command
        # Curl must shell-escape the payload
        assert "'" in pkg.curl_command

    def test_curl_handles_shell_metas_safely(self):
        from heaven.devsecops.evidence import build_curl
        cmd = build_curl(
            method="POST", url="https://x/api",
            headers={"Content-Type": "application/json"},
            body='{"q": "SELECT * FROM users WHERE id=\'1\' OR 1=1; --"}',
        )
        # Should be safe to paste, no unquoted shell execution
        # Body is wrapped in single quotes via shlex.quote
        assert "--data" in cmd
        # The dangerous chars (;, ', ") should all be inside the quoted string
        # not be exposed as shell tokens
        import shlex
        # If shlex parses without error, the cmd is safe to paste
        try:
            tokens = shlex.split(cmd)
            assert "curl" in tokens
        except ValueError as e:
            pytest.fail(f"curl command not safely shell-escaped: {e}")

    def test_markdown_render_includes_proof(self):
        from heaven.devsecops.evidence import package_finding
        finding = {
            "target": "x",
            "vuln_type": "xss",
            "severity": "high",
            "confidence": 0.85,
            "evidence": {
                "technique": "html_tag",
                "payload": "<script>alert(1)</script>",
                "status": 200,
                "response_body": "<html>...<script>alert(1)</script>...</html>",
            },
        }
        md = package_finding(finding).to_markdown()
        assert "XSS" in md
        assert "Proof of issue" in md
        assert "Reproduce with curl" in md

    def test_response_excerpt_truncated(self):
        from heaven.devsecops.evidence import package_finding
        finding = {
            "target": "x", "vuln_type": "info_disclosure",
            "severity": "low", "confidence": 0.7,
            "evidence": {"response_body": "A" * 10000},
        }
        pkg = package_finding(finding)
        # 4000 char cap on excerpts
        assert len(pkg.response_excerpt) <= 4100  # 4000 + truncation marker

    def test_markdown_export_multiple(self):
        from heaven.devsecops.evidence import export_findings_markdown
        findings = [
            {"target": "x", "vuln_type": "sqli", "severity": "critical", "confidence": 0.95},
            {"target": "y", "vuln_type": "xss", "severity": "high", "confidence": 0.85},
        ]
        md = export_findings_markdown(findings, engagement_name="test-eng")
        assert "test-eng" in md
        assert "Severity breakdown" in md
        assert md.count("Proof of issue") == 2

    def test_csv_export(self):
        from heaven.devsecops.evidence import export_findings_csv
        findings = [
            {"id": "x1", "target": "a", "vuln_type": "sqli",
             "severity": "high", "confidence": 0.9},
        ]
        csv = export_findings_csv(findings)
        # First line is header
        assert csv.startswith("id,target,vuln_type")
        # Second line is data
        assert "x1,a,sqli" in csv

    def test_csv_export_neutralises_formula_injection(self):
        """A hostile finding field (banner/URL/param) that starts with a formula
        trigger must not become a live spreadsheet formula (CWE-1236). Every cell
        is prefixed with a single quote so Excel / Calc / Sheets treat it as text,
        while the visible text is preserved."""
        import csv as _csv
        import io
        from heaven.devsecops.evidence import export_findings_csv
        findings = [{
            "id": "x1",
            "target": '=HYPERLINK("http://evil.test","pwn")',
            "vuln_type": "-2+3",
            "title": "+cmd|'/c calc'!A1",
            "severity": "high",
            "operator_notes": "@SUM(1+1)",
            "confidence": 0.9,
        }]
        out = export_findings_csv(findings)
        rows = list(_csv.reader(io.StringIO(out)))
        # No data cell may start with a formula-trigger character.
        for cell in rows[1]:
            assert cell[:1] not in ("=", "+", "-", "@", "\t", "\r"), cell
        # The visible text is kept (prefixed), not dropped.
        assert "HYPERLINK" in out and "calc" in out
        # A benign numeric field stays a plain number (no stray quote).
        assert "'0.9" not in out


# ── End-to-end engagement workflow ─────────────────────────────────────

def test_full_engagement_workflow(tmp_path):
    """Simulate a real pentester workflow end-to-end."""
    from heaven.engagement import EngagementStore
    db = EngagementStore(tmp_path / "e2e.db")

    # 1. Initialize engagement
    db.create_engagement("acme-q2", client="ACME")

    # 2. Define scope
    db.add_scope("api.acme.test", kind="host")
    db.add_scope("https://app.acme.test", kind="url")
    db.add_scope("10.0.0.0/24", kind="cidr")
    assert len(db.list_scope()) == 3

    # 3. Run scan -> findings persisted
    db.record_scan_start("scan-001", name="initial recon", mode="web")
    findings = [
        {"target": "api.acme.test", "vuln_type": "sqli", "param": "id",
         "severity": "critical", "confidence": 0.94,
         "evidence": {"payload": "' OR 1=1--", "technique": "error_based"}},
        {"target": "api.acme.test", "vuln_type": "xss", "param": "q",
         "severity": "high", "confidence": 0.88},
        {"target": "10.0.0.5", "vuln_type": "open_port",
         "severity": "info", "confidence": 0.99},
    ]
    for f in findings:
        db.upsert_finding("scan-001", f)
    db.record_scan_complete("scan-001", {"total": 3})

    # 4. Operator triages
    sqli = [f for f in db.list_findings(severity="critical")][0]
    db.update_finding_status(sqli.id, "verified", notes="confirmed via burp")

    # 5. Run another scan, finds same SQLi, dedups
    db.record_scan_start("scan-002", name="re-test", mode="web")
    db.upsert_finding("scan-002", findings[0])
    db.record_scan_complete("scan-002", {"total": 1})

    refetched = db.get_finding(sqli.id)
    assert refetched.seen_count == 2
    assert refetched.status == "verified"  # operator status preserved

    # 6. Final stats
    stats = db.stats()
    assert stats["total_findings"] == 3
    assert stats["scans_run"] == 2
    assert stats["by_status"].get("verified") == 1


# ── API endpoint tests ─────────────────────────────────────────────────

@pytest.fixture
def api_client_with_engagement(monkeypatch, tmp_path):
    db_path = tmp_path / "api_eng.db"
    monkeypatch.setenv("HEAVEN_ADMIN_PASSWORD", "engage-test-pwd")
    monkeypatch.setenv("HEAVEN_DB_PASSWORD", "engage-test-db")
    monkeypatch.setenv("HEAVEN_ENGAGEMENT", str(db_path))
    monkeypatch.setenv("HEAVEN_RATE_LIMIT_LOGIN", "60/minute")
    monkeypatch.setenv("HEAVEN_RATE_LIMIT_DEFAULT", "1000/minute")

    # Rebuild the cached auth-manager singleton so it picks up this test's
    # HEAVEN_ADMIN_PASSWORD, instead of purging every heaven.* module from
    # sys.modules. The config singleton (HEAVEN_DB_PASSWORD) is reset per-test by
    # _isolate_data_dir, and HEAVEN_ENGAGEMENT / rate limits are read at call time.
    import heaven.security.auth as _auth
    monkeypatch.setattr(_auth, "_auth_manager", None)

    # Pre-populate the DB
    from heaven.engagement import EngagementStore
    s = EngagementStore(db_path)
    s.create_engagement("api-test", client="TestCo")
    s.add_scope("api.test", kind="host")
    s.upsert_finding("s1", {
        "target": "api.test", "vuln_type": "sqli", "severity": "critical",
        "confidence": 0.92, "param": "id",
        "evidence": {"payload": "' OR 1=1--", "technique": "boolean_inference"},
    })

    from heaven.api.server import create_app
    from fastapi.testclient import TestClient
    return TestClient(create_app()), db_path


def test_engagement_summary_endpoint(api_client_with_engagement):
    client, _ = api_client_with_engagement
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "engage-test-pwd"})
    assert r.status_code == 200, r.text
    token = r.json()["token"]

    r = client.get("/api/engagement", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    data = r.json()
    assert data["engagement"]["name"] == "api-test"
    assert data["stats"]["total_findings"] == 1


def test_engagement_findings_list_with_filter(api_client_with_engagement):
    client, _ = api_client_with_engagement
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "engage-test-pwd"})
    token = r.json()["token"]

    r = client.get("/api/engagement/findings?severity=critical",
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    data = r.json()
    assert data["count"] == 1
    assert data["findings"][0]["vuln_type"] == "sqli"


def test_engagement_finding_evidence_endpoint(api_client_with_engagement):
    client, _ = api_client_with_engagement
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "engage-test-pwd"})
    token = r.json()["token"]
    findings = client.get("/api/engagement/findings",
                          headers={"Authorization": f"Bearer {token}"}).json()
    finding_id = findings["findings"][0]["id"]

    r = client.get(f"/api/engagement/findings/{finding_id}/evidence",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    data = r.json()
    assert "evidence_package" in data
    assert "markdown" in data
    assert "curl" in data["evidence_package"]["curl_command"]


def test_finding_status_update_endpoint(api_client_with_engagement):
    client, _ = api_client_with_engagement
    r = client.post("/api/auth/login",
                    json={"username": "admin", "password": "engage-test-pwd"})
    token = r.json()["token"]
    findings = client.get("/api/engagement/findings",
                          headers={"Authorization": f"Bearer {token}"}).json()
    fid = findings["findings"][0]["id"]

    r = client.put(f"/api/engagement/findings/{fid}/status",
                   json={"status": "verified", "notes": "confirmed"},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200

    # Invalid status
    r = client.put(f"/api/engagement/findings/{fid}/status",
                   json={"status": "exploded", "notes": ""},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 400


# ── On-disk secrecy (CWE-276): engagement DBs hold discovered creds ──────
import os  # noqa: E402  (grouped with the perms tests it supports)

_POSIX_ONLY = pytest.mark.skipif(
    os.name != "posix", reason="POSIX file-mode bits only meaningful on POSIX"
)


@_POSIX_ONLY
def test_new_engagement_db_is_owner_only(tmp_path):
    """A freshly created engagement DB must not be world/group readable, it
    stores findings that can include credentials captured from the client."""
    from heaven.engagement import EngagementStore

    db = tmp_path / "engs" / "acme.db"
    store = EngagementStore(db)
    store.create_engagement("acme", client="ACME")

    assert db.exists()
    assert (db.stat().st_mode & 0o077) == 0, oct(db.stat().st_mode)
    # The containing directory is the durable backstop for the WAL/SHM sidecars.
    assert (db.parent.stat().st_mode & 0o077) == 0, oct(db.parent.stat().st_mode)


@_POSIX_ONLY
def test_wal_shm_sidecars_are_owner_only(tmp_path):
    """WAL/SHM sidecars created during writes must also be owner-only."""
    from heaven.engagement import EngagementStore

    db = tmp_path / "engs" / "acme.db"
    store = EngagementStore(db)
    store.create_engagement("acme", client="ACME")

    # Re-open + harden so any sidecar produced by the first write is narrowed.
    EngagementStore(db)
    for suffix in ("-wal", "-shm"):
        side = db.with_name(db.name + suffix)
        if side.exists():
            assert (side.stat().st_mode & 0o077) == 0, (suffix, oct(side.stat().st_mode))


@_POSIX_ONLY
def test_legacy_world_readable_db_is_narrowed_on_open(tmp_path):
    """A legacy 0644 engagement DB is tightened to 0600 the next time the store
    opens it, even on a read-only view, not only after the next re-scan."""
    from heaven.engagement import EngagementStore

    db = tmp_path / "engs" / "legacy.db"
    EngagementStore(db).create_engagement("legacy", client="Old")
    # Simulate a DB written by an older build (and a loosened directory).
    os.chmod(db, 0o644)
    os.chmod(db.parent, 0o755)
    assert (db.stat().st_mode & 0o077) != 0  # precondition: currently readable

    EngagementStore(db, create=False)  # read-only open still hardens
    assert (db.stat().st_mode & 0o077) == 0, oct(db.stat().st_mode)
    assert (db.parent.stat().st_mode & 0o077) == 0, oct(db.parent.stat().st_mode)


def test_filter_methods_are_parameterized_against_sql_injection(tmp_path):
    """P4 lock-in: every user-facing store filter binds its value as a parameter,
    so a SQL-injection payload is treated as a literal, not executed.

    The strong discriminator is ``' OR '1'='1``: with parameters it matches zero
    rows (the literal string is nowhere in the data); string concatenation would
    instead return every row (or raise). A ``DROP TABLE`` payload must also leave
    the schema intact. Covers list_findings (all string filters), get_leads /
    count_leads (status + scan_id), count_findings and get_scan.
    """
    from heaven.engagement import EngagementStore

    store = EngagementStore(tmp_path / "inj.db")
    store.create_engagement("inj-eng")
    store.record_scan_start("s1", name="s1", mode="web")
    store.upsert_finding("s1", {"target": "https://a.example", "vuln_type": "xss",
                                "severity": "high", "confidence": 0.9, "status": "open"})
    store.upsert_finding("s1", {"target": "https://b.example", "vuln_type": "sqli",
                                "severity": "critical", "confidence": 0.95, "status": "open"})
    store.record_lead("s1", {"target": "https://c.example", "vuln_type": "idor",
                             "severity": "medium", "confidence": 0.3})

    baseline_findings = store.count_findings()
    assert baseline_findings == 2
    baseline_leads = store.count_leads()
    assert baseline_leads >= 1

    tautology = "' OR '1'='1"
    drop = "x'; DROP TABLE findings; --"
    union = "' UNION SELECT name FROM sqlite_master --"

    for evil in (tautology, drop, union):
        # A tautology bound as a parameter matches nothing, never "all rows".
        assert store.list_findings(status=evil) == []
        assert store.list_findings(severity=evil) == []
        assert store.list_findings(vuln_type=evil) == []
        assert store.list_findings(scan_id=evil) == []
        # target uses LIKE %value%, still a bound parameter, still no match.
        assert store.list_findings(target=evil) == []
        # Leads filters.
        assert store.get_leads(status=evil) == []
        assert store.get_leads(scan_id=evil) == []
        assert store.count_leads(status=evil) == 0
        assert store.count_leads(scan_id=evil) == 0
        assert store.count_findings(scan_id=evil) == 0
        assert store.get_scan(evil) is None

    # Schema + data survived every payload (no DROP, no corruption).
    assert store.count_findings() == baseline_findings
    assert store.count_leads() == baseline_leads
    # And a legitimate filter still returns the right row (parameterization did
    # not break normal querying).
    assert len(store.list_findings(vuln_type="sqli")) == 1
    assert store.stats()["total_findings"] == baseline_findings
