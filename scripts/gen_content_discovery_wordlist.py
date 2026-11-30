#!/usr/bin/env python3
"""Deterministic generator for HEAVEN's curated content-discovery wordlist.

The output, ``heaven/vulnscan/wordlists/content_discovery.txt``, is the default
path list the directory fuzzer brute-forces when the operator has not pointed
``HEAVEN_WORDLIST`` at a larger SecLists file. It is HIGH-SIGNAL by design: real
admin panels, API routes, framework/CMS files, backup and config permutations,
VCS directories, cloud-metadata endpoints, dev/debug surfaces and secret files.
There are deliberately NO English dictionary words, those belong in an
operator-supplied big list (directory-list-2.3-big and friends), because a
dictionary dump inflates false positives on catch-all/soft-404 servers and the
shipped default must stay precise.

Regenerate after editing a family below::

    python scripts/gen_content_discovery_wordlist.py

The order is stable and value-ranked (VCS and secret exposure first, generic
directories last) so that when a slow host exhausts the scan's time budget the
truncation keeps the highest-value paths. ``dir_fuzzer.load_wordlist`` unions
the in-code high-value core on top and de-duplicates, so a path appearing in
both keeps its earliest (highest) rank.
"""
from __future__ import annotations

from pathlib import Path

_OUT = (Path(__file__).resolve().parent.parent
        / "heaven" / "vulnscan" / "wordlists" / "content_discovery.txt")

_out: list[str] = []
_seen: set[str] = set()


def add(*items: str) -> None:
    """Append each item once, preserving first (highest-value) occurrence."""
    for it in items:
        it = it.strip()
        if not it or it in _seen:
            continue
        _seen.add(it)
        _out.append(it)


def cross(stems: list[str], sfx: list[str], *, lead: str = "") -> None:
    """Add every ``lead + stem + suffix`` combination (deduped)."""
    for s in stems:
        for x in sfx:
            add(f"{lead}{s}{x}")


def build() -> list[str]:  # noqa: C901 - a flat, readable catalogue of families
    _out.clear()
    _seen.clear()

    # ── 1. VCS exposure (critical, highest value) ─────────────────────────────
    add(".git", ".git/", ".git/HEAD", ".git/config", ".git/index",
        ".git/COMMIT_EDITMSG", ".git/packed-refs", ".git/ORIG_HEAD",
        ".git/description", ".git/logs/HEAD", ".git/refs/heads/master",
        ".git/refs/heads/main", ".git/refs/heads/develop", ".git/FETCH_HEAD",
        ".git/info/refs", ".git/hooks/", ".gitignore", ".gitattributes",
        ".gitmodules", ".git-credentials", ".gitconfig",
        ".svn", ".svn/", ".svn/entries", ".svn/wc.db", ".svn/all-wcprops",
        ".svn/format", ".svn/pristine/",
        ".hg", ".hg/", ".hg/store", ".hg/requires", ".hgrc", ".hgignore",
        ".bzr", ".bzr/", ".bzr/branch", ".bzr/checkout",
        "CVS/", "CVS/Root", "CVS/Entries", "_darcs/", ".fossil")

    # ── 2. Config & secret files (critical) ───────────────────────────────────
    cfg_stems = [
        "config", "configuration", "settings", "setting", "conf", "env",
        "environment", "app", "application", "appsettings", "local", "database",
        "db", "secrets", "secret", "credentials", "creds", "keys", "private",
        "server", "web", "site", "global", "master", "default", "prod",
        "production", "staging", "dev", "development", "test", "connection",
        "connectionstrings", "datasource", "parameters", "params",
    ]
    cfg_ext = [
        ".json", ".yaml", ".yml", ".xml", ".ini", ".conf", ".cfg", ".config",
        ".properties", ".toml", ".env", ".php", ".js", ".ts", ".py", ".rb",
        ".txt", ".bak", ".old", ".orig", ".save", ".swp", "~", ".sample",
        ".example", ".dist", ".template", ".inc", ".inc.php",
    ]
    cross(cfg_stems, cfg_ext)
    add(".env", ".env.local", ".env.dev", ".env.development", ".env.prod",
        ".env.production", ".env.staging", ".env.test", ".env.backup",
        ".env.bak", ".env.old", ".env.save", ".env.example", ".env.sample",
        ".env.dist", ".env.php", ".flaskenv", ".envrc",
        "web.config", "web.config.bak", "appsettings.json",
        "appsettings.Development.json", "appsettings.Production.json",
        "application.properties", "application.yml", "application.yaml",
        "application-dev.yml", "application-prod.yml", "bootstrap.yml",
        "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
        "wp-config.php.save", "wp-config.php.swp", "wp-config.php~",
        "wp-config.php.orig", "wp-config.php.txt", "wp-config-sample.php",
        "configuration.php", "configuration.php-dist", "configuration.php.bak",
        "config.php", "config.php.bak", "config.inc.php", "config.inc.php.bak",
        "settings.php", "settings.py", "local_settings.py", "secrets.py",
        "database.yml", "database.yml.bak", "secrets.yml", "credentials.yml",
        "parameters.yml", "parameters.ini", "config.ru", "sftp-config.json",
        "ftpconfig", "deployment-config.json", ".ftpconfig")
    add(".npmrc", ".yarnrc", ".pypirc", ".netrc", ".pgpass", ".my.cnf",
        ".dockercfg", ".docker/config.json", ".aws/credentials", ".aws/config",
        ".s3cfg", ".boto", ".kube/config", ".ssh/", ".ssh/id_rsa",
        ".ssh/id_dsa", ".ssh/id_ecdsa", ".ssh/id_ed25519",
        ".ssh/authorized_keys", ".ssh/known_hosts", ".ssh/config", ".gnupg/",
        ".bash_history", ".zsh_history", ".mysql_history", ".psql_history",
        ".rediscli_history", ".viminfo", ".dockerenv", ".terraform/",
        "terraform.tfstate", "terraform.tfstate.backup", ".terraform.lock.hcl",
        ".vault-token")
    key_stems = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "server",
                 "private", "privatekey", "key", "cert", "certificate", "ssl",
                 "tls", "localhost", "ca", "client", "domain", "star"]
    key_ext = [".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks",
               ".keystore", ".truststore", ".p7b", ".csr", ".ppk", ".asc",
               ".gpg", ".pgp"]
    cross(key_stems, key_ext)
    add("keystore", "keystore.jks", "truststore.jks", ".keystore",
        "secring.gpg", "privatekey.pem", "server.key", "server.pem",
        "cert.pem", "key.pem")

    # ── 3. Backups / archives / dumps (critical) ──────────────────────────────
    bk_stems = [
        "backup", "backups", "bak", "old", "new", "dump", "dumps", "db",
        "database", "data", "www", "web", "webroot", "site", "website",
        "htdocs", "html", "public", "public_html", "wwwroot", "app",
        "application", "source", "src", "code", "release", "archive",
        "archives", "full", "latest", "current", "daily", "weekly", "monthly",
        "export", "temp", "tmp", "upload", "files", "home", "root", "live",
        "copy", "test", "staging", "wordpress", "joomla", "drupal", "magento",
        "clients", "customer", "users", "admin", "store", "shop", "mysql",
        "sql",
    ]
    bk_ext = [
        ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz",
        ".rar", ".7z", ".gz", ".bz2", ".xz", ".bak", ".old", ".sql", ".sql.gz",
        ".sql.zip", ".sql.bak", ".dump", ".db", ".sqlite", ".sqlite3", ".mdb",
        ".bson", ".backup", ".swp", ".save", ".orig", "~",
    ]
    cross(bk_stems, bk_ext)
    add("dump.sql", "dump.sql.gz", "mysqldump.sql", "database.sql", "db.sql",
        "backup.sql", "data.sql", "users.sql", "schema.sql", "init.sql",
        "localhost.sql", "1.sql", "test.sql", "backup.tar.gz", "www.tar.gz",
        "html.tar.gz", "site.tar.gz", "public_html.tar.gz", "backup.zip",
        "www.zip", "web.zip", "site.zip", "wwwroot.zip", "htdocs.zip",
        "release.zip", "deploy.zip", "dist.zip", "app.zip", "source.zip",
        "www.rar", "backup.rar", "ROOT.war", "app.war", "application.war",
        "app.ear", "app.jar", ".DS_Store", "Thumbs.db", "desktop.ini")

    # ── 4. Admin / management panels (high) ───────────────────────────────────
    admin_core = [
        "admin", "administrator", "administration", "admins", "adm", "admln",
        "adminpanel", "admin-panel", "admin_panel", "admincp", "admin-console",
        "admin_console", "admin-area", "admin_area", "adminarea", "admin1",
        "admin2", "webadmin", "useradmin", "siteadmin", "sysadmin",
        "superadmin", "moderator", "manage", "manager", "management", "control",
        "controlpanel", "control-panel", "control_panel", "cp", "cpanel",
        "whm", "plesk", "directadmin", "cyberpanel", "virtualmin", "webmin",
        "ispconfig", "backend", "backoffice", "back-office", "console",
        "dashboard", "panel", "portal", "intranet", "extranet", "members",
        "memberarea", "staff", "root", "system", "webui", "web-console",
        "admin/login", "admin/index", "admin/dashboard", "admin/home",
        "admin/config", "admin/settings", "admin/users", "admin/user",
        "admin/console", "admin/api", "admin/db", "admin/database",
        "admin/backup", "admin/logs", "admin/log", "admin/reports",
        "admin/system", "admin/tools", "admin/plugins", "admin/modules",
        "admin/themes", "admin/files", "admin/upload",
        "administrator/index.php", "admin/login.php", "admin/login.html",
        "admin/index.php", "admin/admin.php",
    ]
    add(*admin_core)
    cross(["admin", "administrator", "login", "manager", "panel", "dashboard",
           "console", "cp", "members", "moderator"],
          ["", "/", ".php", ".html", ".asp", ".aspx", ".jsp", ".do",
           ".action", ".cgi"])

    # ── 5. Authentication surfaces (medium/high) ──────────────────────────────
    auth = [
        "login", "logon", "signin", "sign-in", "sign_in", "auth",
        "authenticate", "authentication", "oauth", "oauth2", "oauth/authorize",
        "oauth/token", "sso", "saml", "saml/metadata", "openid",
        "connect/authorize", "connect/token", "register", "registration",
        "signup", "sign-up", "sign_up", "logout", "signout", "sign-out",
        "logoff", "account", "accounts", "profile", "user", "users", "me",
        "whoami", "session", "sessions", "password", "passwd", "forgot",
        "forgot-password", "reset-password", "password-reset", "resetpassword",
        "change-password", "verify", "verification", "activate", "activation",
        "confirm", "2fa", "mfa", "otp", "token", "tokens", "refresh",
        "impersonate",
    ]
    add(*auth)
    cross(["login", "signin", "auth", "register", "logout", "account",
           "password"], [".php", ".html", ".asp", ".aspx", ".jsp"])

    # ── 6. API surfaces (high) ────────────────────────────────────────────────
    api_root = ["api", "apis", "rest", "restapi", "rest-api", "rpc", "jsonrpc",
                "grpc", "soap", "graphql", "graphiql", "graphql/console",
                "graphql-playground", "playground", "altair", "voyager",
                "api-docs", "apidocs", "api/docs", "api-doc", "docs/api",
                "swagger", "swagger-ui", "swagger-ui.html",
                "swagger-ui/index.html", "swagger/index.html", "swagger.json",
                "swagger.yaml", "swagger/v1/swagger.json", "v2/api-docs",
                "v3/api-docs", "openapi", "openapi.json", "openapi.yaml",
                "redoc", "redoc.html", "api-explorer", "postman", "wsdl",
                "services", "service", "ws", "websocket", "socket.io",
                "actuator", "management"]
    add(*api_root)
    vers = ["v1", "v2", "v3", "v4", "v5", "v1.0", "v2.0", "latest", "beta",
            "internal", "public", "private", "mobile"]
    for v in vers:
        add(v, f"{v}/", f"api/{v}", f"api/{v}/", f"{v}/api", f"rest/{v}")
    res = ["users", "user", "login", "auth", "token", "admin", "config",
           "health", "status", "ping", "version", "info", "me", "account",
           "accounts", "orders", "order", "products", "product", "items",
           "customers", "search", "query", "debug", "internal", "private",
           "keys", "key", "secret", "settings", "profile", "roles",
           "permissions", "upload", "files", "export", "import", "graphql",
           "swagger", "docs", "metrics"]
    for r in res:
        add(f"api/{r}", f"api/v1/{r}", f"api/v2/{r}", f"api/v3/{r}")

    # ── 7. Spring Boot Actuator / JMX / observability (high) ──────────────────
    act = ["health", "health/readiness", "health/liveness", "info", "env",
           "env/home", "beans", "metrics", "mappings", "configprops",
           "httptrace", "httpexchanges", "threaddump", "heapdump", "loggers",
           "shutdown", "caches", "conditions", "scheduledtasks", "sessions",
           "auditevents", "flyway", "liquibase", "prometheus", "metrics/jvm",
           "gateway/routes", "jolokia", "jolokia/list", "refresh", "restart",
           "pause", "resume", "features", "quartz", "startup"]
    for a in act:
        add(f"actuator/{a}", f"actuator/{a}/")
    add("actuator", "actuator/", "manage/health", "manage/env", "manage/info",
        "jolokia", "jolokia/list", "metrics", "trace", "dump", "beans", "env",
        "configprops", "mappings", "autoconfig", "loggers", "heapdump",
        "threaddump", "shutdown", "hystrix.stream", "prometheus")

    # ── 8. Cloud metadata / orchestration (high) ──────────────────────────────
    add("latest/meta-data/", "latest/meta-data/iam/security-credentials/",
        "latest/user-data", "latest/dynamic/instance-identity/document",
        "metadata", "metadata/", "metadata/v1/", "metadata/instance",
        "metadata/instance?api-version=2021-02-01", "computeMetadata/v1/",
        "computeMetadata/v1/instance/", "opc/v1/instance/",
        "metadata/identity/oauth2/token", ".well-known/",
        ".well-known/security.txt", "security.txt",
        ".well-known/openid-configuration", ".well-known/jwks.json",
        ".well-known/oauth-authorization-server",
        ".well-known/assetlinks.json",
        ".well-known/apple-app-site-association", "jwks.json", "jwks",
        "crossdomain.xml", "clientaccesspolicy.xml")

    # ── 9. Server / framework status & debug (medium/high) ────────────────────
    add("server-status", "server-info", "nginx_status", "status",
        "stub_status", "apc.php", "phpinfo.php", "phpinfo", "info.php",
        "test.php", "i.php", "php.php", "pi.php", "infophp.php", "temp.php",
        "x.php", "1.php", "php_info.php", "phpversion.php", "test.jsp",
        "test.aspx", "test.html", "elmah.axd", "trace.axd", "glimpse.axd",
        "webresource.axd", "scriptresource.axd", ".user.ini", "php.ini",
        "php5.ini", ".htaccess", ".htpasswd", ".htaccess.bak", ".htpasswd.bak",
        "web.xml", "server.xml", "context.xml", "applicationContext.xml",
        "struts.xml", "tiles.xml", "WEB-INF/web.xml", "WEB-INF/", "META-INF/",
        "META-INF/MANIFEST.MF", "META-INF/context.xml", "WEB-INF/classes/",
        "WEB-INF/lib/", "axis2/", "jmx-console/", "web-console/",
        "invoker/JMXInvokerServlet", "manager/html", "manager/status",
        "manager/text", "host-manager/html")

    # ── 10. Debug / profiling endpoints (medium) ──────────────────────────────
    add("debug", "debug.php", "debug/default/index", "debug/default/view",
        "_profiler", "_profiler/phpinfo", "app_dev.php", "_wdt", "telescope",
        "telescope/requests", "horizon", "horizon/api/stats", "clockwork",
        "__clockwork", "_debugbar", "debugbar", "_ignition/health-check",
        "_ignition/execute-solution", "debug/pprof/", "debug/pprof/heap",
        "debug/pprof/goroutine", "debug/vars", "__debug__", "_debug",
        "console", "rails/info", "rails/info/routes", "rails/info/properties",
        "sidekiq", "flower", "graphql/console", "dev", "development")

    # ── 11. CMS-specific (high) ───────────────────────────────────────────────
    add("wp-admin", "wp-admin/", "wp-admin/install.php", "wp-admin/upgrade.php",
        "wp-login.php", "wp-login", "wp-content", "wp-content/",
        "wp-content/debug.log", "wp-content/uploads/", "wp-content/plugins/",
        "wp-content/themes/", "wp-content/backup-db/", "wp-content/backups/",
        "wp-includes/", "wp-json", "wp-json/", "wp-json/wp/v2/users",
        "wp-json/wp/v2/posts", "xmlrpc.php", "wp-cron.php", "wp-trackback.php",
        "wp-signup.php", "wp-activate.php", "readme.html", "license.txt",
        "wp-config-sample.php", "wp-settings.php", "wp-load.php",
        "administrator/", "administrator/index.php",
        "administrator/manifests/files/joomla.xml", "configuration.php",
        "htaccess.txt", "web.config.txt", "joomla.xml",
        "language/en-GB/en-GB.xml", "administrator/components/",
        "user/login", "user/register", "user/password", "?q=user",
        "CHANGELOG.txt", "core/CHANGELOG.txt", "core/install.php",
        "install.php", "update.php", "sites/default/settings.php",
        "sites/default/files/", "sites/default/private/", "core/misc/drupal.js",
        "node/1", "admin/config", "downloader/", "app/etc/local.xml",
        "app/etc/env.php", "magento_version", "errors/local.xml",
        "RELEASE_NOTES.txt", "admin/dashboard", "rest/V1/", "rest/default/V1/",
        "static/version", "typo3/", "typo3conf/", "typo3conf/localconf.php",
        "ghost/", "umbraco/", "sitecore/", "craft/", "index.php/admin",
        "concrete/", "bitrix/", "bitrix/admin/", "fileadmin/", "sites/all/")

    # ── 12. DevOps / build / dependency manifests (medium) ────────────────────
    add("Dockerfile", "Dockerfile.dev", "Dockerfile.prod", "docker-compose.yml",
        "docker-compose.yaml", "docker-compose.override.yml", ".dockerignore",
        "Jenkinsfile", ".jenkins", ".travis.yml", ".circleci/config.yml",
        ".gitlab-ci.yml", ".github/workflows/", ".github/",
        "bitbucket-pipelines.yml", "azure-pipelines.yml", "cloudbuild.yaml",
        "buildspec.yml", "Makefile", "makefile", "Rakefile", "Gruntfile.js",
        "gulpfile.js", "Procfile", "package.json", "package-lock.json",
        "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bower.json",
        "composer.json", "composer.lock", "Gemfile", "Gemfile.lock",
        "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock",
        "pyproject.toml", "setup.py", "setup.cfg", "pom.xml", "build.gradle",
        "gradle.properties", "settings.gradle", "build.sbt", "go.mod", "go.sum",
        "Cargo.toml", "Cargo.lock", "mix.exs", "webpack.config.js",
        "vite.config.js", "next.config.js", "nuxt.config.js", "angular.json",
        ".babelrc", "tsconfig.json", "jsconfig.json", ".eslintrc",
        ".editorconfig", ".nvmrc", ".ruby-version", ".python-version",
        ".tool-versions")

    # ── 13. Logs (medium) ─────────────────────────────────────────────────────
    add("logs", "logs/", "log", "log/", "access.log", "access_log",
        "error.log", "error_log", "errors.log", "debug.log", "app.log",
        "application.log", "server.log", "apache.log", "nginx.log",
        "php_error.log", "php-error.log", "php_errors.log", "laravel.log",
        "storage/logs/laravel.log", "storage/logs/", "var/log/", "var/logs/",
        "logs/error.log", "logs/access.log", "npm-debug.log", "yarn-error.log",
        "catalina.out", "debug.txt", "errors.txt", "log.txt", "install.log",
        "sql.log", "audit.log", "security.log", "gunicorn.log", "uwsgi.log")

    # ── 14. Uploads / storage / common dirs (info/medium, trailing slash) ─────
    dirs = ["upload", "uploads", "file", "files", "media", "images", "image",
            "img", "photos", "pictures", "assets", "static", "public",
            "download", "downloads", "attachments", "attachment", "docs",
            "documents", "doc", "data", "tmp", "temp", "cache", "var",
            "storage", "private", "shared", "export", "import", "backup",
            "backups", "dist", "build", "out", "bin", "lib", "libs", "vendor",
            "node_modules", "includes", "include", "inc", "core", "system",
            "application", "app", "modules", "plugins", "themes", "templates",
            "components", "cgi-bin", "scripts", "js", "css", "fonts",
            "resources", "res", "content", "sites", "users", "home", "test",
            "tests", "demo", "example", "examples", "sample", "samples", "old",
            "new", "archive"]
    for d in dirs:
        add(f"{d}/", d)

    # ── 15. Monitoring / infra tools (high when exposed) ──────────────────────
    add("grafana", "grafana/", "grafana/login", "kibana",
        "kibana/app/kibana", "prometheus", "prometheus/graph", "alertmanager",
        "consul", "consul/ui/", "vault", "vault/ui/", "nomad", "nomad/ui/",
        "portainer", "portainer/", "rancher", "traefik", "traefik/dashboard/",
        "haproxy", "haproxy?stats", "stats", "server-stats", "netdata",
        "zabbix", "zabbix/", "nagios", "nagios/", "cacti", "cacti/", "munin",
        "munin/", "phpmyadmin", "phpmyadmin/", "phpMyAdmin", "pma", "pma/",
        "dbadmin", "mysql", "myadmin", "sqladmin", "sqlbuddy", "adminer",
        "adminer.php", "adminer/", "mysqladmin", "websql", "db", "database",
        "solr", "solr/", "solr/admin/", "solr/#/", "elasticsearch",
        "_cat/indices", "_cluster/health", "_search", "es", "kibana/",
        "jenkins", "jenkins/", "hudson", "teamcity", "bamboo", "sonar",
        "sonarqube", "nexus", "nexus/", "artifactory", "artifactory/",
        "gitlab", "gitlab/", "gitea", "gogs", "jupyter", "jupyter/tree",
        "notebook", "airflow", "airflow/", "flower", "rabbitmq", "kong",
        "harbor", "minio", "minio/", "argocd", "argo", "argo-cd", "spinnaker",
        "keycloak", "keycloak/", "auth/admin", "grafana/api/health", "druid",
        "superset", "metabase", "redash", "kong/status")

    # ── 16. Status / health / misc public (info; some filtered benign later) ──
    add("health", "healthz", "healthcheck", "health-check", "livez", "readyz",
        "ready", "readiness", "liveness", "ping", "pong", "alive", "up",
        "status", "_status", "statusz", "version", "_version", "ver", "build",
        "buildinfo", "build-info", "git-version", "commit", "revision",
        "_health", "heartbeat", "robots.txt", "sitemap.xml", "sitemap.xml.gz",
        "sitemap_index.xml", "humans.txt", "ads.txt", "app-ads.txt",
        "browserconfig.xml", "manifest.json", "manifest.webmanifest",
        "service-worker.js", "sw.js", "favicon.ico", "changelog", "CHANGELOG",
        "CHANGELOG.md", "CHANGELOG.txt", "readme", "README", "README.md",
        "readme.txt", "todo", "TODO", "TODO.txt", "notes.txt", "install",
        "install/", "installer", "setup", "setup.php", "setup/", "wizard",
        "maintenance", "upgrade", "migrate", "seed", "license", "LICENSE",
        "license.txt", "NOTICE", "VERSION", "INSTALL")

    # ── 17. Webshells / known-bad (critical if present) ───────────────────────
    add("shell", "shell.php", "shell.jsp", "shell.asp", "shell.aspx", "cmd",
        "cmd.php", "cmd.jsp", "exec.php", "eval.php", "backdoor.php", "c99.php",
        "c100.php", "r57.php", "b374k.php", "wso.php", "webshell.php", "up.php",
        "upload.php", "phpshell.php", "sh.php", "0.php", "a.php", "s.php",
        "x.php", "h.php", "indoxploit.php", "alfa.php", "mini.php")

    # ── 18. Misc sensitive / discovery (info/medium) ──────────────────────────
    add("cgi-bin/test.cgi", "cgi-bin/status", "server/", "feed", "rss", "atom",
        "feed.xml", "rss.xml", "cron", "cron.php", "crontab", "cronjob.php",
        "scheduler", "queue", "worker", "tasks", "task", "export.php",
        "import.php", "download.php", "file.php", "files.php", "view.php",
        "page.php", "index.php", "index.html", "home", "main", "default.aspx",
        "error", "errors", "404", "403", "500", "error.html", "404.html",
        "maintenance.html", "coming-soon", "phpunit", "phpunit.xml",
        "vendor/phpunit/phpunit/phpunit", "vendor/autoload.php",
        ".well-known/change-password", "app/etc/", "bootstrap/cache/",
        "artisan", "server.js", "app.js", "index.js", "main.js", "config.js",
        "env.js", "firebase.json", ".firebaserc", "apple-touch-icon.png")

    return list(_out)


def main() -> None:
    words = build()
    _OUT.parent.mkdir(parents=True, exist_ok=True)
    _OUT.write_text("\n".join(words) + "\n", encoding="utf-8")
    print(f"wrote {len(words)} unique paths to {_OUT}")


if __name__ == "__main__":
    main()
