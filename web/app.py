"""Web interface for the Samba domain controller."""
import ipaddress
import logging
import os
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

import ldb
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_babel import Babel, format_date, format_datetime, get_locale, gettext as _
from flask_wtf.csrf import CSRFError, CSRFProtect
from samba import NTSTATUSError
from werkzeug.middleware.proxy_fix import ProxyFix

import auth
import controllers
import printers as printing
from directory import GROUP_TYPES, DirectoryError, explain
from dnszone import DEFAULT_NUMBERS, DEFAULT_TTL, NUMBERS, DnsZone
from gpo import REG_TYPES, GroupPolicies
from mfa import SecondFactor

log = logging.getLogger("audit")
SAMBA_ERRORS = (DirectoryError, ldb.LdbError, NTSTATUSError, RuntimeError)
LANGUAGES = {"en": "English", "de": "Deutsch"}
LANGUAGE_COOKIE = "__Host-domainbox-lang"


def N_(message):
    """Marks a message for translation without translating it yet."""
    return message


def select_language():
    """The user's own choice first, then the browser setting, then English."""
    chosen = request.cookies.get(LANGUAGE_COOKIE)
    return chosen if chosen in LANGUAGES else request.accept_languages.best_match(LANGUAGES, "en")


def create_app(behind_proxy=False):
    logging.basicConfig(level=logging.INFO, format="[web] %(asctime)s %(message)s")
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=Path("/run/web/secret").read_text(encoding="ascii"),
        SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="__Host-domainbox", PERMANENT_SESSION_LIFETIME=timedelta(hours=10),
        MAX_CONTENT_LENGTH=1024 * 1024, WTF_CSRF_TIME_LIMIT=None,
        BABEL_DEFAULT_TIMEZONE=os.environ.get("TZ") or "UTC",
        REALM=os.environ["REALM"], DC_FQDN=os.environ["DC_FQDN"], DC_IP=os.environ.get("DC_IP", ""),
        MFA_REQUIRED=os.environ.get("WEB_MFA_REQUIRED", "").lower() == "true")
    if behind_proxy:  # only for the instance on the socket, where nginx always sets these headers
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
    CSRFProtect(app)
    Babel(app, locale_selector=select_language)

    @app.context_processor
    def language_context():
        return {"languages": LANGUAGES, "language": str(get_locale())}

    @app.template_filter("day")
    def day(value):
        return format_date(value, "medium") if value else "–"

    @app.template_filter("when")
    def when(value):
        return format_datetime(value, "medium") if value else "–"

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.before_request
    def require_login():
        if request.endpoint in ("login", "language", "static"):
            return None
        g.d = auth.open_session(session.get("sid"), session.get("user", ""))
        if g.d is None:
            auth.logout(session.pop("sid", None))
            session.pop("user", None)  # not clear(): that would invalidate the CSRF token of an open login page
            return redirect(url_for("login"))
        g.user = session["user"]
        return require_second_factor()

    def require_second_factor():
        """Checked on every request, so a session without second factor ends its access as soon as one is registered."""
        try:
            g.mfa = SecondFactor(g.d, g.d.guid_by_account(g.user))
        except (DirectoryError, ldb.LdbError) as exc:
            flash(failed(exc), "danger")
            auth.logout(session.pop("sid", None))
            return redirect(url_for("login"))
        if request.endpoint == "logout":
            return None
        if g.mfa.active and not session.get("mfa"):
            return None if request.endpoint == "verify" else redirect(url_for("verify"))
        if app.config["MFA_REQUIRED"] and not g.mfa.active and request.endpoint != "security":
            return redirect(url_for("security"))
        return None

    @app.errorhandler(CSRFError)
    def csrf_failed(_error):
        flash(_("The page was open for too long. Please try again."), "warning")
        return redirect(url_for("login"))

    @app.errorhandler(404)
    def not_found(_error):
        if "user" not in g:
            return redirect(url_for("login"))
        return render_template("error.html", message=_("This page does not exist.")), 404

    def failed(exc):
        if isinstance(exc, DirectoryError):
            return str(exc)
        log.warning("Error in %s %s: %s", request.method, request.path, exc)
        return explain(exc)

    @app.errorhandler(DirectoryError)
    @app.errorhandler(ldb.LdbError)
    @app.errorhandler(NTSTATUSError)
    def directory_failed(exc):
        return render_template("error.html", message=failed(exc)), 404 if isinstance(exc, DirectoryError) else 502

    def attempt(message, name, function, *args):
        """Runs a change, logs it in English and shows the translated result. Returns None on failure."""
        entry = message % {"name": name}
        try:
            result = function(*args)
        except SAMBA_ERRORS as exc:
            flash(failed(exc), "danger")
            log.info("%s: FAILED: %r", g.user, entry)
            return None
        log.info("%s: %r", g.user, entry)
        flash(_(message, name=name), "success")
        return result if result is not None else True

    def query():
        return request.args.get("q", "").strip()[:100]

    # --- Sign-in and language ----------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            name = request.form.get("username", "")
            try:
                sid, user = auth.login(name, request.form.get("password", ""), request.remote_addr)
            except auth.LoginError as exc:
                log.info("Sign-in rejected: %r from %s", name[:64], request.remote_addr)
                flash(str(exc), "danger")
                return render_template("login.html", username=name), 401
            auth.logout(session.get("sid"))
            session.clear()
            session.update(sid=sid, user=user)
            log.info("%s: password accepted from %s", user, request.remote_addr)
            return redirect(url_for("dashboard"))  # or to the second step, see require_second_factor()
        return render_template("login.html", username="")

    @app.route("/login/verify", methods=["GET", "POST"])
    def verify():
        if session.get("mfa") or not g.mfa.active:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("verify.html")
        if auth.second_factor_blocked(g.user):
            flash(_("Too many failed attempts. Please try again in 5 minutes."), "danger")
            return render_template("verify.html"), 429
        method = g.mfa.verify(request.form.get("code", ""))
        auth.second_factor_result(g.user, bool(method))
        if not method:
            log.info("%s: second factor rejected from %s", g.user, request.remote_addr)
            flash(_("The code is incorrect or was already used."), "danger")
            return render_template("verify.html"), 401
        session["mfa"] = True
        log.info("%s: second factor accepted from %s (%s)", g.user, request.remote_addr, method)
        if method == "recovery code":
            flash(_("You used a recovery code. Codes left: %(count)s.", count=g.mfa.recovery_codes_left), "warning")
            return redirect(url_for("security"))
        return redirect(url_for("dashboard"))

    @app.post("/logout")
    def logout():
        auth.logout(session.get("sid"))
        session.clear()
        return redirect(url_for("login"))

    @app.get("/language/<code>")
    def language(code):
        if code not in LANGUAGES:
            abort(404)
        # Return to the same page, but never to another site
        origin = urlsplit(request.referrer or "")
        target = url_for("dashboard")
        if origin.netloc == request.host and origin.path.startswith("/") and not origin.path.startswith("//"):
            target = origin.path + (f"?{origin.query}" if origin.query else "")
        response = redirect(target)
        response.set_cookie(LANGUAGE_COOKIE, code, max_age=365 * 86400, secure=True, httponly=True, samesite="Lax")
        return response

    @app.get("/")
    def dashboard():
        users, computers = g.d.users(), g.d.computers()
        return render_template("dashboard.html", users=users, clients=[c for c in computers if not c["is_dc"]],
                               locked=[u for u in users if u["locked"]],
                               groups=[x for x in g.d.groups() if not x["critical"]],
                               gpos=GroupPolicies(g.d).all(), dcs=controllers.overview(), policy=g.d.password_policy())

    def group_policies():
        """Group policies of the main DC. If it is down, this DC shows its own copy, but cannot change it."""
        directory = controllers.policy_directory(g.d)
        if directory:
            return GroupPolicies(directory)
        g.main_dc_offline = True
        if request.method == "POST":  # the notice in base.html explains why nothing was saved
            abort(redirect(request.url))
        return GroupPolicies(g.d)

    # --- Users -------------------------------------------------------------------
    @app.get("/users")
    def users():
        return render_template("users.html", items=g.d.users(query()), q=query())

    @app.route("/users/new", methods=["GET", "POST"])
    def user_new():
        if request.method == "POST":
            if request.form.get("password") != request.form.get("password2"):
                flash(_("The two passwords do not match."), "danger")
            else:
                guid = attempt(N_("User “%(name)s” created."), request.form.get("account", ""), g.d.create_user, request.form)
                if guid:
                    return redirect(url_for("user", guid=guid))
        return render_template("user_new.html", form=request.form, containers=g.d.containers())

    @app.route("/users/<guid>", methods=["GET", "POST"])
    def user(guid):
        msg, data = g.d.user(guid)
        if request.method == "GET":
            return render_template("user.html", u=data, containers=g.d.containers(),
                                   groups=[x["account"] for x in g.d.groups()])
        name, form = data["account"], request.form
        action = form.get("action")
        back = redirect(url_for("user", guid=guid))
        if action == "save":
            attempt(N_("User “%(name)s” saved."), name, g.d.update_user, msg, form)
        elif action == "password":
            if form.get("password") != form.get("password2"):
                flash(_("The two passwords do not match."), "danger")
            else:
                attempt(N_("Password of “%(name)s” set."), name, g.d.set_password, msg, form.get("password", ""), bool(form.get("must_change")))
        elif action == "unlock":
            attempt(N_("User “%(name)s” unlocked."), name, g.d.unlock, msg)
        elif action == "enable":
            attempt(N_("User “%(name)s” enabled."), name, g.d.set_enabled, msg, True)
        elif action == "disable":
            attempt(N_("User “%(name)s” disabled."), name, g.d.set_enabled, msg, False)
        elif action == "move":
            attempt(N_("User “%(name)s” moved."), name, g.d.move, msg, form.get("parent", ""))
        elif action == "join":
            attempt(N_("Added to group: %(name)s."), f"{name} → {form.get('group', '')}", join, form.get("group", ""), name)
        elif action == "leave":
            group_msg, group_data = g.d.group(form.get("group", ""))
            attempt(N_("Removed from group: %(name)s."), f"{name} → {group_data['account']}", g.d.remove_member, group_msg, guid)
        elif action == "delete":
            if attempt(N_("User “%(name)s” deleted."), name, g.d.delete, msg):
                back = redirect(url_for("users"))
        else:
            abort(400)
        return back

    def join(group_name, account):
        guid = next((x["guid"] for x in g.d.groups() if x["account"].lower() == group_name.strip().lower()), None)
        if not guid:
            raise DirectoryError(_("The group “%(name)s” does not exist.", name=group_name))
        g.d.add_member(g.d.group(guid)[0], account)

    # --- Groups ------------------------------------------------------------------
    @app.route("/groups", methods=["GET", "POST"])
    def groups():
        if request.method == "POST":
            guid = attempt(N_("Group “%(name)s” created."), request.form.get("name", ""), g.d.create_group, request.form)
            if guid:
                return redirect(url_for("group", guid=guid))
        return render_template("groups.html", items=g.d.groups(query()), q=query(), form=request.form,
                               types=GROUP_TYPES, containers=g.d.containers())

    @app.route("/groups/<guid>", methods=["GET", "POST"])
    def group(guid):
        msg, data = g.d.group(guid)
        if request.method == "GET":
            accounts = [(u["account"], u["name"]) for u in g.d.users()] + [(x["account"], _("Group")) for x in g.d.groups()]
            return render_template("group.html", x=data, accounts=accounts, containers=g.d.containers())
        name, form, action = data["account"], request.form, request.form.get("action")
        if action == "add":
            attempt(N_("Added to group: %(name)s."), f"{form.get('account', '')} → {name}", g.d.add_member, msg, form.get("account", ""))
        elif action == "remove":
            member = next((m["account"] for m in data["members"] if m["guid"] == form.get("member")), "?")
            attempt(N_("Removed from group: %(name)s."), f"{member} → {name}", g.d.remove_member, msg, form.get("member", ""))
        elif action == "save":
            attempt(N_("Group “%(name)s” saved."), name, g.d.modify, msg.dn, {"description": form.get("description", "").strip()})
        elif action == "move":
            attempt(N_("Group “%(name)s” moved."), name, g.d.move, msg, form.get("parent", ""))
        elif action == "delete":
            if attempt(N_("Group “%(name)s” deleted."), name, g.d.delete, msg):
                return redirect(url_for("groups"))
        else:
            abort(400)
        return redirect(url_for("group", guid=guid))

    # --- Computers ---------------------------------------------------------------
    @app.route("/computers", methods=["GET", "POST"])
    def computers():
        if request.method == "POST":
            guid = attempt(N_("Computer “%(name)s” created."), request.form.get("name", "").upper(), g.d.create_computer, request.form)
            if guid:
                return redirect(url_for("computer", guid=guid))
        return render_template("computers.html", items=g.d.computers(query()), q=query(), form=request.form, containers=g.d.containers())

    @app.route("/computers/<guid>", methods=["GET", "POST"])
    def computer(guid):
        msg, data = g.d.computer(guid)
        if request.method == "GET":
            return render_template("computer.html", c=data, containers=g.d.containers())
        name, form, action = data["name"], request.form, request.form.get("action")
        if action == "save":
            attempt(N_("Computer “%(name)s” saved."), name, g.d.modify, msg.dn, {"description": form.get("description", "").strip()})
        elif data["is_dc"]:
            flash(_("The domain controller cannot be changed here."), "danger")
        elif action == "move":
            attempt(N_("Computer “%(name)s” moved."), name, g.d.move, msg, form.get("parent", ""))
        elif action == "enable":
            attempt(N_("Computer “%(name)s” enabled."), name, g.d.set_enabled, msg, True)
        elif action == "disable":
            attempt(N_("Computer “%(name)s” disabled."), name, g.d.set_enabled, msg, False)
        elif action == "delete":
            if attempt(N_("Computer “%(name)s” deleted."), name, g.d.delete, msg):
                return redirect(url_for("computers"))
        else:
            abort(400)
        return redirect(url_for("computer", guid=guid))

    # --- DNS ---------------------------------------------------------------------
    def dns_zone():
        """The zone from ?zone=, without it the zone of the domain."""
        return DnsZone(g.d, request.args.get("zone"))

    def dns_url(endpoint, zone, **values):
        return url_for(endpoint, zone=None if zone.is_domain else zone.name, **values)

    def dns_label(name, kind, value):
        return f"{name} {kind} {value[:60]}{'…' if len(value) > 60 else ''}"

    @app.route("/dns", methods=["GET", "POST"])
    def dns():
        zone, form = dns_zone(), request.form
        if request.method == "POST":
            if form.get("action") == "delete-zone":
                if attempt(N_("DNS zone “%(name)s” deleted."), zone.name, zone.delete_zone):
                    return redirect(url_for("dns"))
                return redirect(dns_url("dns", zone))
            network = form.get("network", "").strip()
            name = attempt(N_("DNS zone for “%(name)s” created."), network, zone.create_reverse_zone, network)
            if name:
                return redirect(url_for("dns", zone=name))
        else:
            network = str(ipaddress.ip_network(f"{app.config['DC_IP']}/24", strict=False)) if app.config["DC_IP"] else ""
        items = zone.all(query())
        return render_template("dns.html", items=[r for r in items if not r["system"]], system=[r for r in items if r["system"]],
                               q=query(), zone=zone, zones=zone.zones(), network=network, dns_url=dns_url)

    @app.route("/dns/new", methods=["GET", "POST"], defaults={"rid": None})
    @app.route("/dns/<rid>", methods=["GET", "POST"])
    def dns_record(rid):
        zone, form = dns_zone(), request.form
        record = zone.get(rid) if rid else None
        values = DEFAULT_NUMBERS | {"type": zone.types[0], "ttl": DEFAULT_TTL}
        if record:
            values |= record | {"value": record["target"]}
        if request.method == "POST":
            if record and form.get("action") == "delete":
                label = dns_label(record["label"], record["type"], record["value"])
                done = attempt(N_("DNS record “%(name)s” deleted."), label, zone.delete, record)
            else:
                values |= form.to_dict()
                kind = record["type"] if record else form.get("type", "")
                name = record["label"] if record else form.get("name", "").strip() or "@"
                label = dns_label(name, kind, " ".join([*(form.get(n, "") for n in NUMBERS.get(kind, ())), form.get("value", "").strip()]))
                if record:
                    done = attempt(N_("DNS record “%(name)s” saved."), label, zone.save, record, form)
                else:
                    done = attempt(N_("DNS record “%(name)s” created."), label, zone.create, form)
            if done:
                return redirect(dns_url("dns", zone))
        return render_template("dns_record.html", r=record, form=values, zone=zone, dns_url=dns_url)

    # --- Organizational units ----------------------------------------------------
    @app.route("/ous", methods=["GET", "POST"])
    def ous():
        form = request.form
        if request.method == "POST":
            if form.get("action") == "delete":
                ou = g.d.by_guid(form.get("guid", ""), "(objectClass=organizationalUnit)", [])
                attempt(N_("Organizational unit “%(name)s” deleted."), str(ou["name"][0]), g.d.delete, ou)
                return redirect(url_for("ous"))
            if attempt(N_("Organizational unit “%(name)s” created."), form.get("name", ""), g.d.create_ou,
                       form.get("name", ""), form.get("parent", ""), form.get("description", "").strip()):
                return redirect(url_for("ous"))
        return render_template("ous.html", items=g.d.ous(), form=form, base=g.d.base)

    # --- Group policies ----------------------------------------------------------
    @app.route("/gpos", methods=["GET", "POST"])
    def gpos():
        policies = group_policies()
        if request.method == "POST":
            gid = attempt(N_("Policy “%(name)s” created."), request.form.get("name", ""), policies.create, request.form.get("name", ""))
            if gid:
                return redirect(url_for("gpo", gid=gid))
        return render_template("gpos.html", items=policies.all(), form=request.form)

    @app.route("/gpos/<gid>", methods=["GET", "POST"])
    def gpo(gid):
        policies = group_policies()
        item = policies.get(gid)
        side = request.values.get("side", "machine")
        if side not in ("machine", "user"):
            abort(404)
        if request.method == "GET":
            rows, extra = policies.files(item).settings(side)
            categories = {}
            for policy, value in rows:
                categories.setdefault(str(policy.category), []).append((policy, value))
            return render_template("gpo.html", x=item, side=side, categories=categories, extra=extra,
                                   targets=policies.targets(), types=REG_TYPES, printer_gpo=printing.GPO_NAME)
        name, form, action = item["name"], request.form, request.form.get("action")
        if action == "settings":
            attempt(N_("Settings of “%(name)s” saved."), name, policies.files(item).save_settings, side, form)
        elif action == "value":
            attempt(N_("Registry value set in “%(name)s”."), name, policies.files(item).set_value, side, form)
        elif action == "remove-value":
            attempt(N_("Registry value removed from “%(name)s”."), name, policies.files(item).remove_value, side, form.get("key", ""), form.get("name", ""))
        elif action == "link":
            attempt(N_("Policy “%(name)s” linked."), name, policies.link, item, form.get("target", ""), bool(form.get("enforced")))
        elif action == "unlink":
            attempt(N_("Link of policy “%(name)s” removed."), name, policies.unlink, item, form.get("target", ""))
        elif action == "enable":
            attempt(N_("Policy “%(name)s” enabled."), name, policies.set_enabled, item, True)
        elif action == "disable":
            attempt(N_("Policy “%(name)s” disabled."), name, policies.set_enabled, item, False)
        elif action == "delete":
            if attempt(N_("Policy “%(name)s” deleted."), name, policies.delete, item):
                return redirect(url_for("gpos"))
        else:
            abort(400)
        return redirect(url_for("gpo", gid=gid, side=side))

    # --- Printers ----------------------------------------------------------------
    @app.get("/printers")
    def printers():
        store = printing.Printers(group_policies())
        return render_template("printers.html", items=store.all(), gpo=store.gpo, short=g.d.short)

    @app.route("/printers/new", methods=["GET", "POST"], defaults={"pid": None})
    @app.route("/printers/<pid>", methods=["GET", "POST"])
    def printer(pid):
        store = printing.Printers(group_policies())
        current = store.get(pid) if pid else {"type": "ipp", "targets": []}
        if request.method == "POST":
            if pid and request.form.get("action") == "delete":
                if attempt(N_("Printer “%(name)s” removed."), current["name"], store.delete, pid):
                    return redirect(url_for("printers"))
            else:
                targets = request.form.getlist("targets")
                if attempt(N_("Printer “%(name)s” saved."), request.form.get("name", ""), store.save, pid, request.form, targets):
                    return redirect(url_for("printers"))
                current = request.form.to_dict() | {"targets": targets}
        return render_template("printer.html", p=current, pid=pid, ous=g.d.ous(), short=g.d.short)

    # --- Password policy ---------------------------------------------------------
    @app.route("/password-policy", methods=["GET", "POST"])
    def password_policy():
        if request.method == "POST":
            attempt(N_("Password policy saved."), "", g.d.set_password_policy, request.form)
            return redirect(url_for("password_policy"))
        return render_template("password_policy.html", p=g.d.password_policy())

    return app
