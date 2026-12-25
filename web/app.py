"""Web interface for the Samba domain controller."""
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
import printers as printing
from directory import GROUP_TYPES, DirectoryError, explain
from dnszone import DEFAULT_TTL, TYPES as DNS_TYPES, DnsZone
from gpo import REG_TYPES, GroupPolicies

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
        REALM=os.environ["REALM"], DC_FQDN=os.environ["DC_FQDN"], DC_IP=os.environ.get("DC_IP", ""))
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
            log.info("%s: signed in from %s", user, request.remote_addr)
            return redirect(url_for("dashboard"))
        return render_template("login.html", username="")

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
                               gpos=GroupPolicies(g.d).all(), policy=g.d.password_policy())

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
    @app.get("/dns")
    def dns():
        items = DnsZone(g.d).all(query())
        return render_template("dns.html", items=[r for r in items if not r["system"]],
                               system=[r for r in items if r["system"]], q=query())

    @app.route("/dns/new", methods=["GET", "POST"], defaults={"rid": None})
    @app.route("/dns/<rid>", methods=["GET", "POST"])
    def dns_record(rid):
        zone, form = DnsZone(g.d), request.form
        record = zone.get(rid) if rid else None
        if request.method == "POST":
            if record and form.get("action") == "delete":
                done = attempt(N_("DNS record “%(name)s” deleted."), dns_label(record), zone.delete, record)
            elif record:
                done = attempt(N_("DNS record “%(name)s” saved."), dns_label(record | {"value": form.get("value", "")}), zone.save, record, form)
            else:
                label = dns_label({"fqdn": form.get("name", "").strip() or "@", "type": form.get("type", ""), "value": form.get("value", "")})
                done = attempt(N_("DNS record “%(name)s” created."), label, zone.create, form)
            if done:
                return redirect(url_for("dns"))
        values = form if form and form.get("action") != "delete" else record or {"type": "A", "ttl": DEFAULT_TTL}
        return render_template("dns_record.html", r=record, form=values, types=DNS_TYPES, zone=zone.name)

    def dns_label(record):
        value = record["value"].strip()
        return f"{record['fqdn']} {record['type']} {value[:60]}{'…' if len(value) > 60 else ''}"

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
        policies = GroupPolicies(g.d)
        if request.method == "POST":
            gid = attempt(N_("Policy “%(name)s” created."), request.form.get("name", ""), policies.create, request.form.get("name", ""))
            if gid:
                return redirect(url_for("gpo", gid=gid))
        return render_template("gpos.html", items=policies.all(), form=request.form)

    @app.route("/gpos/<gid>", methods=["GET", "POST"])
    def gpo(gid):
        policies = GroupPolicies(g.d)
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
        store = printing.Printers(GroupPolicies(g.d))
        return render_template("printers.html", items=store.all(), gpo=store.gpo, short=g.d.short)

    @app.route("/printers/new", methods=["GET", "POST"], defaults={"pid": None})
    @app.route("/printers/<pid>", methods=["GET", "POST"])
    def printer(pid):
        store = printing.Printers(GroupPolicies(g.d))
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
