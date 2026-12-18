import datetime
import io
import logging

from django.contrib import admin
from django.http import HttpResponse, HttpResponseForbidden, FileResponse
from django.middleware.csrf import get_token
from django.urls import path
from django.utils.html import escape

from vaptfix.mongo_client import MongoContext
from .models import VulnerabilityLookupView

logger = logging.getLogger(__name__)

VULN_CARD_COLLECTION = "vulnerability_cards"
# Separate from vulnerability_cards (which is always tied to a real
# report_id/host_name) — this is a standalone admin lookup with neither,
# so it gets its own collection instead of writing synthetic report_id
# values into the real per-report data model.
LOOKUP_CACHE_COLLECTION = "superadmin_vuln_lookups"


def _is_super_admin(request):
    return bool(request.user and request.user.is_authenticated and request.user.is_superuser)


def get_base_html(title, breadcrumbs, content, user_email):
    """Generate base HTML template matching the rest of the Super Admin panel."""
    return f'''
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title} | Django site admin</title>
        <style>
            * {{ box-sizing: border-box; }}
            body {{
                font-family: "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
                margin: 0;
                padding: 0;
                background: #f5f7fa;
                color: #333;
            }}
            #header {{
                background: linear-gradient(135deg, #417690 0%, #2c5364 100%);
                color: #fff;
                padding: 15px 40px;
                display: flex;
                justify-content: space-between;
                align-items: center;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            }}
            #header h1 {{ margin: 0; font-size: 20px; font-weight: 500; }}
            #header a {{ color: #fff; text-decoration: none; }}
            #user-tools {{ font-size: 13px; opacity: 0.9; }}
            #user-tools a {{ color: #fff; margin-left: 15px; text-decoration: underline; }}
            .breadcrumbs {{
                background: #79aec8;
                padding: 12px 40px;
                font-size: 13px;
                color: rgba(255,255,255,0.8);
            }}
            .breadcrumbs a {{ color: #fff; text-decoration: none; }}
            .breadcrumbs a:hover {{ text-decoration: underline; }}
            #content {{ padding: 25px 40px; max-width: 1100px; }}
            #content h1 {{ font-size: 24px; color: #2c3e50; margin: 0 0 25px 0; font-weight: 600; }}

            .lookup-form {{
                background: #fff;
                padding: 25px 30px;
                border-radius: 8px;
                box-shadow: 0 2px 8px rgba(0,0,0,0.08);
                margin-bottom: 25px;
            }}
            .lookup-form label {{
                display: block;
                font-size: 13px;
                font-weight: 600;
                color: #2c3e50;
                margin: 14px 0 6px 0;
            }}
            .lookup-form input[type=text], .lookup-form textarea, .lookup-form select {{
                width: 100%;
                padding: 10px 12px;
                border: 1px solid #d0d7de;
                border-radius: 5px;
                font-size: 14px;
                font-family: inherit;
            }}
            .lookup-form textarea {{ min-height: 70px; resize: vertical; }}
            .lookup-form .hint {{ font-size: 12px; color: #7f8c8d; margin-top: 4px; }}
            .btn-generate {{
                margin-top: 18px;
                padding: 10px 24px;
                background: #417690;
                color: #fff;
                border: none;
                border-radius: 5px;
                font-size: 14px;
                font-weight: 600;
                cursor: pointer;
            }}
            .btn-generate:hover {{ background: #2c5364; }}

            .result-box {{
                background: #fff;
                padding: 25px 30px;
                border-radius: 8px;
                box-shadow: 0 2px 8px rgba(0,0,0,0.08);
                margin-bottom: 25px;
            }}
            .badge {{
                display: inline-block;
                padding: 3px 10px;
                border-radius: 12px;
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }}
            .badge.cache {{ background: #e8f5e9; color: #2e7d32; }}
            .badge.existing {{ background: #e3f2fd; color: #1565c0; }}
            .badge.generated {{ background: #fff3e0; color: #e65100; }}
            .badge.error {{ background: #ffebee; color: #c62828; }}

            .download-row {{ float: right; display: flex; gap: 10px; }}
            .btn-download {{
                display: inline-block;
                padding: 7px 16px;
                background: #2c5364;
                color: #fff;
                text-decoration: none;
                border-radius: 5px;
                font-size: 12px;
                font-weight: 600;
            }}
            .btn-download:hover {{ background: #1b3542; }}

            .card-fields {{
                display: grid;
                grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
                gap: 10px;
                margin: 16px 0;
            }}
            .card-field {{
                background: #fafbfc;
                border: 1px solid #ecf0f1;
                border-radius: 6px;
                padding: 10px 12px;
            }}
            .card-field .k {{ font-size: 11px; color: #7f8c8d; text-transform: uppercase; letter-spacing: 0.5px; }}
            .card-field .v {{ font-size: 13px; color: #2c3e50; margin-top: 3px; word-break: break-word; }}

            .step {{
                border: 1px solid #ecf0f1;
                border-radius: 8px;
                margin-bottom: 14px;
                overflow: hidden;
            }}
            .step-head {{
                background: #34495e;
                color: #fff;
                padding: 10px 16px;
                font-size: 14px;
                font-weight: 600;
            }}
            .step-body {{ padding: 14px 16px; }}
            .step-body p {{ margin: 0 0 10px 0; font-size: 13px; color: #555; }}
            .cmd-block {{ background: #2c3e50; border-radius: 6px; margin-bottom: 10px; overflow: hidden; }}
            .cmd-label {{
                background: #22313f;
                color: #9fb3c8;
                font-size: 11px;
                padding: 6px 12px;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }}
            .cmd-block pre {{
                margin: 0;
                padding: 12px;
                color: #e8f0f7;
                font-size: 12.5px;
                white-space: pre-wrap;
                word-break: break-word;
                font-family: "Consolas", "Courier New", monospace;
            }}
            .cmd-meta {{ font-size: 12px; color: #7f8c8d; margin-top: 4px; }}

            .analysis-list {{ margin: 0; padding-left: 18px; font-size: 13px; color: #444; }}
            .analysis-list li {{ margin-bottom: 6px; }}

            .empty-state {{ padding: 30px 20px; text-align: center; color: #7f8c8d; }}
        </style>
    </head>
    <body>
        <div id="header">
            <h1><a href="/admin/">Django Administration</a></h1>
            <div id="user-tools">Welcome, <strong>{user_email}</strong> <a href="/admin/logout/">Log out</a></div>
        </div>
        <div class="breadcrumbs">{breadcrumbs}</div>
        <div id="content">{content}</div>
    </body>
    </html>
    '''


def _lookup_cached(db, normalized_name):
    """Check our own ad-hoc lookup cache first (fastest, free)."""
    return db[LOOKUP_CACHE_COLLECTION].find_one({"name_normalized": normalized_name})


def _lookup_existing_card(db, vulnerability_name):
    """Fall back to a real, already-generated card from any report (free, no LLM call)."""
    import re as _re
    escaped = _re.escape(vulnerability_name.strip())
    return db[VULN_CARD_COLLECTION].find_one(
        {"vulnerability_name": {"$regex": f"^{escaped}$", "$options": "i"}}
    )


def _lookup_by_name(db, vulnerability_name):
    """Shared by the download views — only reads what's already saved
    (cache or a real card), never triggers a fresh AI generation. By the
    time someone clicks Download, the lookup above has already run."""
    normalized = (vulnerability_name or "").strip().lower()
    doc = _lookup_cached(db, normalized)
    if not doc:
        doc = _lookup_existing_card(db, vulnerability_name)
    return doc


def _generate_fresh(vulnerability_name, description, operating_system):
    """Call the existing MitigationGenerationTool engine directly — no report_id needed."""
    from upload_report.mitigation_tool import MitigationGenerationTool

    tool = MitigationGenerationTool()
    return tool._run(
        plugin_name=vulnerability_name,
        description=description or vulnerability_name,
        plugin_output="",
        report_id="",
        host_name="",
        operating_system=operating_system or "",
        # Automation-script generation is a paid add-on tied to a specific
        # admin's plan elsewhere in the app — this ad-hoc Super Admin
        # lookup has no admin/plan context, so it's skipped here (also
        # keeps the call faster, since it's one fewer agent/LLM round trip).
        run_automation=False,
    )


def _card_fields_html(doc):
    fields = [
        ("Assigned Team", doc.get("assigned_team")),
        ("Resource ID", doc.get("resource_id")),
        ("Vulnerability Type", doc.get("vulnerability_type")),
        ("Vendor Fix Available", doc.get("vendor_fix_available")),
        ("Vendor Advisory", doc.get("vendor_advisory")),
        ("Reference URL", doc.get("reference_url")),
        ("Steps To Fix", doc.get("steps_to_fix_count")),
        ("Affected Packages", doc.get("affected_packages")),
    ]
    cells = ""
    for label, value in fields:
        if value in (None, "", []):
            continue
        cells += f'<div class="card-field"><div class="k">{escape(label)}</div><div class="v">{escape(str(value))}</div></div>'
    if not cells:
        return ""
    return f'<div class="card-fields">{cells}</div>'


def _command_text(commands):
    """`commands` can be a plain string, or a list of strings (seen on
    MitigationGenerationTool's own commands_for_action shape) — normalize
    either to one displayable block."""
    if isinstance(commands, list):
        return "\n".join(str(c) for c in commands)
    return str(commands or "")


def _steps_html(mitigation_table):
    if not mitigation_table:
        return '<div class="empty-state">No step-by-step commands were returned for this vulnerability.</div>'

    out = ""
    for i, row in enumerate(mitigation_table, start=1):
        # task_name is the short step title ("Remove TLS 1.0 Protocol");
        # action is a LOCATE/REMOVE/REPLACE/WHERE breakdown paragraph, not
        # a title — only fall back to it for the heading if no task_name.
        step_label = escape(row.get("task_name") or row.get("action") or f"Step {i}")
        step_no = escape(row.get("step_no") or str(i))
        out += f'<div class="step"><div class="step-head">Step {step_no} — {step_label}</div><div class="step-body">'

        action_text = row.get("action")
        if action_text and row.get("task_name"):
            out += f'<p>{escape(action_text).replace(chr(10), "<br>")}</p>'

        blocks = row.get("command_blocks") or []
        cmds_for_action = row.get("commands_for_action")

        if blocks:
            # Older shape (GenerateVulnerabilityCardView's parser): each
            # block already carries its own where_to_run_label/verification_check.
            for b in blocks:
                label = escape(b.get("label") or "Commands")
                out += f'''
                    <div class="cmd-block">
                        <div class="cmd-label">{label} &middot; {escape(b.get("where_to_run_label", ""))}</div>
                        <pre>{escape(_command_text(b.get("commands", "")))}</pre>
                    </div>
                    <div class="cmd-meta">Verify: {escape(b.get("verification_check", ""))}</div>
                '''
        elif isinstance(cmds_for_action, list):
            # MitigationGenerationTool's own shape (what this ad-hoc
            # lookup actually generates): commands_for_action is itself a
            # list of {"label": ..., "commands": [...]} dicts, with
            # where_to_run_label/verification_check living on the ROW
            # instead of per-block.
            for block in cmds_for_action:
                if not isinstance(block, dict):
                    out += f'<div class="cmd-block"><pre>{escape(str(block))}</pre></div>'
                    continue
                label = escape(block.get("label") or "Commands")
                out += f'''
                    <div class="cmd-block">
                        <div class="cmd-label">{label} &middot; {escape(row.get("where_to_run_label", ""))}</div>
                        <pre>{escape(_command_text(block.get("commands", "")))}</pre>
                    </div>
                '''
            if row.get("verification_check"):
                out += f'<div class="cmd-meta">Verify: {escape(row.get("verification_check"))}</div>'
        elif cmds_for_action:
            out += f'<div class="cmd-block"><pre>{escape(_command_text(cmds_for_action))}</pre></div>'

        out += '</div></div>'
    return out


def _analysis_html(contextual_analysis):
    if not contextual_analysis:
        return ""
    items = "".join(f"<li>{escape(a)}</li>" for a in contextual_analysis)
    return f'<h2 style="font-size:16px;margin:20px 0 10px 0;">Contextual Analysis</h2><ul class="analysis-list">{items}</ul>'


def _result_html(doc, source):
    badge_map = {
        "cache": ("CACHE", "cache"),
        "existing": ("FROM EXISTING SCAN", "existing"),
        "generated": ("GENERATED NOW BY AI", "generated"),
    }
    badge_text, badge_cls = badge_map.get(source, ("", ""))
    name = escape(doc.get("vulnerability_name", ""))
    from urllib.parse import quote
    name_q = quote(doc.get("vulnerability_name", ""))

    html = f'''
        <div class="result-box">
            <span class="badge {badge_cls}">{badge_text}</span>
            <div class="download-row">
                <a class="btn-download" href="download/pdf/?name={name_q}">Download as PDF</a>
                <a class="btn-download" href="download/excel/?name={name_q}">Download as Excel</a>
            </div>
            <h1 style="margin-top:10px;">{name}</h1>
            {_card_fields_html(doc)}
            <h2 style="font-size:16px;margin:20px 0 10px 0;">Mitigation Steps</h2>
            {_steps_html(doc.get("mitigation_table") or [])}
            {_analysis_html(doc.get("contextual_analysis") or [])}
        </div>
    '''
    return html


def _pdf_html(doc):
    """Standalone, print-friendly HTML document for WeasyPrint — same
    content as _result_html but with its own full page (no admin chrome,
    no badge, a proper title block + footer instead)."""
    name = escape(doc.get("vulnerability_name", ""))
    generated = doc.get("generated_at") or doc.get("created_at")
    generated_str = str(generated)[:19].replace("T", " ") if generated else ""

    return f'''
    <!DOCTYPE html>
    <html>
    <head>
    <meta charset="utf-8">
    <style>
        @page {{ size: A4; margin: 2cm; }}
        * {{ box-sizing: border-box; }}
        body {{ font-family: "Segoe UI", Arial, sans-serif; color: #2c3e50; font-size: 11pt; }}
        .doc-header {{
            border-bottom: 3px solid #417690;
            padding-bottom: 14px;
            margin-bottom: 20px;
        }}
        .doc-header .brand {{ font-size: 13pt; font-weight: 700; color: #417690; letter-spacing: 1px; }}
        .doc-header h1 {{ font-size: 19pt; margin: 8px 0 4px 0; }}
        .doc-header .meta {{ font-size: 9pt; color: #7f8c8d; }}
        {_shared_css()}
        .step {{ page-break-inside: avoid; }}
        .doc-footer {{
            margin-top: 30px;
            padding-top: 10px;
            border-top: 1px solid #ecf0f1;
            font-size: 8.5pt;
            color: #95a5a6;
            text-align: center;
        }}
    </style>
    </head>
    <body>
        <div class="doc-header">
            <div class="brand">VAPTFIX</div>
            <h1>{name}</h1>
            <div class="meta">Mitigation Report {"&middot; Generated " + escape(generated_str) if generated_str else ""}</div>
        </div>
        {_card_fields_html(doc)}
        <h2 style="font-size:14pt;margin:20px 0 10px 0;">Mitigation Steps</h2>
        {_steps_html(doc.get("mitigation_table") or [])}
        {_analysis_html(doc.get("contextual_analysis") or [])}
        <div class="doc-footer">Confidential &mdash; VAPTFIX &middot; Generated for internal remediation use only</div>
    </body>
    </html>
    '''


def _shared_css():
    """The handful of result-box/step/card-field rules _pdf_html also
    needs, pulled out so they're not duplicated against get_base_html's
    copy of the same classes."""
    return '''
        .card-fields {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
            gap: 8px;
            margin: 14px 0;
        }
        .card-field { background: #fafbfc; border: 1px solid #ecf0f1; border-radius: 6px; padding: 8px 10px; }
        .card-field .k { font-size: 8.5pt; color: #7f8c8d; text-transform: uppercase; letter-spacing: 0.5px; }
        .card-field .v { font-size: 10pt; color: #2c3e50; margin-top: 2px; word-break: break-word; }

        .step { border: 1px solid #ecf0f1; border-radius: 6px; margin-bottom: 10px; overflow: hidden; }
        .step-head { background: #34495e; color: #fff; padding: 7px 12px; font-size: 10.5pt; font-weight: 600; }
        .step-body { padding: 10px 12px; }
        .step-body p { margin: 0 0 8px 0; font-size: 9.5pt; color: #555; }
        .cmd-block { background: #2c3e50; border-radius: 5px; margin-bottom: 8px; overflow: hidden; }
        .cmd-label { background: #22313f; color: #9fb3c8; font-size: 8pt; padding: 5px 10px; text-transform: uppercase; letter-spacing: 0.5px; }
        .cmd-block pre { margin: 0; padding: 9px; color: #e8f0f7; font-size: 9pt; white-space: pre-wrap; word-break: break-word; font-family: "Consolas", monospace; }
        .cmd-meta { font-size: 9pt; color: #7f8c8d; margin-top: 3px; }
        .analysis-list { margin: 0; padding-left: 16px; font-size: 9.5pt; color: #444; }
        .analysis-list li { margin-bottom: 5px; }
        .empty-state { padding: 20px; text-align: center; color: #7f8c8d; }
    '''


def vuln_lookup_view(request):
    if not _is_super_admin(request):
        return HttpResponseForbidden("Access denied. Super Admin only.")

    error = None
    result_html = ""
    submitted_name = ""
    submitted_description = ""
    submitted_os = ""

    if request.method == "POST":
        submitted_name = (request.POST.get("vulnerability_name") or "").strip()
        submitted_description = (request.POST.get("description") or "").strip()
        submitted_os = (request.POST.get("operating_system") or "").strip()

        if not submitted_name:
            error = "Vulnerability name is required."
        else:
            normalized = submitted_name.lower()
            try:
                with MongoContext() as db:
                    doc = _lookup_cached(db, normalized)
                    source = "cache"

                    if not doc:
                        doc = _lookup_existing_card(db, submitted_name)
                        source = "existing"

                    if not doc:
                        result = _generate_fresh(submitted_name, submitted_description, submitted_os)
                        if not result.get("success"):
                            error = result.get("error") or "Mitigation generation failed."
                        else:
                            vc = result.get("vulnerability_card", {}) or {}
                            doc = {
                                "name_normalized": normalized,
                                "vulnerability_name": submitted_name,
                                "description": submitted_description or submitted_name,
                                "operating_system": submitted_os,
                                "mitigation_table": result.get("mitigation_table", []),
                                "contextual_analysis": result.get("contextual_analysis", []),
                                "assigned_team": vc.get("assigned_team"),
                                "resource_id": vc.get("resource_id"),
                                "vulnerability_type": vc.get("vulnerability_type"),
                                "vendor_fix_available": vc.get("vendor_fix_available"),
                                "vendor_advisory": vc.get("vendor_advisory"),
                                "reference_url": vc.get("reference_url"),
                                "steps_to_fix_count": vc.get("steps_to_fix_count"),
                                "affected_packages": vc.get("affected_packages"),
                                "generated_at": result.get("generated_at"),
                                "created_at": datetime.datetime.utcnow(),
                            }
                            db[LOOKUP_CACHE_COLLECTION].update_one(
                                {"name_normalized": normalized},
                                {"$set": doc},
                                upsert=True,
                            )
                            source = "generated"

                    if doc:
                        result_html = _result_html(doc, source)
            except Exception as exc:
                logger.exception("[VulnerabilityLookup] failed for %r", submitted_name)
                error = f"Something went wrong while looking this up: {exc}"

    csrf_token = get_token(request)
    error_html = f'<div class="result-box" style="border-left:4px solid #e74c3c;"><span class="badge error">ERROR</span><p style="margin-top:10px;">{escape(error)}</p></div>' if error else ""

    content = f'''
        <h1>Vulnerability Lookup</h1>
        <form class="lookup-form" method="post" action="">
            <input type="hidden" name="csrfmiddlewaretoken" value="{csrf_token}">
            <label>Vulnerability Name *</label>
            <input type="text" name="vulnerability_name" value="{escape(submitted_name)}" placeholder="e.g. TLS Version 1.1 Deprecated Protocol" required>

            <label>Description (optional)</label>
            <textarea name="description" placeholder="Extra context for the AI — leave blank to let it infer from the name alone">{escape(submitted_description)}</textarea>

            <label>Operating System (optional)</label>
            <input type="text" name="operating_system" value="{escape(submitted_os)}" placeholder="e.g. Windows Server 2019, Ubuntu 22.04">
            <div class="hint">Leave blank for generic, OS-agnostic steps.</div>

            <button type="submit" class="btn-generate">Get Mitigation Steps</button>
            <div class="hint">If this vulnerability hasn't been looked up before, this can take 1-2 minutes (AI is generating fresh steps).</div>
        </form>
        {error_html}
        {result_html}
    '''

    breadcrumbs = '<a href="/admin/">Home</a> &rsaquo; Vulnerability Lookup'
    return HttpResponse(get_base_html("Vulnerability Lookup", breadcrumbs, content, request.user.email))


def _step_row_text(row):
    """Flattens one mitigation_table row's commands into a single
    display string for the PDF table / Excel cell — handles both
    command_blocks (list of dicts with inline where/verify) and
    MitigationGenerationTool's commands_for_action shape."""
    blocks = row.get("command_blocks") or []
    cmds_for_action = row.get("commands_for_action")

    parts = []
    if blocks:
        for b in blocks:
            label = b.get("label") or "Commands"
            parts.append(f"[{label}]\n{_command_text(b.get('commands', ''))}")
    elif isinstance(cmds_for_action, list):
        for block in cmds_for_action:
            if isinstance(block, dict):
                label = block.get("label") or "Commands"
                parts.append(f"[{label}]\n{_command_text(block.get('commands', ''))}")
            else:
                parts.append(str(block))
    elif cmds_for_action:
        parts.append(_command_text(cmds_for_action))

    return "\n\n".join(parts)


def download_pdf_view(request):
    if not _is_super_admin(request):
        return HttpResponseForbidden("Access denied. Super Admin only.")

    name = request.GET.get("name", "")
    with MongoContext() as db:
        doc = _lookup_by_name(db, name)

    if not doc:
        return HttpResponse(
            "No saved mitigation steps found for this vulnerability yet — "
            "look it up on the Vulnerability Lookup page first.",
            status=404,
        )

    try:
        from weasyprint import HTML as WeasyprintHTML
        import tempfile

        html_content = _pdf_html(doc)
        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
            WeasyprintHTML(string=html_content).write_pdf(tmp.name)
            tmp_path = tmp.name

        safe_name = "".join(c if c.isalnum() else "_" for c in (doc.get("vulnerability_name") or "mitigation"))[:60]
        return FileResponse(
            open(tmp_path, "rb"),
            content_type="application/pdf",
            as_attachment=True,
            filename=f"vaptfix-mitigation-{safe_name}.pdf",
        )
    except ImportError:
        return HttpResponse("PDF generation requires WeasyPrint to be installed.", status=501)
    except Exception as exc:
        logger.exception("[VulnerabilityLookup] PDF generation failed for %r", name)
        return HttpResponse(f"PDF generation failed: {exc}", status=500)


def _build_excel_workbook(doc):
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Mitigation Steps"

    NAVY = "1F3864"
    WHITE = "FFFFFF"
    arial = "Arial"

    ws["A1"] = doc.get("vulnerability_name", "")
    ws["A1"].font = Font(name=arial, size=16, bold=True, color="C00000")
    ws.merge_cells("A1:F1")

    info_fields = [
        ("Assigned Team", doc.get("assigned_team")),
        ("Vulnerability Type", doc.get("vulnerability_type")),
        ("Vendor Fix Available", doc.get("vendor_fix_available")),
        ("Resource ID", doc.get("resource_id")),
        ("Steps To Fix", doc.get("steps_to_fix_count")),
        ("Reference URL", doc.get("reference_url")),
    ]
    r = 2
    for label, value in info_fields:
        if value in (None, "", []):
            continue
        ws.cell(row=r, column=1, value=label).font = Font(name=arial, bold=True, size=10, color="555555")
        ws.cell(row=r, column=2, value=str(value)).font = Font(name=arial, size=10)
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=6)
        r += 1

    r += 1
    header_row = r
    headers = ["Step No", "Task", "Action Detail", "Where To Run", "Commands", "Verification"]
    for col, h in enumerate(headers, start=1):
        c = ws.cell(row=header_row, column=col, value=h)
        c.font = Font(name=arial, size=11, bold=True, color=WHITE)
        c.fill = PatternFill("solid", fgColor=NAVY)
        c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    thin = Side(style="thin", color="DDDDDD")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    stripe = PatternFill("solid", fgColor="F7F9FB")

    r = header_row + 1
    for i, row in enumerate(doc.get("mitigation_table") or [], start=1):
        values = [
            row.get("step_no") or i,
            row.get("task_name") or "",
            row.get("action") or "",
            row.get("where_to_run_label") or "",
            _step_row_text(row),
            row.get("verification_check") or "",
        ]
        for col, val in enumerate(values, start=1):
            cell = ws.cell(row=r, column=col, value=val)
            cell.font = Font(name=arial, size=10)
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            cell.border = border
            if i % 2 == 0:
                cell.fill = stripe
        r += 1

    last_row = r - 1
    widths = {"A": 10, "B": 24, "C": 40, "D": 26, "E": 50, "F": 34}
    for col, w in widths.items():
        ws.column_dimensions[col].width = w

    ws.freeze_panes = f"A{header_row + 1}"
    if last_row >= header_row:
        ws.auto_filter.ref = f"A{header_row}:F{last_row}"

    analysis = doc.get("contextual_analysis") or []
    if analysis:
        r = last_row + 2
        ws.cell(row=r, column=1, value="Contextual Analysis").font = Font(name=arial, bold=True, size=12, color=NAVY)
        r += 1
        for a in analysis:
            ws.cell(row=r, column=1, value=f"- {a}").font = Font(name=arial, size=10)
            ws.merge_cells(start_row=r, start_column=1, end_row=r, end_column=6)
            r += 1

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return buf


def download_excel_view(request):
    if not _is_super_admin(request):
        return HttpResponseForbidden("Access denied. Super Admin only.")

    name = request.GET.get("name", "")
    with MongoContext() as db:
        doc = _lookup_by_name(db, name)

    if not doc:
        return HttpResponse(
            "No saved mitigation steps found for this vulnerability yet — "
            "look it up on the Vulnerability Lookup page first.",
            status=404,
        )

    try:
        buf = _build_excel_workbook(doc)
        safe_name = "".join(c if c.isalnum() else "_" for c in (doc.get("vulnerability_name") or "mitigation"))[:60]
        return FileResponse(
            buf,
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            as_attachment=True,
            filename=f"vaptfix-mitigation-{safe_name}.xlsx",
        )
    except Exception as exc:
        logger.exception("[VulnerabilityLookup] Excel generation failed for %r", name)
        return HttpResponse(f"Excel generation failed: {exc}", status=500)


@admin.register(VulnerabilityLookupView)
class VulnerabilityLookupViewAdmin(admin.ModelAdmin):
    """Super Admin panel tab: type a vulnerability name, get mitigation steps."""

    def get_urls(self):
        custom_urls = [
            path("download/pdf/", self.admin_site.admin_view(download_pdf_view), name="vuln_lookup_download_pdf"),
            path("download/excel/", self.admin_site.admin_view(download_excel_view), name="vuln_lookup_download_excel"),
        ]
        return custom_urls + super().get_urls()

    def changelist_view(self, request, extra_context=None):
        return vuln_lookup_view(request)

    def has_module_permission(self, request):
        return _is_super_admin(request)

    def has_view_permission(self, request, obj=None):
        return _is_super_admin(request)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
