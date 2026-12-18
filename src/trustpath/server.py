"""Serves saved reports and the dashboard. Same `.json` URL layout as the static export."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

WEB_DIST = Path(__file__).parent / "web" / "dist"


def list_reports(reports_dir: Path) -> list[dict]:
    items = []
    for f in sorted(reports_dir.glob("*.json")) if reports_dir.exists() else []:
        try:
            r = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if "summary" not in r or "id" not in r:
            continue
        items.append({"id": r["id"], "name": r["snapshot_name"], "generated_at": r["generated_at"],
                      "open_paths": r["summary"]["open_paths"], "worst": r["summary"]["worst"],
                      "by_severity": r["summary"]["by_severity"]})
    return sorted(items, key=lambda i: i["generated_at"], reverse=True)


def create_app(reports_dir: Path) -> FastAPI:
    app = FastAPI(title="trustpath", docs_url="/api/docs")

    @app.get("/api/meta.json")
    def meta():
        return {"mode": "server"}

    @app.get("/api/reports.json")
    def reports():
        return {"reports": list_reports(reports_dir)}

    @app.get("/api/reports/{rid}.json")
    def report(rid: str):
        if not rid.isalnum():
            raise HTTPException(400, "bad id")
        f = reports_dir / f"{rid}.json"
        if not f.exists():
            raise HTTPException(404, "report not found")
        return json.loads(f.read_text())

    if WEB_DIST.exists():
        app.mount("/assets", StaticFiles(directory=WEB_DIST / "assets"), name="assets")

        @app.get("/{path:path}")
        def spa(path: str):
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            f = WEB_DIST / path
            if path and f.is_file() and WEB_DIST in f.resolve().parents:
                return FileResponse(f)
            return FileResponse(WEB_DIST / "index.html")
    else:
        @app.get("/")
        def no_ui():
            return JSONResponse({"error": "dashboard not built: cd web && npm ci && npm run build"}, 503)

    return app
