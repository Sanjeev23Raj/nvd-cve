from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates
from ..database import get_connection

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/cves/list")
def cve_list(
    request: Request,
    page: int = 1,
    per_page: int = 10,
    sort: str = "published_date"
):
    # Validation and Sanitization
    page = max(1, page)
    if per_page not in [10, 50, 100]:
        per_page = 10
    
    allowed_sorts = ["published_date", "last_modified_date", "base_score"]
    if sort not in allowed_sorts:
        sort = "published_date"

    conn = get_connection()
    cursor = conn.cursor()

    offset = (page - 1) * per_page

    total = cursor.execute("SELECT COUNT(*) FROM cves").fetchone()[0]

    query = f"""
        SELECT * FROM cves
        ORDER BY {sort} DESC
        LIMIT ? OFFSET ?
    """

    rows = cursor.execute(query, (per_page, offset)).fetchall()

    conn.close()

    total_pages = (total + per_page - 1) // per_page

    return templates.TemplateResponse("cve_list.html", {
        "request": request,
        "cves": rows,
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
        "sort": sort
    })


@router.get("/cves/{cve_id}")
def cve_detail(request: Request, cve_id: str):
    conn = get_connection()
    cursor = conn.cursor()

    row = cursor.execute(
        "SELECT * FROM cves WHERE cve_id = ?",
        (cve_id.upper(),)
    ).fetchone()

    conn.close()

    if not row:
        return templates.TemplateResponse("404.html", {"request": request}, status_code=404)

    return templates.TemplateResponse("cve_detail.html", {
        "request": request,
        "cve": row
    })


# API Endpoints for Frontend Connection
@router.get("/api/cves")
def api_cve_list(
    page: int = 1,
    per_page: int = 10,
    sort: str = "published_date"
):
    # Validation and Sanitization
    page = max(1, page)
    if per_page > 100:
        per_page = 100
    
    allowed_sorts = ["published_date", "last_modified_date", "base_score"]
    if sort not in allowed_sorts:
        sort = "published_date"

    conn = get_connection()
    cursor = conn.cursor()
    offset = (page - 1) * per_page
    
    total = cursor.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    
    query = f"""
        SELECT * FROM cves
        ORDER BY {sort} DESC
        LIMIT ? OFFSET ?
    """
    rows = cursor.execute(query, (per_page, offset)).fetchall()
    conn.close()

    return {
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": (total + per_page - 1) // per_page,
        "data": [dict(row) for row in rows]
    }


@router.get("/api/cves/{cve_id}")
def api_cve_detail(cve_id: str):
    conn = get_connection()
    cursor = conn.cursor()
    row = cursor.execute(
        "SELECT * FROM cves WHERE cve_id = ?",
        (cve_id.upper(),)
    ).fetchone()
    conn.close()

    if not row:
        return {"error": "CVE not found"}, 404

    return dict(row)
