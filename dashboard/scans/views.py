from __future__ import annotations

from datetime import date
from pathlib import Path

from django.contrib.auth.decorators import login_not_required
from django.core.paginator import Paginator
from django.http import Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import urlencode
from django.views.decorators.http import require_GET, require_POST

from . import findings
from .models import Review, Scan

STYLE = (Path(__file__).parent / "style.css").read_text(encoding="utf-8")
TABS = {"vuln": "취약점", "name": "이름을 찾은 파일", "unknown": "출처를 모르는 파일", "drift": "소스와 다른 점", "all": "전체 구성요소"}
TIERS = (("matched", "취약점 있음"), ("no_match", "현재 DB에서 매치 없음"), ("coverage_unknown", "조회 범위 모름"), ("not_assessed", "조회하지 않음"))
PER_PAGE = 50


def content_security_policy(get_response):
    """The pages have no script at all; findings hold strings from untrusted files."""
    def middleware(request):
        response = get_response(request)
        response["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; "
                                               "frame-ancestors 'none'")
        return response
    return middleware


@login_not_required
@require_GET
def style(request):
    return HttpResponse(STYLE, content_type="text/css; charset=utf-8")


def _reviews(target: str) -> dict[str, list[Review]]:
    out: dict[str, list[Review]] = {}
    for r in Review.objects.filter(target=target).select_related("user"):
        out.setdefault(r.key, []).append(r)
    return out


def _open(rows: list[dict] | None) -> int | None:
    """How many findings nobody has closed. None: the step did not run."""
    return None if rows is None else sum(r["open"] and r.get("verdict") != "ignored" for r in rows)


@require_GET
def index(request):
    latest, scans, waiting = {}, [], []
    for s in Scan.objects.all():
        latest.setdefault(s.target, []).append(s)
    for target, history in latest.items():
        s, reviews = history[0], _reviews(target)
        found = {k: v and findings.annotate(v, reviews, None) for k, v in findings.rows(s.data).items()}
        waiting += [{**r, "scan": s} for r in findings.one_per_id(
            [r for r in found["vuln"] or [] if r["open"] and r["verdict"] != "ignored"])]
        scans.append({"scan": s, "count": len(history), "gate": s.data["gate"],
                      "blocked": sum(r["verdict"] == "block" for r in found["vuln"] or []),
                      "open": [_open(found[k]) for k in ("vuln", "name", "unknown", "drift")]})
    looked = sum(s["gate"] is not None for s in scans)
    return render(request, "scans/index.html", {
        "scans": scans, "looked": looked, "not_looked": len(scans) - looked, "kev": sum(bool(r.get("kev")) for r in waiting),
        "severities": list(zip(("Critical", "High", "Medium", "Low", "그 밖"), findings.by_severity(waiting))),
        "first": sorted(waiting, key=findings.urgency)[:5]})


@require_GET
def detail(request, pk: int):
    s = get_object_or_404(Scan, pk=pk)
    reviews, before = _reviews(s.target), s.previous()
    old = findings.rows(before.data) if before else {}
    found = {k: v if v is None else findings.annotate(v, reviews, old.get(k)) for k, v in findings.rows(s.data).items()}
    tab, query, only_open = request.GET.get("tab", "vuln"), request.GET.get("q", "").strip(), request.GET.get("open") == "1"
    if tab not in TABS:
        raise Http404
    rows = s.data["components"] if tab == "all" else found[tab]
    shown = rows or []
    if query:
        shown = [r for r in shown if query.lower() in " ".join(str(v) for k, v in r.items() if k not in ("key", "reviews", "kind", "open", "new")).lower()]
    if only_open and tab != "all":
        shown = [r for r in shown if r["open"]]
    coverage = (s.data["gate"] or {}).get("coverage") or {}
    gone = {r["key"] for r in old.get(tab) or []} - {r["key"] for r in rows or []} if tab != "all" and rows is not None else set()
    return render(request, "scans/detail.html", {
        "scan": s, "data": s.data, "before": before, "history": [
            {"scan": h, "severity": h.data["gate"] and findings.by_severity(h.data["gate"]["rows"])} for h in Scan.objects.filter(target=s.target)],
        "blocked": sum(r["verdict"] == "block" for r in found["vuln"] or []),
        "tabs": [{"id": k, "label": v, "open": None if k == "all" else _open(found[k]),
                  "ran": (s.data["components"] if k == "all" else found[k]) is not None} for k, v in TABS.items()],
        "tab": tab, "label": TABS[tab], "ran": rows is not None, "page": Paginator(shown, PER_PAGE).get_page(request.GET.get("page")),
        "q": query, "only_open": only_open, "gone": len(gone), "new": sum(r.get("new", False) for r in rows or []),
        "keep": urlencode({"tab": tab, "q": query, **({"open": 1} if only_open else {})}),
        "coverage": [(label, coverage[k]) for k, label in TIERS if k in coverage] if tab == "vuln" else [],
        "need": request.GET.get("need"), "until": Review.default_until().isoformat(), "statuses": Review.Status.choices})


@require_POST
def review(request, pk: int):
    s = get_object_or_404(Scan, pk=pk)
    key, status = request.POST.get("key", ""), request.POST.get("status", "")
    known = {r["key"] for v in findings.rows(s.data).values() for r in v or []}
    if key not in known or status not in Review.Status.values:
        raise Http404
    back = {k: request.POST.get(k, "") for k in ("tab", "q", "open", "page")}
    note, until = request.POST.get("note", "").strip()[:500], None
    if status in Review.CLOSED:                              # closing needs a reason and an end
        try:
            until = date.fromisoformat(request.POST.get("until", ""))
        except ValueError:
            pass
        if not note or until is None or until < date.today():
            back["need"] = key
    if "need" not in back:
        Review.objects.create(target=s.target, key=key, status=status, note=note, until=until, user=request.user)
    return redirect(f"{reverse('scan', args=[pk])}?{urlencode({k: v for k, v in back.items() if v})}#{key}")
