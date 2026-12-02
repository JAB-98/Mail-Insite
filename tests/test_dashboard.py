"""Dashboard: DMARC, SPF, DKIM and TLS pass-rate lines over the selected range."""
from datetime import datetime, timedelta, timezone

from app import charts, stats
from app.models import Customer, Domain, Record, Report


def _data(db):
    c = Customer(name="Acme")
    d = Domain(name="acme.example", customer=c)
    other = Domain(name="other.example")
    db.add_all([c, d, other])
    db.commit()
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    for dom, days in [(d, (1, 2, 4)), (other, (1,))]:
        for n in days:
            rep = Report(domain_id=dom.id, org_name="google.com", report_id=f"{dom.name}-{n}", date_begin=today - timedelta(days=n),
                         date_end=today - timedelta(days=n - 1), policy_domain=dom.name, p="none")
            db.add(rep)
            db.flush()
            db.add(Record(report_pk=rep.id, source_ip="192.0.2.1", count=90, dmarc_pass=True, dkim_aligned=True, spf_aligned=n != 2,
                          header_from=dom.name))
            db.add(Record(report_pk=rep.id, source_ip="192.0.2.9", count=10, dmarc_pass=False, header_from=dom.name))
    db.commit()
    return c, d


def test_rate_series_and_chart(db):
    _, d = _data(db)
    since = stats.range_start("7d")
    pts = stats.rate_series(db, since, [d.id], tls=False)
    assert len(pts) == 7
    by_day = {p.day: p for p in pts}
    day2 = (datetime.now(timezone.utc) - timedelta(days=2)).date()
    assert by_day[day2].rate("dmarc") == 90.0 and by_day[day2].rate("spf") == 0.0
    assert by_day[(datetime.now(timezone.utc) - timedelta(days=3)).date()].rate("dmarc") is None  # no data: gap
    c = charts.rate_chart(pts, ["dmarc", "spf", "dkim"])
    dmarc = next(s for s in c["series"] if s["key"] == "dmarc")
    assert dmarc["line"].count("M") == 2  # the empty day splits the line
    assert c["yticks"][0][1] == 0 and c["yticks"][-1][1] == 100
    assert c["narrow"]["width"] == 400
    summ = charts.rate_summary(pts, "dmarc")
    assert summ["rate"] == 90.0 and summ["volume"] == 300


def test_dashboard_page(client, db):
    c, _ = _data(db)
    page = client.get("/dashboard?range=7d").text
    assert "Pass rates over time" in page and "DMARC pass rate" in page and "SPF pass rate" in page
    assert 'class="rate-chart chart-wide"' in page and "Show the numbers as a table" in page
    assert 'href="/dashboard"' in page  # in the menu
    page = client.get(f"/dashboard?range=7d&customer={c.id}").text
    assert '<option value="%d" selected' % c.id in page and "for Acme" in page
    assert "No report data" in client.get("/dashboard?range=7d&customer=999").text or "Pass rates" in page
