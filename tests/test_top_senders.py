"""Top senders on domain and customer pages, broken down by From domain."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app import senders, stats
from app.models import Customer, Domain, Record, Report


def _report(db, dom, rows):
    begin = datetime.now(timezone.utc) - timedelta(days=2)
    rep = Report(domain_id=dom.id, org_name="google.com", report_id=f"r-{dom.name}-{len(rows)}", date_begin=begin,
                 date_end=begin + timedelta(days=1), policy_domain=dom.name, p="none")
    db.add(rep)
    db.flush()
    for ip, hf, env, count, ok in rows:
        db.add(Record(report_pk=rep.id, source_ip=ip, header_from=hf, envelope_from=env, count=count,
                      dmarc_pass=ok, dkim_aligned=ok, spf_aligned=False))
    db.commit()


def _setup(db):
    c = Customer(name="Colab")
    d = Domain(name="colab.example", customer=c)
    db.add_all([c, d])
    db.commit()
    _report(db, d, [
        ("192.0.2.1", "colab.example", "bounce.mailer.example", 60, True),
        ("192.0.2.1", "news.colab.example", "bounce.mailer.example", 30, True),
        ("192.0.2.2", "colab.example", "colab.example", 10, False),  # same service, second IP
        ("198.51.100.9", "colab.example", "spoof.example", 5, False),
    ])
    return c, d


def test_breakdown_by_from_domain(db):
    _, d = _setup(db)
    sources = stats.source_table(db, None, [d.id])
    infos = {ip: senders.Info(ip, service="mailer") for ip in ("192.0.2.1", "192.0.2.2")}
    by_dom = stats.source_domains(db, None, [d.id], [s.source_ip for s in sources])
    rows = senders.group_services(sources, infos, by_dom)
    top = rows[0]
    assert top.messages == 100 and len(top.ips) == 2
    doms = top.domain_rows
    assert [(x.name, x.totals.messages, x.totals.passed) for x in doms] == [
        ("colab.example", 70, 60), ("news.colab.example", 30, 30)]
    assert doms[0].envelope_froms == {"bounce.mailer.example", "colab.example"}
    assert rows[1].domain_rows[0].totals.messages == 5


def test_top_senders_on_pages(client, db):
    c, d = _setup(db)
    page = client.get("/domains/colab.example?range=all").text
    assert "Top senders" in page and "Breakdown by From domain (2)" in page
    assert "news.colab.example" in page and "bounce.mailer.example" in page
    page = client.get(f"/customers/{db.scalar(select(Customer)).id}?range=all").text
    assert "Top senders" in page and "news.colab.example" in page
