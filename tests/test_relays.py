"""Relay mode: failures from relays and forwarded mail are left out of stats and alerts."""
from datetime import datetime, timedelta, timezone

from conftest import configure
from sqlalchemy import select

from app import relays, stats
from app import settings as app_settings
from app.models import Customer, Domain, Record, Report, SourceInfo


def _data(db):
    c = Customer(name="Colab")
    d = Domain(name="colab.example", customer=c)
    db.add_all([c, d])
    db.commit()
    begin = datetime.now(timezone.utc) - timedelta(days=1)
    rep = Report(domain_id=d.id, org_name="google.com", report_id="r1", date_begin=begin,
                 date_end=begin + timedelta(days=1), policy_domain=d.name, p="none")
    db.add(rep)
    db.flush()
    rows = [
        ("192.0.2.1", 100, True, None),                             # passes: never touched
        ("203.0.113.7", 20, False, None),                            # global relay range
        ("198.51.100.5", 10, False, None),                           # customer relay
        ("192.0.2.50", 5, False, [{"type": "forwarded", "comment": ""}]),  # receiver says forwarded
        ("192.0.2.60", 4, False, None),                              # mimecast by service
        ("192.0.2.70", 3, False, None),                              # by reverse DNS suffix
        ("6.6.6.6", 8, False, None),                                 # real failure
    ]
    for ip, n, ok, reasons in rows:
        db.add(Record(report_pk=rep.id, source_ip=ip, count=n, dmarc_pass=ok, dkim_aligned=ok, header_from=d.name,
                      reasons=reasons))
    db.add_all([SourceInfo(ip="192.0.2.60", service="mimecast"), SourceInfo(ip="192.0.2.70", ptr="out1.smtp.example.net.")])
    db.commit()
    return c, d


def test_parse():
    r = relays.parse("203.0.113.0/24\n10.1.2.3, Mimecast\nProofpoint # gateway\n.relay.example.net\nnot valid!")
    assert len(r.nets) == 2 and r.services == {"mimecast", "proofpoint"} and r.suffixes == [".relay.example.net"]
    assert r.invalid == ["not valid!"]


def test_relay_mode_marks_and_excludes(db):
    configure(db)
    c, d = _data(db)
    s = app_settings.load(db, use_cache=False)
    assert relays.recompute(db, s) == 0  # off: nothing marked
    assert stats.totals(db, None, [d.id]).failed == 50
    c.relay_sources = "198.51.100.5"
    db.commit()
    app_settings.save(db, relay_mode=True, relay_sources="203.0.113.0/24\nmimecast\n.smtp.example.net")
    s = app_settings.load(db, use_cache=False)
    assert relays.recompute(db, s) == 5
    t = stats.totals(db, None, [d.id])
    assert t.messages == 108 and t.failed == 8  # only the real failure is left
    assert stats.relayed_totals(db, None, [d.id]).messages == 42
    assert [r.source_ip for r in stats.source_table(db, None, [d.id])] == ["192.0.2.1", "6.6.6.6"]
    # forwarding reasons can be switched off
    app_settings.save(db, relay_use_reasons=False)
    assert relays.recompute(db, app_settings.load(db, use_cache=False)) == 4
    # turning relay mode off restores everything
    app_settings.save(db, relay_mode=False)
    assert relays.recompute(db, app_settings.load(db, use_cache=False)) == 0
    assert not db.scalar(select(Record).where(Record.relayed.is_(True)))


def test_relay_settings_and_customer_form(client, db):
    c, d = _data(db)
    r = client.post("/settings/relays", data={"relay_mode": "on", "relay_sources": "203.0.113.0/24", "relay_use_reasons": "on"},
                    follow_redirects=False)
    assert r.status_code == 303 and "2%20failing%20records" in r.headers["location"]
    assert 'id="relays"' in client.get("/settings?tab=general").text
    assert client.post("/settings/relays", data={"relay_mode": "on", "relay_sources": "bad entry!"}).status_code == 400
    r = client.post(f"/customers/{c.id}/edit", data={"name": "Colab", "dmarc_on": "on", "relay_sources": "198.51.100.5"},
                    follow_redirects=False)
    assert r.status_code == 303
    assert stats.relayed_totals(db, None, [d.id]).messages == 35
    page = client.get("/domains/colab.example?range=all").text
    assert "failing messages came through relays" in page and "Relay settings" in page
