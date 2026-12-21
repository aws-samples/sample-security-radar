"""Source fixes from the 12-08 source audit: entries that are fragments of one page are no url: identity, an AEM node
name is not a title, a zoneless Beijing pubDate is Beijing time."""
from radar import parsers, pipeline
from radar.registry import BY_ID


def test_fragment_feeds_carry_no_url_identity():
    for sid in ("gcp_bulletins", "objective_see", "ex_crypto_com_exchange"):
        assert BY_ID[sid].url_is_identity is False, sid
    assert BY_ID["thehackernews"].url_is_identity is True


def test_an_aem_node_name_gives_way_to_the_links_slug():
    rss = """<rss version="2.0"><channel><title>AWS</title><item><title>jcr:content</title>
    <link>https://aws.amazon.com/security/security-bulletins/rss/2026-144-aws/</link>
    <pubDate>Mon, 02 Nov 2026 10:00:00 GMT</pubDate></item></channel></rss>"""
    assert [r.title for r in parsers.feed(rss, "aws_bulletins")] == ["2026-144-aws"]


def test_anquanke_reads_beijing_time():
    assert BY_ID["anquanke"].parser == "feed_cst"
    rss = """<rss version="2.0"><channel><title>a</title><item><title>t</title><link>https://www.anquanke.com/post/id/1</link>
    <pubDate>2026-10-22 15:57:59</pubDate></item></channel></rss>"""
    (r,) = parsers.PARSERS[BY_ID["anquanke"].parser](rss, "anquanke")
    assert r.published_at.isoformat().startswith("2026-10-22T07:57:59")
    assert pipeline is not None
