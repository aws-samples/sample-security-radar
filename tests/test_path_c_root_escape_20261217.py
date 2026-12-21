"""Path C, second branch (decision 2026-12-17): a flaw that gives root or escapes a container / VM, in the layer such an
escape breaks out to — the OS kernel, a container runtime, a hypervisor (radar.p0class, Product.host) — with a public
exploit, carried by ≥ Limits.P0_PATH_C_REPORTERS independent reporter, is P0. Narrow on purpose: an application's own
privilege escalation (a WordPress subscriber → admin) is not. Live 2026-12-16/17: CVE-2026-145930 「Dirty Wrap」 (Linux
kTLS, any unprivileged user → root, Docker container → host, a public working exploit) stayed P2 and was never pushed."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from test_public_exploit_20261217 import OSS_SEC, TELEGRAM

from radar import p0class, pipeline, signals, timeutil
from radar.model import Event, Item, RawItem
from radar.registry import BY_ID

T0 = datetime(2026, 12, 16, 17, 51, 38, tzinfo=UTC)
CVE = "CVE-2026-145930"
THN_TITLE = "New Linux 'Dirty Wrap' Exploit Lets Unprivileged Users Gain Root Across Major Distributions"
THN = ("A newly disclosed flaw in the Linux kernel, called Dirty Wrap, lets an unprivileged local user gain root on affected "
       "systems. A security researcher also reported using it to escape from Docker containers to the host under certain "
       "conditions.  The flaw is tracked as CVE-2026-145930 and sits in kTLS, the part of the kernel that handles TLS "
       "encryption for programs. Its vulnerable code dates back to")


def _raw(src, title, text, minutes, url):
    return pipeline.normalize(RawItem(source_id=src, url=url, title=title, text=text, published_at=T0 + timedelta(minutes=minutes)),
                              BY_ID[src], T0 + timedelta(minutes=minutes + 10))


def dirty_wrap() -> list[Item]:
    """The live reports, normalized from their stored texts (the Sploitus entry that said 「PoC exploit」 is left out:
    the event must not need it — oss-security and Telegram say a public exploit exists)."""
    return [
        _raw("oss_security", f"{CVE} \"Dirty Wrap\": Linux privilege escalation on every kernel from v4.20 (2018) to v7.4-rc6",
             OSS_SEC, 0, "https://seclists.org/oss-sec/2026/q4/1214"),
        _raw("thehackernews", THN_TITLE, THN, 95, "https://thehackernews.com/2026/12/new-linux-dirty-wrap-exploit-lets.html"),
        _raw("tg_thehackernews", "exploit gives unprivileged local users root access across 6 major distro families, including",
             TELEGRAM, 98, "https://t.me/thehackernews/10945"),
        _raw("sploitus", "DirtyWrap kTLS-based local privilege escalation exploit", f"Exploit for {CVE}.", 468,
             "https://sploitus.com/exploit?id=E663F4E1-0BE8-5171-8B15-F4CA33926190"),
    ]


def _event(items, title=""):
    return Event(event_id="ev_dw", domain="vuln", title=title, first_seen=items[0].published_at,
                 last_updated=items[-1].published_at, item_ids=[i.item_id for i in items], keys=[f"cve:{CVE}"])


def test_dirty_wrap_is_p0_end_to_end():
    items = dirty_wrap()
    out = pipeline.recompute(_event(items), items, T0 + timedelta(hours=12))
    assert out.exploitation == "poc" and out.severity == "P0"


def test_dirty_wrap_is_this_branch_not_code_execution():
    items = dirty_wrap()
    assert pipeline._root_escape_host("vuln", items, "poc", 2, items[0].title)
    assert not pipeline._code_exec_cloud("vuln", items, "poc", 2, items[0].title)


@pytest.mark.parametrize("text", [
    "allows any unprivileged user to escalate privileges to root",
    "lets an unprivileged local user gain root on affected systems",
    "exploit gives unprivileged local users root access",
    "lets a local user gain root capabilities",            # 「root ca…」 is not 「root CA」
    "A local privilege escalation in the kernel's io_uring.",
    "The LPE affects every kernel since 5.4.",
    "It can even escape Docker containers under certain conditions.",
    "reported using it to escape from Docker containers to the host",
    "A container escape in runc.",
    "a guest-to-host escape in KVM",
    "A VM escape in QEMU's virtio-gpu.",
    "container → host on default configurations",
    "elevate privileges to SYSTEM",
    "随后执行该程序即可获得 root 权限，实现本地权限提升",
    "还可进一步导致容器逃逸",
    "虚拟机逃逸漏洞",
])
def test_the_root_or_escape_sentence(text):
    assert signals._root_escape_sentence(text) == "yes"


@pytest.mark.parametrize("text", [
    "An authenticated subscriber can escalate privileges to administrator.",      # an application's own roles
    "a privilege escalation in the plugin's REST API",
    "find the root cause of the crash",
    "gain access to the system",
    "The flaw does not allow privilege escalation to root.",
    "There is no container escape.",
    "An attacker who already has root can crash the kernel.",
    "Exploitation requires root privileges.",
    "the template fails to escape user input",
])
def test_an_app_escalation_a_denial_or_a_precondition_is_not(text):
    assert signals._root_escape_sentence(text) != "yes"


def _it(n, src, title, text, poc=True, cve="CVE-2026-9", tier="T2"):
    a = timeutil.iso(T0)
    return Item(item_id=f"it_{n}", source_id=src, tier=tier, org=src, domain="vuln", url=f"https://x/{n}",
                canonical_url=f"https://x/{n}", title=title, text=text, published_at=a, fetched_at=a, content_hash=str(n),
                keys=[f"cve:{cve}"], links=[], entity=None, eventful=True,
                signals={"exploited": "unclear", "kev": False, "poc": poc, "amount_usd": None}, extra={})


def test_an_application_privilege_escalation_with_a_public_exploit_stays_at_most_p1():
    """The component gate: a WordPress plugin's 「escalate privileges to root」 is the plugin's (its admin), not the host's."""
    items = [_it(1, "wordfence", "WordPress Acme Forms plugin <= 2.1 privilege escalation",
                 "CVE-2026-9 lets an authenticated subscriber escalate privileges to root administrator of the site. "
                 "A public exploit is available."),
             _it(2, "sploitus", "Exploit for CVE-2026-9", "Exploit for CVE-2026-9.")]
    assert not p0class.place(items[0].title).host
    assert not pipeline._root_escape_host("vuln", items, "poc", 2, items[0].title)
    out = pipeline.recompute(_event(items), items, T0 + timedelta(hours=2))
    assert out.severity in ("P1", "P2")


def test_a_kernel_lpe_without_a_public_exploit_stays_where_it_was():
    items = [_it(1, "thehackernews", "Linux kernel flaw lets local users gain root",
                 "CVE-2026-9 lets an unprivileged local user gain root. A fix is in 6.12.4.", poc=False),
             _it(2, "bleepingcomputer", "Linux kernel local privilege escalation patched",
                 "A local privilege escalation, CVE-2026-9, was fixed.", poc=False)]
    assert not pipeline._root_escape_host("vuln", items, "none", 2, items[0].title)
    out = pipeline.recompute(_event(items), items, T0 + timedelta(hours=2))
    assert out.exploitation == "none" and out.severity == "P2"


@pytest.mark.parametrize("why,kw", [
    ("a catalog listing alone is not a reporter", {"reporters": 0}),
    ("no public exploit", {"exploitation": "none"}),
    ("a theft is not a vulnerability", {"domain": "web3"}),
])
def test_each_condition_is_needed(why, kw):
    items = dirty_wrap()
    args = {"domain": "vuln", "exploitation": "poc", "reporters": 2} | kw
    assert not pipeline._root_escape_host(args["domain"], items, args["exploitation"], args["reporters"], items[0].title), why


def test_the_late_poc_rule_still_applies():
    """A PoC that arrives more than Limits.P0_LATE_POC_DAYS after the first report stops the event at P1 — this branch
    goes through the same rule as path C, not around it."""
    items = dirty_wrap()
    late = [*items[:3], Item.from_dict({**items[3].to_dict(), "published_at": timeutil.iso(T0 + timedelta(days=12)),
                                        "fetched_at": timeutil.iso(T0 + timedelta(days=12))})]
    # the reports themselves say a public exploit exists (oss-security, Telegram): only the catalog entry is late here,
    # so their marks are taken away to leave the late PoC alone
    for i in late[:3]:
        i.signals["poc"] = False
    late[3].signals["poc"] = True        # as the live 「… Kernel Privilege Escalation PoC exploit」 listing was
    out = pipeline.recompute(_event(late), late, T0 + timedelta(days=12, hours=1))
    assert out.exploitation == "poc" and out.severity == "P1"


@pytest.mark.parametrize("title,host", [
    ("Linux kernel kTLS flaw", True), ("runc container escape", True), ("CRI-O flaw", True), ("Docker Engine bug", True),
    ("Kubernetes kubelet flaw", True), ("QEMU virtio-gpu VM escape", True), ("Xen hypervisor flaw", True),
    ("Firecracker microVM escape", True), ("KVM guest-to-host bug", True),
    ("OpenSSL flaw", False), ("sudo chroot bug", False), ("GitLab privilege escalation", False),
    ("WordPress plugin flaw", False), ("Chrome sandbox escape", False), ("PostgreSQL flaw", False),
])
def test_the_host_layer_is_kernel_container_runtime_and_hypervisor(title, host):
    assert p0class.place(title).host is host


def test_every_host_layer_product_is_a_cloud_component():
    """One taxonomy: the host layer is a part of the cloud groups (the team channel's prefilter reads the same flag)."""
    assert all(p0class.GROUP[p.group].cloud for p in p0class.PRODUCTS if p.host)
    assert {p.id for p in p0class.PRODUCTS if p.host} == {"kernel", "docker", "containerd", "kubernetes", "hypervisor"}
