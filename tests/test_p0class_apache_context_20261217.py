"""Apache HTTP Server is placed only in Apache context (2026-12-17). A bare 「httpd」 is any web daemon: Tenda routers'
「httpd …」 CVE records placed as Apache, a cloud component, and passed the team channel's prefilter (30-day replay: 18
router events — Tenda, TRENDnet mini_httpd, Linksys). Also from that replay: an IP-KVM switch is no hypervisor."""
from __future__ import annotations

import pytest

from radar import p0class


@pytest.mark.parametrize("title", [
    "CVE-2026-154140 Tenda AC18 httpd formGetPortStatus stack-based overflow",
    "CVE-2026-153349 Tenda AC6 httpd fast_setting_internet_set os command injection",
    "CVE-2026-151116 TRENDnet TEW-635BRM mini_httpd out-of-bounds write",
    "CVE-2026-143862 - ProFTPD mod_auth.c auth_user improper authentication",
])
def test_a_daemon_named_httpd_or_another_servers_module_is_not_apache(title):
    pl = p0class.place(title)
    assert pl.product != "apache" and not pl.cloud


@pytest.mark.parametrize("title", [
    "CVE-2024-38475 Apache HTTP Server: Apache HTTP Server Improper Escaping of Output Vulnerability",
    "ALAS2023-2026-3618 (important): httpd",           # Amazon Linux's package name for Apache HTTP Server
    "USN-9596-1: mod_perl vulnerabilities",
])
def test_apache_in_apache_context_is_still_apache(title):
    assert p0class.place(title).product == "apache"


@pytest.mark.parametrize("title,product", [
    ("Hackers exploit GL.iNet cloud flaw to infect routers, KVM devices", None),
    ("VA-26-076-01 Multiple IP-KVM Vulnerabilities", None),
    ("CVE-2026-139801 - KVM: nSVM: Check validity of vmcs01 save area copied from SMRAM on RSM", "hypervisor"),
])
def test_an_ip_kvm_switch_is_no_hypervisor(title, product):
    got = p0class.place(title).product
    assert got == product if product else got != "hypervisor"
