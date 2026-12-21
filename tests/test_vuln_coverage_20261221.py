"""The host layer (radar.p0class Product.host) by the names it really goes by (decision 2026-12-21). Path C's root /
escape branch reads it; before this, ESXi placed as VMware's enterprise tile, 「Windows Hyper-V …」 as Windows, the kernel
CNA's 「netfilter: …」 / 「ksmbd: …」 / 「bpf: …」 and LXD / Incus / crun / Kata / Podman as unregistered tiles — and a
bare 「Kernel Streaming」 (a Windows driver), FreeRTOS-Kernel, 「… for Linux」 apps, Xen Orchestra (a web console) and
apps merely deployed with Docker (「… over the docker WebSocket」) placed in the host layer.

Titles: live event titles from the store (2026-10 … 12) unless marked 「upstream format」 — a title in the form the
advisory publishes it (RHSA / DSA / SUSE-SU and a few products had no live event in the window)."""
from __future__ import annotations

import pytest

from radar import p0class

HOST = [
    # ---- hypervisors: ESXi / ESX, vSphere Hypervisor, Hyper-V, Workstation / Fusion guest-to-host; KVM / QEMU / Xen / Firecracker
    ("CVE-2025-22225 VMware ESXi: VMware ESXi Arbitrary Write Vulnerability", "hypervisor"),
    ("CVE-2020-3992 VMware ESXi: VMware ESXi OpenSLP Use-After-Free Vulnerability", "hypervisor"),
    ("ZDI-26-1209: VMware ESXi Binding Record Stack-based Buffer Overflow Local Privilege Escalation Vulnerability", "hypervisor"),
    ("CVE-2026-41709 Broadcom VMware ESX: Broadcom VMWare ESX Insufficient Logging Vulnerability", "hypervisor"),
    ("VMware vSphere ESXi heap overflow lets a VM escape to the host", "hypervisor"),                    # upstream format
    ("Free vSphere Hypervisor 8.0 update fixes a sandbox escape", "hypervisor"),                         # upstream format
    ("CVE-2024-38080 Microsoft Windows: Microsoft Windows Hyper-V Privilege Escalation Vulnerability", "hypervisor"),
    ("CVE-2026-118284 Windows Hyper-V Remote Code Execution Vulnerability", "hypervisor"),
    ("CVE-2026-144367 Windows Hyper-V Elevation of Privilege Vulnerability", "hypervisor"),
    ("Pwn2Own: VMware Workstation guest-to-host escape demonstrated on day two", "hypervisor"),           # upstream format
    ("VMware Fusion out-of-bounds write lets a guest execute code on the host", "hypervisor"),           # upstream format
    ("Xen Security Advisory 543 v1 (CVE-2026-142564) - x86: insufficient grant unmapping checks for HVM domains", "hypervisor"),
    ("CVE-2026-124559 - Qemu-kvm: nbd server abort via stale metadata export state", "hypervisor"),
    ("CVE-2026-99312 - KVM: x86: Unconditionally reset MMU context when emulating INIT", "hypervisor"),
    ("CVE-2026-122192 - Guest Access to Firecracker Process Memory After a Failed Memory Discard", "hypervisor"),
    # ---- the Linux kernel: distro advisories and the kernel CNA's subsystem titles
    ("CVE-2026-99285 netfilter: nft_byteorder: remove multi-register support exploit", "kernel"),
    ("CVE-2026-99294 - netfilter: nft_fwd_netdev: use recursion counter in neigh egress path", "kernel"),
    ("CVE-2026-99289 - ksmbd: fix app-instance non-durable supersede session UAF", "kernel"),
    ("CVE-2026-142942 - bpf: Destroy callee-local dynptrs on subprog return", "kernel"),
    ("CVE-2026-52910 Linux Kernel: Linux Kernel BPF Reuseport Race Condition Vulnerability", "kernel"),
    ("Unprivileged eBPF verifier bypass gives local users root", "kernel"),                              # upstream format
    ("CVE-2026-100001 - io_uring/net: fix use-after-free in multishot recv", "kernel"),                  # upstream format
    ("CVE-2026-100002 - netfilter: nf_tables: reject a set element with an expired timeout", "kernel"),  # upstream format
    ("CVE-2026-145930 - net/tls: fix the page cache overwrite through a spliced record", "kernel"),      # upstream format
    ("【已复现】Linux Kernel kTLS Dirty Wrap 本地权限提升漏洞(CVE-2026-145930)安全风险通告", "kernel"),
    ("USN-9018-1: Linux kernel vulnerabilities", "kernel"),
    ("USN-9028-1: Linux kernel (Azure CVM) vulnerabilities", "kernel"),
    ("ALAS2023-2026-3455 (important): kernel", "kernel"),
    ("ALAS2023-2025-994 (important): kernel6.12", "kernel"),
    ("RHSA-2026:21345: Important: kernel security update", "kernel"),                                    # upstream format
    ("DSA-6081-1 linux - security update", "kernel"),                                                    # upstream format
    ("SUSE-SU-2026:4321-1: important: Security update for the Linux Kernel", "kernel"),                  # upstream format
    # ---- container runtimes and sandboxes
    ("CVE-2026-115844 - lxd: Host root code execution via raw.dnsmasq configuration injection by restricted project users", "containerd"),
    ("CVE-2026-127162 - lxd: Improper output encoding in Prometheus metrics exposition", "containerd"),
    ("CVSS 10.0 LXD, MicroCloud Flaw Lets Attackers Impersonate Trusted Clients Without a Private Key", "containerd"),
    ("CVE-2026-150336 Incus before 7.7.0 Container Escape via File API Helper and Syscall Interception", "containerd"),
    ("CVE-2026-133553 - Crun: crun: tmpcopyup follows a second path lookup and copies image files onto the host", "containerd"),
    ("CVE-2026-86072 - kata-containers: Untrusted pod annotation bind-mounts any host path into the Kata guest", "containerd"),
    ("CVE-2026-93417 Dragonball: missing length validation in virtio-blk allows guest-to-host VM escape", "containerd"),
    ("CVE-2026-121885 - Podman: untrusted image labels allow auto-update to restart arbitrary systemd units", "containerd"),
    ("NVIDIA Container Toolkit flaw lets a malicious image escape to the host (CVE-2025-23266)", "containerd"),  # upstream format
    ("gVisor: a sandbox escape through the netstack's raw sockets", "containerd"),                         # upstream format
    ("LXC: container escape through a crafted /proc mount", "containerd"),                                 # upstream format
    ("containerd-shim API exposed to host network containers (CVE-2020-15257)", "containerd"),           # upstream format
    ("CVE-2026-19443 - Cri-o: cri-o: checkpoint restore path traversal in deleted.files allows host filesystem deletion", "containerd"),
    ("ALAS2023-2026-3273 (important): containerd", "containerd"),
    ("ALAS2023-2026-3266 (important): docker", "docker"),
    ("USN-9736-1: Docker vulnerabilities", "docker"),
    ("Hostile Inference: Exploiting Docker Model Runner for Container Escapes", "docker"),
]

NOT_HOST = [
    # VMware's management plane, guest tools and desktop apps' own escalations
    (("CVE-2021-21973 VMware vCenter Server and Cloud Foundation: VMware vCenter Server and Cloud Foundation Server Side "
      "Request Forgery Vulnerability"), "vmware"),
    ("CVE-2026-59310 Broadcom VMware vCenter: Broadcom VMware vCenter Path Traversal Vulnerability", "vmware"),
    ("CVE-2021-21972 VMware vCenter Server: VMware vCenter Server Remote Code Execution Vulnerability", "vmware"),
    ("CVE-2026-123918 VMware Tools VGAuth denial-of-service vulnerability", "vmware"),
    ("ZDI-26-1283: VMware Workstation vmware-authd Link Following Local Privilege Escalation Vulnerability", "vmware"),
    ("ZDI-26-1282: VMware Workstation HGFS Link Following Local Privilege Escalation Vulnerability", "vmware"),
    (("CVE-2022-22954 VMware Workspace ONE Access and Identity Manager: VMware Workspace ONE Access and Identity Manager "
      "Server-Side Template Injection Vulnerability"), "vmware"),
    ("CVE-2026-133045 - JetBrains TeamCity VMware vSphere Cloud Profile Stored Cross-Site Scripting", "jetbrains"),
    ("CVE-2026-133469 Vates Xen Orchestra: Vates Xen Orchestra Improper Validation of Specified Type of Input Vulnerability", "xenorchestra"),
    ("Critical Xen Orchestra auth bypass flaw exploited to hijack VM servers", "xenorchestra"),
    # Windows bugs that are not Hyper-V
    ("CVE-2026-70106 Windows Kernel Elevation of Privilege Vulnerability", "windows"),
    ("CVE-2026-85871 Windows Kernel-Mode Drivers Elevation of Privilege Vulnerability", "windows"),
    ("CVE-2026-68836 Windows kernel32.dll Elevation of Privilege Vulnerability", "windows"),
    ("CVE-2026-69964 Kernel Streaming Service Driver Elevation of Privilege Vulnerability", None),
    # not the Linux kernel
    ("CVE-2026-119086 - Missing type validation in xQueueSelectFromSet in FreeRTOS-Kernel", None),
    ("CVE-2026-91761 - Insecure Temporary File Vulnerability in Hitachi Dynamic Link Manager for Linux", None),
    ("CVE-2026-132475 - Apple macOS Kernel Out-of-Bounds Write", "apple"),
    ("ZDI-26-1196: Netdata Agent ebpf.plugin Untrusted Search Path Local Privilege Escalation Vulnerability", None),
    ("fim-ebpf exploit", None),
    ("io_uring_scanner exploit", None),
    # routers' httpd, IP-KVM switches (kept fixed from 2026-12-17)
    ("CVE-2026-154140 Tenda AC18 httpd formGetPortStatus stack-based overflow", None),
    ("CVE-2026-124739 - Busybox: httpd stack buffer overflow via an \"i:\" rule in a subdirectory httpd.conf", None),
    ("VA-26-076-01 Multiple IP-KVM Vulnerabilities", "ics"),
    ("Hackers Exploit GL.iNet Cloud Security Flaw to Infect Routers and KVM Devices With Malware", None),
    # apps deployed with Docker, Docker Desktop, a client library
    ("CVE-2026-129316 Dokploy: serviceId lets a member reach any container (Member -> Root) over the docker WebSocket handlers", None),
    ("CVE-2026-129990 - Dokploy: Missing authorization on all network.* endpoints (Member -> create/delete docker networks on", None),
    ("CVE-2026-59737 Coolify: Incomplete Docker Compose validation allows host compromise and cross-tenant access", None),
    ("CVE-2026-150808 - hooparam ownphotos docker-compose.yml hard-coded key", None),
    ("CVE-2026-1933 Samba Reparse Point PoC and Docker Lab exploit", None),
    ("CVE-2026-145591 - Crawl4AI before 0.9.6 Docker Server Shared Browser Context Cross-Tenant Data Leak", None),
    ("CVE-2026-133304 - Docker Desktop host-address impersonation through overlapping container networks", "dockerdesktop"),
    ("CVE-2025-9074-Docker-Desktop-API-Escape-PoC exploit", "dockerdesktop"),
    ("CVE-2026-126329 - Docker Sandboxes privilege escalation through untrusted state directories", "dockerdesktop"),
    ("CVE-2026-127163 pylxd: Improper certificate validation in websocket connections", None),
]


@pytest.mark.parametrize(("title", "product"), HOST, ids=[t[:60] for t, _ in HOST])
def test_the_host_layer_by_its_real_names(title, product):
    p = p0class.place(title, [])
    assert (p.product, p.host, p.cloud) == (product, True, True)


@pytest.mark.parametrize(("title", "product"), NOT_HOST, ids=[t[:60] for t, _ in NOT_HOST])
def test_what_only_names_a_host_word_is_not_the_host_layer(title, product):
    p = p0class.place(title, [])
    assert not p.host
    if product:
        assert p.product == product


def test_docker_desktop_is_a_desktop_app_not_a_cloud_component():
    p = p0class.place("CVE-2026-133304 - Docker Desktop host-address impersonation through overlapping container networks")
    assert (p.group, p.cloud, p.host) == ("endpoint", False, False)


def test_xen_orchestra_is_a_console_not_a_cloud_component():
    assert not p0class.place("Critical Xen Orchestra auth bypass flaw exploited to hijack VM servers").cloud


def test_every_host_product_sits_in_a_cloud_group():
    """Product.host's contract (the branch is about cloud hosts): a host product off a cloud group would be a P0 the team
    channel's prefilter then drops."""
    assert all(p0class.GROUP[p.group].cloud for p in p0class.PRODUCTS if p.host)
