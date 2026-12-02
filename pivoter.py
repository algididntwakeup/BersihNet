import asyncio
import re
import socket
import ssl
from urllib.parse import urlparse
import aiohttp

# Pola aggregator link alternatif & jejak identitas satu bandar
BIO_HUB_PATTERN = re.compile(
    r"https?://(?:www\.)?(?:heylink\.me|linktr\.ee|s\.id|biolinky\.co|taplink\.cc|linkr\.bio)/[a-zA-Z0-9._-]+",
    re.IGNORECASE,
)
CONTACT_ID_PATTERN = re.compile(
    r"(?:wa\.me/\d+|api\.whatsapp\.com/send\?phone=\d+|t\.me/[a-zA-Z0-9_]{4,}|embed\.tawk\.to/[a-f0-9]{20,})",
    re.IGNORECASE,
)
URL_EXTRACT_PATTERN = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", re.IGNORECASE)

# Abaikan domain pihak ketiga umum agar tidak ikut terpanen
IGNORED_DOMAINS = {
    "google.com", "googletagmanager.com", "google-analytics.com", "gstatic.com",
    "googleapis.com", "cloudflare.com", "cdnjs.cloudflare.com", "jsdelivr.net",
    "unpkg.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
    "youtube.com", "t.me", "wa.me", "whatsapp.com", "tawk.to", "livechatinc.com",
    "w3.org", "schema.org", "jquery.com", "bootstrapcdn.com",
}


def get_ssl_san_domains(hostname: str) -> list[str]:
    """Mengambil daftar domain kembaran yang terdaftar dalam satu sertifikat SSL."""
    domains = set()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                for field_type, value in cert.get("subjectAltName", []):
                    if field_type == "DNS":
                        clean = value.lstrip("*.").lower()
                        if clean != hostname.lower():
                            domains.add(clean)
    except Exception:
        pass
    return sorted(domains)


async def query_doh_records(session: aiohttp.ClientSession, domain: str, record_type: str) -> list[str]:
    """Query DNS-over-HTTPS (Cloudflare) agar bebas dari hijacking DNS ISP lokal."""
    url = f"https://cloudflare-dns.com/dns-query?name={domain}&type={record_type}"
    headers = {"Accept": "application/dns-json"}
    try:
        async with session.get(url, headers=headers, timeout=10) as resp:
            if resp.status == 200:
                data = await resp.json(content_type=None)
                return [ans["data"].rstrip(".").lower() for ans in data.get("Answer", [])]
    except Exception:
        pass
    return []


async def reverse_ip_lookup(session: aiohttp.ClientSession, ip_addr: str) -> list[str]:
    """Mengambil daftar domain lain di IP yang sama (efektif jika situs tidak pakai Cloudflare)."""
    url = f"https://api.hackertarget.com/reverseiplookup/?q={ip_addr}"
    try:
        async with session.get(url, timeout=10) as resp:
            if resp.status == 200:
                text = await resp.text()
                if "API count exceeded" not in text and "No DNS A records" not in text:
                    return [line.strip().lower() for line in text.splitlines() if "." in line]
    except Exception:
        pass
    return []


async def pivot_from_target(target_url: str) -> dict:
    """Melacak seluruh jaringan mirror, SSL SAN, DNS, dan artefak CS dari satu URL."""
    parsed = urlparse(target_url if target_url.startswith("http") else f"https://{target_url}")
    root_host = parsed.netloc.lower()

    ssl_mirrors = await asyncio.to_thread(get_ssl_san_domains, root_host)

    async with aiohttp.ClientSession() as session:
        a_records = await query_doh_records(session, root_host, "A")
        ns_records = await query_doh_records(session, root_host, "NS")

        # Cek reverse IP jika IP bukan rentang umum Cloudflare (104.x / 172.64-71.x / 188.114.x)
        co_hosted_domains = []
        for ip in a_records:
            if not ip.startswith(("104.", "172.6", "172.7", "188.114.")):
                co_hosted_domains.extend(await reverse_ip_lookup(session, ip))

        # Tarik HTML mentah untuk memanen link keluar, bio-link hub, dan ID CS
        page_domains = set()
        bio_hubs = set()
        shared_artifacts = set()
        try:
            headers = {
                "User-Agent": "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 Chrome/128.0.0.0 Mobile Safari/537.36",
                "Referer": "https://www.google.com/",
            }
            async with session.get(target_url, headers=headers, timeout=12, ssl=False) as resp:
                html = await resp.text(errors="ignore")
                bio_hubs.update(BIO_HUB_PATTERN.findall(html))
                shared_artifacts.update(CONTACT_ID_PATTERN.findall(html))

                for found_host in URL_EXTRACT_PATTERN.findall(html):
                    clean_h = found_host.lower()
                    base_d = ".".join(clean_h.split(".")[-2:])
                    if base_d not in IGNORED_DOMAINS and clean_h != root_host:
                        page_domains.add(clean_h)
        except Exception:
            pass

    all_discovered_mirrors = sorted(
        set(ssl_mirrors) | set(co_hosted_domains) | page_domains
    )

    return {
        "source_target": root_host,
        "ip_addresses": a_records,
        "nameservers": ns_records,
        "shared_cs_or_widget_ids": sorted(shared_artifacts),
        "link_in_bio_hubs": sorted(bio_hubs),
        "discovered_mirror_domains": all_discovered_mirrors,
    }


# --- CONTOH PEMAKAIAN ---
async def main():
    hasil = await pivot_from_target("https://contoh-situs-judol.com")
    print("Nameserver       :", hasil["nameservers"])
    print("Jejak CS/Widget  :", hasil["shared_cs_or_widget_ids"])
    print("Hub Link Alternatif:", hasil["link_in_bio_hubs"])
    print(f"Total Mirror Baru ({len(hasil['discovered_mirror_domains'])}):", hasil["discovered_mirror_domains"])


if __name__ == "__main__":
    asyncio.run(main())