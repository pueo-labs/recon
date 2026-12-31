"""Cloud-category qualifier and multi-cloud rollup tables.

Split from ``recon_tool.formatter.classify_tables`` to keep both pure-data
modules well under the file-size ratchet. Re-exported from
``classify_tables`` so all existing imports stay unchanged.
"""

from __future__ import annotations

__all__ = [
    "CLOUD_SLUG_QUALIFIERS",
    "CLOUD_VENDOR_BY_SLUG",
    "CLOUD_VENDOR_ROLLUP_EXCLUSIONS",
]

# Qualifier map for Cloud-category services. Without this, "AWS Route 53"
# under "Cloud" reads as "primary cloud = AWS", which is misleading because
# Route 53 is authoritative DNS, not compute.
#
# Values:
#   "DNS"   - authoritative DNS hosting only
#   "CDN"   - content delivery / edge network
#   "WAF"   - web application firewall
#   "edge"  - edge compute / JAMstack platforms
CLOUD_SLUG_QUALIFIERS: dict[str, str] = {
    # DNS hosting
    "aws-route53": "DNS",
    "azure-dns": "DNS",
    "gcp-dns": "DNS",
    "google-domains-dns": "DNS",
    "digitalocean-dns": "DNS",
    "digitalocean-app": "App Platform",
    "hetzner-dns": "DNS",
    "linode-dns": "DNS",
    "vultr-dns": "DNS",
    "bunny-dns": "DNS",
    "scaleway-dns": "DNS",
    "ovhcloud-dns": "DNS",
    "namecheap-dns": "DNS",
    "squarespace-dns": "DNS",
    "ionos-dns": "DNS",
    "porkbun-dns": "DNS",
    # CDN
    "aws-cloudfront": "CDN",
    "azure-cdn": "CDN",
    "akamai": "CDN",
    "fastly": "CDN",
    "cloudflare": "CDN",
    "cdn77": "CDN",
    "bunnycdn": "CDN",
    "gcore": "CDN",
    # WAF
    "imperva": "WAF",
    # Edge / serverless / JAMstack
    "vercel": "edge",
    "netlify": "edge",
    "flyio": "edge",
    "railway": "edge",
    "render": "edge",
    # Hosting provider detected via A -> PTR reverse DNS.
    "aws-ec2": "hosting",
    "aws-compute": "hosting",
    "azure-vm": "hosting",
    "gcp-compute": "hosting",
    "linode": "hosting",
    "digitalocean": "hosting",
    "hetzner": "hosting",
    "ovh": "hosting",
    "scaleway": "hosting",
    "vultr": "hosting",
}

# Canonicalization from per-slug cloud entries to a single cloud-vendor
# identity for the apex-level multi-cloud rollup indicator.
CLOUD_VENDOR_BY_SLUG: dict[str, str] = {
    # AWS family
    "aws-route53": "AWS",
    "aws-cloudfront": "AWS",
    "aws-elb": "AWS",
    "aws-nlb": "AWS",
    "aws-s3": "AWS",
    "aws-eb": "AWS",
    "aws-ec2": "AWS",
    "aws-compute": "AWS",
    "aws-amplify": "AWS",
    "aws-api-gateway": "AWS",
    "aws-app-runner": "AWS",
    "aws-global-accelerator": "AWS",
    # Azure family
    "azure-dns": "Azure",
    "azure-cdn": "Azure",
    "azure-appservice": "Azure",
    "azure-fd": "Azure",
    "azure-tm": "Azure",
    "azure-vm": "Azure",
    "azure-blob": "Azure",
    "azure-static-web-apps": "Azure",
    "azure-container-apps": "Azure",
    "azure-api-management": "Azure",
    # GCP family (Firebase rolls up under GCP)
    "gcp-dns": "GCP",
    "gcp-app": "GCP",
    "gcp-compute": "GCP",
    "gcp-cloud-functions": "GCP",
    "gcp-storage": "GCP",
    "firebase-hosting": "GCP",
    "firebase-realtime": "GCP",
    # Alibaba family
    "alibaba-api": "Alibaba Cloud",
    "alibaba-alb": "Alibaba Cloud",
    "alibaba-cdn": "Alibaba Cloud",
    "alibaba-cloud": "Alibaba Cloud",
    # Standalone vendors
    "cloudflare": "Cloudflare",
    "cloudflare-pages": "Cloudflare",
    "cloudflare-workers": "Cloudflare",
    "cloudflare-r2": "Cloudflare",
    "cloudflare-tunnel": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "imperva": "Imperva",
    "reblaze": "Reblaze",
    "indusface": "Indusface",
    "claranet": "Claranet",
    "cdn77": "CDN77",
    "bunnycdn": "BunnyCDN",
    "bunny-dns": "BunnyCDN",
    "gcore": "Gcore",
    "vercel": "Vercel",
    "netlify": "Netlify",
    "flyio": "Fly.io",
    "railway": "Railway",
    "render": "Render",
    "supabase": "Supabase",
    "linode": "Linode",
    "linode-dns": "Linode",
    "digitalocean": "DigitalOcean",
    "digitalocean-dns": "DigitalOcean",
    "digitalocean-app": "DigitalOcean",
    "hetzner": "Hetzner",
    "hetzner-dns": "Hetzner",
    "ovh": "OVH",
    "ovhcloud-dns": "OVH",
    "scaleway": "Scaleway",
    "scaleway-dns": "Scaleway",
    "coreweave": "CoreWeave",
    "vultr": "Vultr",
    "vultr-dns": "Vultr",
    "oracle-cloud": "Oracle Cloud",
    "ibm-cloud": "IBM Cloud",
    "heroku": "Heroku",
    "vmware-cloud": "VMware Cloud",
    "cloud-gov": "Cloud.gov",
    "edgio-cdn": "Edgio",
    "lumen-cdn": "Lumen",
    "f5-xc": "F5 Distributed Cloud",
    "aws-region-endpoint": "AWS",
    "microsoft-edge-cdn": "Azure",
    "naver-cloud-platform": "Naver Cloud Platform",
    "tencent-edgeone": "Tencent Cloud",
}

# Cloud-categorized slugs intentionally excluded from the multi-cloud rollup
# (single-stack SaaS hosting, prototyping platforms, specialty CDNs, or
# standalone registrar/DNS operators).
CLOUD_VENDOR_ROLLUP_EXCLUSIONS: frozenset[str] = frozenset(
    {
        # SaaS hosting - one application stack, not general cloud
        "wpengine",
        "kinsta",
        "pagely",
        "acquia",
        "wordpress-vip",
        "webflow",
        "github-pages",
        "bitbucket-pages",
        # Application-backend routing is not a general-cloud footprint.
        "convex",
        "neon",
        # Developer / prototyping platforms - not production cloud
        "replit",
        "glitch",
        # Ingress tunnel / developer preview platform, not general cloud
        "ngrok",
        # Package / artifact registry - distribution, not general cloud
        "cloudsmith",
        # DNS / registrar providers
        "afternic",
        "csc",
        "dnsmadeeasy",
        "easydns2",
        "foundationdns",
        "gandi",
        "markmonitor",
        "worldnic",
        "namecheap-dns",
        "squarespace-dns",
        "ionos-dns",
        "porkbun-dns",
        # Specialty CDN / DAM - long-tail not in the rollup
        "cloudinary",
        "azion",
        "section-io",
        "ioriver",
        "medianova-cdn",
        "byteark",
        "gamania-cloudforce",
        "turbify",
        "merlincdn",
        "edgetcdn-bitban",
        # Specialty hosting / DNS providers
        "ionos",
        "easydns",
        "gandi-webredir",
        # DDI (DNS, DHCP, IPAM) management platform
        "infoblox",
        # Infrastructure-management SaaS for on-premises UCS and HyperFlex
        "cisco-intersight",
        # API management not tied to a major cloud at the rollup level
        "apigee",
        "mulesoft",
        # Specialty / regional CDNs and partner-integration markers
        "azion-cdn",
        "baidu-cdn",
        "bilibili-cdn",
        "jd-gslb",
        "naver-cdn",
        "ovs-cdn",
        "taobao-cache",
        "yahoo-japan-cdn",
        # Legacy specialty CDNs and standalone DNS providers
        "imgix",
        "keycdn",
        "ns1",
        "stackpath",
        "ultradns",
        # HashiCorp Cloud Platform (single-vendor control plane)
        "hashicorp-cloud",
        # NS batch: DNS-provider slugs
        "att-dns",
        "dnsimple",
        "f5-clouddns",
        "namebright",
        "etisalat-dns",
        "netnames",
        "constellix",
        "imperva-securedns",
        "easydns-org",
        "com-laude",
        "level3",
        "dnspod",
        "google-domains-dns",
        "alibaba-dns",
        "hostinger-dns",
        # Specialty SaaS-hosting / CDN / colo
        "edgecast",
        "sap-cloud-kyma",
        "cloudways",
        "pressable",
        "sanity-cdn",
        "inap",
        # Specialty PaaS / regional-CDN slugs
        "aptible",
        "platform-sh",
        "whecloud",
    }
)
