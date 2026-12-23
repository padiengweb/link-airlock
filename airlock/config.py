"""Settings an organization would adapt."""

# Brands attackers may imitate, and the domains those brands really use.
# The first three are fictional and appear in the lab.
BRANDS = {
    "northbank": ["northbank.example"],
    "cloudoffice": ["cloudoffice.example"],
    "paylane": ["paylane.example"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "live.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "coinbase": ["coinbase.com"],
}
RISKY_DOWNLOADS = (
    ".exe", ".scr", ".js", ".vbs", ".iso", ".img", ".lnk", ".docm", ".xlsm",
    ".hta", ".bat", ".msi", ".zip", ".html", ".dmg", ".apk", ".run", ".sh",
)
WARN_AT = 25
BLOCK_AT = 50

WATCH_SECONDS = 4     # how long to watch a page for delayed behavior
RUN_LIMIT_SECONDS = 30  # the sandbox is killed after this, whatever it is doing
EMULATED_PATIENCE = 5  # time limits are multiplied by this when a virtual computer has no hardware support
