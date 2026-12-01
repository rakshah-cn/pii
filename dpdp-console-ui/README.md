# DPDP Privacy Console (UI only)

One self-contained file: `dpdp-privacy-console.html` (no build step, no dependencies; fonts load from Google Fonts, so it needs internet for the typefaces).

## Important
The page shows live data from the demo backend (`/api/...` and `/voice/...` on the same address),
so on its own it opens but has nothing to show. To see it working it must be served by the demo
server from the TE-03 repo (branch `console-demo-ui`):

    cd pii
    DEMO_NO_BROWSER=1 .venv/bin/python -m layer8_demo.server
    open http://127.0.0.1:8808/        (the console is the front door)

## What is in the UI
- Pages: Gateway Messenger, Token vault, Consent firewall, Lineage registry, Erasure agent,
  Tamper-evident ledger, Detection quality, Voice bot, Chat bot, Settings.
- Demo | Details switch (top right, key D): Demo is the simple view for presenting; Details adds the technical extras
  and the animated message flow on Gateway Messenger.
- All data is synthetic.
