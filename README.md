# Planet / Gamma Finance (BSC) — standing security audit

Compound-v2 fork on BNB Smart Chain. Target: price oracle
`UniswapAnchoredView 0xe235ee21299b232b13e9a119e553cc5d8a56cd0c` and the markets it
prices (comptroller `Gammatroller 0x1e0c9d09…`).

## Read this
- **[REPORT.md](REPORT.md)** — findings, verdict, resolved system, entry-point
  ledger, rebuttal register. Start with §0 (open questions) and §1 (verdict).
- **[artifacts/dependency-map.md](artifacts/dependency-map.md)** — write→read edge
  list and the compositions checked.

## One finding (High)
**F1 — public `updateUserDiscount()` forgives debt.** Any address can erase
`discount% × reserveFactor` (up to 20%) of a freshly-borrowed amount and drain a
market's `totalReserves`. Still live in deployed bytecode; already used on 2026-03-11
for ~$7,882 (tx `0xe0835bb7…`, confirmed on-chain).

A **mainnet-fork PoC** (`scripts/fork/`, `artifacts/fork-poc-results.md`) measures the
economics: with reserves present it nets **~$2,775 on $5,000 of reserves** (gas ~$44,
flash fee $2–60 on a ~$20k loan). **At the current block it nets ~$0** — every funded
market is blocked by an unrelated gate (borrow paused / frozen dead-feed market / not
discount-listed / zero reserves); it re-arms as reserves accrue. See REPORT §2.6.

The brief's flagged oracle-manipulation path (gAQUA/gGAMMA TWAP) is **closed today
by collateral-factor 0** — a flippable parameter over unfixed code (context C1).

## Reproduce
```
# (a) read-only primitive vs LIVE BSC (one call = 20% forgiveness):
pip install pycryptodome && python3 scripts/poc_discount_exploit.py
# (b) full end-to-end economics on a mainnet FORK (net profit after gas + flash fee):
cd scripts/fork && npm i hardhat ethers && npx hardhat node &   # archive fork
node exploit3.js
```

## Layout
- `recovered/` — Etherscan-verified sources: `oracle/`, `gammatroller/`,
  `gtoken_main/` (gUSDT & 11 markets, **carries F1**), `gtoken_gAQUA/`,
  `planetdiscount/`.
- `state/` — on-chain snapshots (oracle configs, market table, implementations).
- `scripts/` — `eth.py` (RPC/ABI helper), `poc_discount_exploit.py`.
