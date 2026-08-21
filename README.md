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
market's `totalReserves`/cash. Still live in deployed bytecode; already used on
2026-03-11 for ~$7,882 (tx `0xe0835bb7…`, confirmed on-chain). See REPORT §2.

The brief's flagged oracle-manipulation path (gAQUA/gGAMMA TWAP) is **closed today
by collateral-factor 0** — a flippable parameter over unfixed code (context C1).

## Reproduce
```
pip install pycryptodome
python3 scripts/poc_discount_exploit.py   # read-only, eth_call state-overrides vs live BSC
```
Prints: one `updateUserDiscount` call returns a principal 20.0% below a fresh FRAX
borrow (= 50% tier × 40% reserve factor).

## Layout
- `recovered/` — Etherscan-verified sources: `oracle/`, `gammatroller/`,
  `gtoken_main/` (gUSDT & 11 markets, **carries F1**), `gtoken_gAQUA/`,
  `planetdiscount/`.
- `state/` — on-chain snapshots (oracle configs, market table, implementations).
- `scripts/` — `eth.py` (RPC/ABI helper), `poc_discount_exploit.py`.
