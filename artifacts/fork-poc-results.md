# Fork PoC results & economics (F1)

Ran the full exploit against a **BSC mainnet fork** (archive RPC, pinned block
117,150,150). Scripts in `scripts/fork/`. This is where the paper analysis got
corrected — three gates that static reads missed only show up when you actually try
to `borrow()`.

## What the fork revealed (corrections to first-pass reasoning)

1. **`accrueInterest()` calls the oracle and requires it to pass:**
   ```solidity
   // recovered/gtoken_main/GToken.sol  (accrueInterest, line ~ head)
   (uint error, bool valid) = gammatroller.getOracle().validate(address(this));
   require(error == NO_ERROR && valid, "validate failed");
   ```
   For the two CHAINLINK markets whose aggregators are unset (gFRAX, gBNBx),
   `validate` reverts, so `accrueInterest` reverts, so **mint / borrow / repay /
   redeem all revert** — those markets are **frozen** (not just mispriced). Verified
   on live mainnet: `gFRAX.accrueInterest()` and `gBNBx.accrueInterest()` revert.
   Their suppliers cannot withdraw and their borrowers cannot repay. (~$0.85k cash
   in gFRAX, ~$10.2k in gBNBx, plus supplier principal, are stuck. Liveness issue,
   admin-recoverable by repointing the feed — not attacker theft, so not a finding,
   but it also removes gFRAX's $2,235 reserves from F1's reach.)

2. **F1's per-market gate is four-fold** — a market is drainable only if ALL hold:
   `accrueInterest` works · borrow not paused · listed in PlanetDiscount · reserves
   > 0. At the live block **no market satisfies all four**:

   | reason blocked | markets |
   |---|---|
   | borrow paused | gBUSD (reserves $82) |
   | frozen (dead feed) | gFRAX ($2,235 res), gBNBx ($11 res) |
   | not discount-listed | gBNB ($3,354 res, $41k cash), gGAMMA, gAQUA |
   | reserves ≈ 0 (underflow reverts) | gUSDT, gUSDC, gDAI, gETH, gBTCB, gCAKE, gAVAX, gADA, gXRP |

   **=> F1 nets ≈ $0 at the audited block.** (My first report's "~$1–3k live now"
   was wrong; it assumed gFRAX/gBUSD were drainable.)

3. **The reserve underflow is the cap** and it is what zeroes F1 today: reserves on
   every borrowable+listed+working market have been drained to 0 (by the discount
   mechanism itself + the March exploit). They **re-arm** as interest accrues (40%
   reserve factor); the largest live borrow book is gADA (~$54k), so its market
   rebuilds reserves fastest.

## Economics when reserves are present (fork-measured, self-collateralised gUSDT)

Attacker: flash-loan ~$20k USDT, supply as gUSDT collateral, stake GAMMA for the
50% tier, loop `borrow → updateUserDiscount → repay`, unwind. Gas priced at 1 gwei,
BNB $660. Reserves set via storage to model post-accrual levels:

| modeled reserves | gross profit | reserves drained | gas (units ≈ $) | flash fee V3 / V2 | **NET (V3 / V2)** |
|---|---|---|---|---|---|
| $5,000 | $2,821 | $2,821 | 66.8M ≈ $44 | $2 / $60 | **$2,775 / $2,717** |
| $2,000 | $1,800 | $1,800 | 66.5M ≈ $44 | $2 / $60 | **$1,754 / $1,696** |
| $500   | $450   | $450   | 66.5M ≈ $44 | $2 / $60 | **$404 / $346** |

### Reading the cost question directly
- **The flash loan is small and cheap.** Extraction is capped by the target
  market's reserves, so you never need a $100k loan — ~$20k of collateral is ample
  (could be less with more loop iterations). Flash fee is **$2 (Pancake V3 0.01%) to
  $60 (V2 0.3%)** — a rounding error against gross.
- **Gas is the real cost and it is still tiny:** ~1.65M gas per `borrow +
  updateUserDiscount + repay` cycle (updateUserDiscount re-runs the full account
  liquidity + discount loops), ~66M for a full drain ≈ **$44 at 1 gwei / $220 at 5
  gwei**. Because a full drain is ~66M gas it can exceed a single tx's practical
  budget — the Mar-2026 *failed* tx (`0x330ccbfa…`) OOG'd at 38.75M doing exactly
  this over-iteration; the attacker's *successful* tx (`0xe0835bb7…`, 36.0M gas) just
  did fewer cycles. Pace it across txs and there is no gas ceiling.
- **Verdict on economics:** profit dwarfs cost **whenever reserves exist** (even
  $500 of reserves nets ~$400). **Right now reserves are ~$0, so running it nets
  ≈ –$44** — not worth it *today*. It becomes worth it the moment a
  borrowable+listed+working market accumulates reserves, which happens on its own.

Reproduce: `scripts/fork/` (see its README).
